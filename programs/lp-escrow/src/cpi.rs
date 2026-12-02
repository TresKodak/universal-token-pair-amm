//! Pinocchio zero-allocation CPI and SPL Token / Token-2022 account-inspection helpers.

use amm_abi::{
    seeds::{
        SPL_IX_INITIALIZE_ACCOUNT3, SPL_IX_INITIALIZE_IMMUTABLE_OWNER, SPL_IX_TRANSFER_CHECKED,
        TOKEN_2022_TLV_START_OFFSET,
    },
    token_2022_extension, ProtocolError, SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID,
    SYSTEM_PROGRAM_ID,
};
use pinocchio::{
    account_info::AccountInfo,
    cpi::{get_return_data, invoke, invoke_signed},
    instruction::{AccountMeta, Instruction, Signer},
    program_error::ProgramError,
    pubkey::Pubkey,
    ProgramResult,
};

use crate::error::to_program_error;

/// Base SPL Token / bare Token-2022 Mint byte length (`82` B).
pub const SPL_MINT_LEN: usize = 82;

/// Base SPL Token Account byte length (`165` B).
pub const SPL_ACCOUNT_LEN: usize = 165;

/// Token-2022 Account with `ImmutableOwner` extension (`170` B).
pub const T22_IMMUTABLE_OWNER_ACCOUNT_LEN: usize = 170;

const SPL_IX_SET_AUTHORITY: u8 = 6;
const SPL_IX_MINT_TO_CHECKED: u8 = 14;
const SPL_IX_INITIALIZE_MINT2: u8 = 20;
const SPL_IX_GET_ACCOUNT_DATA_SIZE: u8 = 21;

/// Parsed fields from an initialized SPL Token or Token-2022 Mint account (`0..82`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintInfo {
    pub mint_authority: Option<Pubkey>,
    pub supply: u64,
    pub decimals: u8,
    pub freeze_authority: Option<Pubkey>,
}

/// Parsed fields from an initialized SPL Token or Token-2022 Token Account (`0..165`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenAccountInfo {
    pub mint: Pubkey,
    pub owner: Pubkey,
    pub amount: u64,
    pub is_frozen: bool,
}

/// Verifies `program` is either `spl_token::ID` or `spl_token_2022::ID`.
#[inline]
pub fn verify_token_program(program: &AccountInfo) -> Result<(), ProgramError> {
    let key = program.key();
    if key != &SPL_TOKEN_PROGRAM_ID && key != &SPL_TOKEN_2022_PROGRAM_ID {
        return Err(to_program_error(ProtocolError::InvalidTokenProgram));
    }
    Ok(())
}

/// Reads and validates an initialized SPL Token / Token-2022 Mint account.
#[inline]
pub fn read_mint_info(
    mint: &AccountInfo,
    expected_program: &Pubkey,
) -> Result<MintInfo, ProgramError> {
    if !mint.is_owned_by(expected_program) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    let data = mint.try_borrow_data()?;
    if data.len() < SPL_MINT_LEN || data[45] != 1 {
        return Err(ProgramError::InvalidAccountData);
    }

    let mint_auth_tag = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let mint_authority = match mint_auth_tag {
        0 => None,
        1 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&data[4..36]);
            Some(pk)
        }
        _ => return Err(ProgramError::InvalidAccountData),
    };

    let mut supply_bytes = [0u8; 8];
    supply_bytes.copy_from_slice(&data[36..44]);
    let supply = u64::from_le_bytes(supply_bytes);
    let decimals = data[44];

    let freeze_auth_tag = u32::from_le_bytes([data[46], data[47], data[48], data[49]]);
    let freeze_authority = match freeze_auth_tag {
        0 => None,
        1 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&data[50..82]);
            Some(pk)
        }
        _ => return Err(ProgramError::InvalidAccountData),
    };

    Ok(MintInfo {
        mint_authority,
        supply,
        decimals,
        freeze_authority,
    })
}

/// Reads an SPL Token / Token-2022 Token Account, returning `Ok(None)` if uninitialized (`state == 0`).
#[inline]
pub fn read_token_account_state(
    account: &AccountInfo,
) -> Result<Option<TokenAccountInfo>, ProgramError> {
    let key_owner_ok = account.is_owned_by(&SPL_TOKEN_PROGRAM_ID)
        || account.is_owned_by(&SPL_TOKEN_2022_PROGRAM_ID);
    if !key_owner_ok {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    let data = account.try_borrow_data()?;
    if data.len() < SPL_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    match data[108] {
        0 => Ok(None),
        1 | 2 => {
            let mut mint = [0u8; 32];
            mint.copy_from_slice(&data[0..32]);
            let mut owner = [0u8; 32];
            owner.copy_from_slice(&data[32..64]);
            let mut amount_bytes = [0u8; 8];
            amount_bytes.copy_from_slice(&data[64..72]);
            let amount = u64::from_le_bytes(amount_bytes);
            Ok(Some(TokenAccountInfo {
                mint,
                owner,
                amount,
                is_frozen: data[108] == 2,
            }))
        }
        _ => Err(ProgramError::InvalidAccountData),
    }
}

/// Reads the `amount` (`u64` LE at bytes `64..72`) of an initialized token account.
#[inline]
pub fn read_token_account_amount(account: &AccountInfo) -> Result<u64, ProgramError> {
    match read_token_account_state(account)? {
        Some(info) => Ok(info.amount),
        None => Err(ProgramError::InvalidAccountData),
    }
}

/// Determines the exact required byte length for `escrow_lp_vault`:
/// - Legacy SPL Token: `165` B
/// - Token-2022: queries `GetAccountDataSize([ImmutableOwner])` (`>= 170` B)
#[inline(never)]
pub fn query_vault_account_size(
    lp_token_program: &AccountInfo,
    lp_mint: &AccountInfo,
) -> Result<usize, ProgramError> {
    if lp_token_program.key() == &SPL_TOKEN_PROGRAM_ID {
        return Ok(SPL_ACCOUNT_LEN);
    }
    if lp_token_program.key() != &SPL_TOKEN_2022_PROGRAM_ID {
        return Err(to_program_error(ProtocolError::InvalidTokenProgram));
    }

    // Fast path for bare Token-2022 mints (82 B, no TLV extensions) still requires ImmutableOwner (170 B),
    // whereas extended mints (e.g., TransferFeeConfig) need extra account TLV bytes.
    if lp_mint.data_len() < TOKEN_2022_TLV_START_OFFSET {
        return Ok(T22_IMMUTABLE_OWNER_ACCOUNT_LEN);
    }

    let ext_le = token_2022_extension::IMMUTABLE_OWNER.to_le_bytes();
    let ix_data = [SPL_IX_GET_ACCOUNT_DATA_SIZE, ext_le[0], ext_le[1]];
    let metas = [AccountMeta::readonly(lp_mint.key())];
    let ix = Instruction {
        program_id: lp_token_program.key(),
        accounts: &metas,
        data: &ix_data,
    };
    invoke(&ix, &[lp_mint])?;

    let ret = get_return_data().ok_or(ProgramError::InvalidAccountData)?;
    if ret.program_id() != lp_token_program.key() || ret.len() != 8 {
        return Err(ProgramError::InvalidAccountData);
    }
    let slice = ret.as_slice();
    let size = u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]);
    usize::try_from(size).map_err(|_| to_program_error(ProtocolError::MathOverflow))
}

/// Invokes `system_program::CreateAccount` (discriminant `0u32` LE).
#[inline(never)]
pub fn system_create_account(
    payer: &AccountInfo,
    new_account: &AccountInfo,
    lamports: u64,
    space: u64,
    owner: &Pubkey,
    signers: &[Signer],
) -> ProgramResult {
    let mut data = [0u8; 52];
    data[0..4].copy_from_slice(&0u32.to_le_bytes());
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    data[12..20].copy_from_slice(&space.to_le_bytes());
    data[20..52].copy_from_slice(owner);

    let metas = [
        AccountMeta::writable_signer(payer.key()),
        AccountMeta::writable_signer(new_account.key()),
    ];
    let ix = Instruction {
        program_id: &SYSTEM_PROGRAM_ID,
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[payer, new_account], signers)
}

/// Invokes SPL Token / Token-2022 `InitializeMint2` (`disc = 20`) with `freeze_authority = None`.
#[inline(never)]
pub fn spl_initialize_mint2(
    token_program: &AccountInfo,
    mint: &AccountInfo,
    decimals: u8,
    mint_authority: &Pubkey,
) -> ProgramResult {
    let mut data = [0u8; 35];
    data[0] = SPL_IX_INITIALIZE_MINT2;
    data[1] = decimals;
    data[2..34].copy_from_slice(mint_authority);
    data[34] = 0; // COption::None for freeze_authority

    let metas = [AccountMeta::writable(mint.key())];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[mint])
}

/// Invokes Token-2022 `InitializeImmutableOwner` (`disc = 22`).
#[inline(never)]
pub fn spl_initialize_immutable_owner(
    token_program: &AccountInfo,
    token_account: &AccountInfo,
) -> ProgramResult {
    let data = [SPL_IX_INITIALIZE_IMMUTABLE_OWNER];
    let metas = [AccountMeta::writable(token_account.key())];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[token_account])
}

/// Invokes SPL Token / Token-2022 `InitializeAccount3` (`disc = 18`).
#[inline(never)]
pub fn spl_initialize_account3(
    token_program: &AccountInfo,
    token_account: &AccountInfo,
    mint: &AccountInfo,
    owner: &Pubkey,
) -> ProgramResult {
    let mut data = [0u8; 33];
    data[0] = SPL_IX_INITIALIZE_ACCOUNT3;
    data[1..33].copy_from_slice(owner);

    let metas = [
        AccountMeta::writable(token_account.key()),
        AccountMeta::readonly(mint.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[token_account, mint])
}

/// Invokes SPL Token / Token-2022 `MintToChecked` (`disc = 14`) signed by PDA `signers`.
#[inline(never)]
pub fn spl_mint_to_checked(
    token_program: &AccountInfo,
    mint: &AccountInfo,
    destination: &AccountInfo,
    mint_authority: &AccountInfo,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
) -> ProgramResult {
    let mut data = [0u8; 10];
    data[0] = SPL_IX_MINT_TO_CHECKED;
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;

    let metas = [
        AccountMeta::writable(mint.key()),
        AccountMeta::writable(destination.key()),
        AccountMeta::readonly_signer(mint_authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[mint, destination, mint_authority], signers)
}

/// Invokes SPL Token / Token-2022 `SetAuthority` (`disc = 6`) clearing `MintTokens` (`0`) to `None`.
#[inline(never)]
pub fn spl_revoke_mint_authority(
    token_program: &AccountInfo,
    mint: &AccountInfo,
    current_authority: &AccountInfo,
    signers: &[Signer],
) -> ProgramResult {
    let data = [SPL_IX_SET_AUTHORITY, 0u8, 0u8]; // AuthorityType::MintTokens = 0, COption::None = 0

    let metas = [
        AccountMeta::writable(mint.key()),
        AccountMeta::readonly_signer(current_authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[mint, current_authority], signers)
}

/// Invokes SPL Token / Token-2022 `TransferChecked` (`disc = 12`).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn spl_transfer_checked(
    token_program: &AccountInfo,
    source: &AccountInfo,
    mint: &AccountInfo,
    destination: &AccountInfo,
    authority: &AccountInfo,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
) -> ProgramResult {
    let mut data = [0u8; 10];
    data[0] = SPL_IX_TRANSFER_CHECKED;
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;

    let metas = [
        AccountMeta::writable(source.key()),
        AccountMeta::readonly(mint.key()),
        AccountMeta::writable(destination.key()),
        AccountMeta::readonly_signer(authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[source, mint, destination, authority], signers)
}
