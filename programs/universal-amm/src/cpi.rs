//! Zero-allocation Pinocchio CPI wrappers for System Program, SPL Token / Token-2022,
//! and canonical Associated Token Account verification.

use amm_abi::{
    seeds::{
        SPL_IX_INITIALIZE_ACCOUNT3, SPL_IX_INITIALIZE_IMMUTABLE_OWNER, SPL_IX_TRANSFER_CHECKED,
    },
    ProtocolError, SYSTEM_PROGRAM_ID,
};
use core::mem::MaybeUninit;
use pinocchio::{
    account_info::{AccountInfo, BorrowState},
    cpi::{invoke, invoke_signed, invoke_signed_unchecked},
    instruction::{Account, AccountMeta, Instruction, Signer},
    program_error::ProgramError,
    pubkey::{find_program_address, Pubkey},
};

use crate::error::AmmResult;

/// Canonical Associated Token Account Program ID (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`).
pub const ASSOCIATED_TOKEN_PROGRAM_ID: Pubkey = [
    0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83,
    0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
];

/// Maximum total CPI accounts supported in `TransferChecked` with `TransferHook` extra accounts (4 + 16).
const MAX_TRANSFER_CPI_ACCOUNTS: usize = 20;

/// Verifies that `ata` is the canonical Associated Token Account for `(owner, token_program, mint)`.
#[inline]
pub fn verify_canonical_ata(
    ata: &AccountInfo,
    owner: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
) -> AmmResult {
    let (expected, _) =
        find_program_address(&[owner, token_program, mint], &ASSOCIATED_TOKEN_PROGRAM_ID);
    if ata.key() != &expected {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    Ok(())
}

/// Creates a new account owned by `owner` via `system_program::CreateAccount`.
pub fn system_create_account(
    payer: &AccountInfo,
    new_account: &AccountInfo,
    system_program: &AccountInfo,
    lamports: u64,
    space: u64,
    owner: &Pubkey,
    signers: &[Signer],
) -> AmmResult {
    if system_program.key() != &SYSTEM_PROGRAM_ID {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let mut data = [0u8; 52];
    data[0..4].copy_from_slice(&0u32.to_le_bytes()); // CreateAccount = 0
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
    if signers.is_empty() {
        invoke(&ix, &[payer, new_account])?;
    } else {
        invoke_signed(&ix, &[payer, new_account], signers)?;
    }
    Ok(())
}

/// Transfers SOL lamports from `from` to `to` via `system_program::Transfer`.
pub fn system_transfer(
    from: &AccountInfo,
    to: &AccountInfo,
    system_program: &AccountInfo,
    lamports: u64,
) -> AmmResult {
    if lamports == 0 {
        return Ok(());
    }
    if system_program.key() != &SYSTEM_PROGRAM_ID {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let mut data = [0u8; 12];
    data[0..4].copy_from_slice(&2u32.to_le_bytes()); // Transfer = 2
    data[4..12].copy_from_slice(&lamports.to_le_bytes());

    let metas = [
        AccountMeta::writable_signer(from.key()),
        AccountMeta::writable(to.key()),
    ];
    let ix = Instruction {
        program_id: &SYSTEM_PROGRAM_ID,
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[from, to])?;
    Ok(())
}

/// Invokes SPL Token / Token-2022 `InitializeMint2` (discriminant `20`).
pub fn token_initialize_mint2(
    token_program: &AccountInfo,
    mint: &AccountInfo,
    decimals: u8,
    mint_authority: &Pubkey,
) -> AmmResult {
    // [20, decimals, mint_authority(32), freeze_authority_option=0] -> 35 bytes
    let mut data = [0u8; 35];
    data[0] = 20;
    data[1] = decimals;
    data[2..34].copy_from_slice(mint_authority);
    data[34] = 0;

    let metas = [AccountMeta::writable(mint.key())];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[mint])?;
    Ok(())
}

/// Invokes SPL Token-2022 `InitializeImmutableOwner` (discriminant `22`).
pub fn token_initialize_immutable_owner(
    token_program: &AccountInfo,
    account: &AccountInfo,
) -> AmmResult {
    let data = [SPL_IX_INITIALIZE_IMMUTABLE_OWNER];
    let metas = [AccountMeta::writable(account.key())];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[account])?;
    Ok(())
}

/// Invokes SPL Token / Token-2022 `InitializeAccount3` (discriminant `18`).
pub fn token_initialize_account3(
    token_program: &AccountInfo,
    account: &AccountInfo,
    mint: &AccountInfo,
    owner: &Pubkey,
) -> AmmResult {
    let mut data = [0u8; 33];
    data[0] = SPL_IX_INITIALIZE_ACCOUNT3;
    data[1..33].copy_from_slice(owner);

    let metas = [
        AccountMeta::writable(account.key()),
        AccountMeta::readonly(mint.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[account, mint])?;
    Ok(())
}

/// Invokes SPL Token `MintToChecked` (discriminant `14`).
pub fn token_mint_to_checked(
    token_program: &AccountInfo,
    mint: &AccountInfo,
    destination: &AccountInfo,
    authority: &AccountInfo,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
) -> AmmResult {
    if amount == 0 {
        return Ok(());
    }
    let mut data = [0u8; 10];
    data[0] = 14; // MintToChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;

    let metas = [
        AccountMeta::writable(mint.key()),
        AccountMeta::writable(destination.key()),
        AccountMeta::readonly_signer(authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[mint, destination, authority], signers)?;
    Ok(())
}

/// Invokes SPL Token `BurnChecked` (discriminant `15`).
pub fn token_burn_checked(
    token_program: &AccountInfo,
    account: &AccountInfo,
    mint: &AccountInfo,
    authority: &AccountInfo,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
) -> AmmResult {
    if amount == 0 {
        return Ok(());
    }
    let mut data = [0u8; 10];
    data[0] = 15; // BurnChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;

    let metas = [
        AccountMeta::writable(account.key()),
        AccountMeta::writable(mint.key()),
        AccountMeta::readonly_signer(authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    if signers.is_empty() {
        invoke(&ix, &[account, mint, authority])?;
    } else {
        invoke_signed(&ix, &[account, mint, authority], signers)?;
    }
    Ok(())
}

/// Invokes SPL Token / Token-2022 `TransferChecked` (discriminant `12`),
/// forwarding optional `TransferHook` extra accounts when non-empty.
#[allow(clippy::too_many_arguments)]
pub fn token_transfer_checked(
    token_program: &AccountInfo,
    source: &AccountInfo,
    mint: &AccountInfo,
    destination: &AccountInfo,
    authority: &AccountInfo,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
    extra_accounts: &[AccountInfo],
) -> AmmResult {
    if amount == 0 {
        return Ok(());
    }
    let mut data = [0u8; 10];
    data[0] = SPL_IX_TRANSFER_CHECKED;
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;

    if extra_accounts.is_empty() {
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
        if signers.is_empty() {
            invoke(&ix, &[source, mint, destination, authority])?;
        } else {
            invoke_signed(&ix, &[source, mint, destination, authority], signers)?;
        }
        return Ok(());
    }

    token_transfer_checked_with_extra(
        token_program,
        source,
        mint,
        destination,
        authority,
        &data,
        signers,
        extra_accounts,
    )
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn token_transfer_checked_with_extra(
    token_program: &AccountInfo,
    source: &AccountInfo,
    mint: &AccountInfo,
    destination: &AccountInfo,
    authority: &AccountInfo,
    data: &[u8; 10],
    signers: &[Signer],
    extra_accounts: &[AccountInfo],
) -> AmmResult {
    let total_accounts = 4 + extra_accounts.len();
    if total_accounts > MAX_TRANSFER_CPI_ACCOUNTS {
        return Err(ProtocolError::InvalidTransferHookAccountOrder.into());
    }

    const UNINIT_META: MaybeUninit<AccountMeta<'_>> = MaybeUninit::uninit();
    const UNINIT_ACC: MaybeUninit<Account<'_>> = MaybeUninit::uninit();
    let mut metas = [UNINIT_META; MAX_TRANSFER_CPI_ACCOUNTS];
    let mut cpi_accounts = [UNINIT_ACC; MAX_TRANSFER_CPI_ACCOUNTS];

    let fixed = [
        (source, true, false),
        (mint, false, false),
        (destination, true, false),
        (authority, false, true),
    ];
    let mut idx = 0usize;
    while idx < 4 {
        let (acc, writable, signer) = fixed[idx];
        let borrow_check = if writable {
            BorrowState::Borrowed
        } else {
            BorrowState::MutablyBorrowed
        };
        if acc.is_borrowed(borrow_check) {
            return Err(ProgramError::AccountBorrowFailed.into());
        }
        metas[idx].write(AccountMeta::new(acc.key(), writable, signer));
        cpi_accounts[idx].write(Account::from(acc));
        idx += 1;
    }

    let mut i = 0usize;
    while i < extra_accounts.len() {
        let acc = &extra_accounts[i];
        let writable = acc.is_writable();
        let borrow_check = if writable {
            BorrowState::Borrowed
        } else {
            BorrowState::MutablyBorrowed
        };
        if acc.is_borrowed(borrow_check) {
            return Err(ProgramError::AccountBorrowFailed.into());
        }
        metas[4 + i].write(AccountMeta::new(acc.key(), writable, false));
        cpi_accounts[4 + i].write(Account::from(acc));
        i += 1;
    }

    // SAFETY: `0..total_accounts` elements of `metas` and `cpi_accounts` were initialized above,
    // and borrow state was verified for each account before `invoke_signed_unchecked`.
    unsafe {
        let metas_slice =
            core::slice::from_raw_parts(metas.as_ptr() as *const AccountMeta<'_>, total_accounts);
        let accs_slice = core::slice::from_raw_parts(
            cpi_accounts.as_ptr() as *const Account<'_>,
            total_accounts,
        );
        let ix = Instruction {
            program_id: token_program.key(),
            accounts: metas_slice,
            data,
        };
        invoke_signed_unchecked(&ix, accs_slice, signers);
    }
    Ok(())
}

/// Invokes SPL Token / Token-2022 `CloseAccount` (discriminant `9`).
pub fn token_close_account(
    token_program: &AccountInfo,
    account: &AccountInfo,
    destination: &AccountInfo,
    owner: &AccountInfo,
    signers: &[Signer],
) -> AmmResult {
    let data = [9u8];
    let metas = [
        AccountMeta::writable(account.key()),
        AccountMeta::writable(destination.key()),
        AccountMeta::readonly_signer(owner.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[account, destination, owner], signers)?;
    Ok(())
}

/// Invokes Associated Token Program `CreateIdempotent` (discriminant `1`).
#[allow(clippy::too_many_arguments)]
pub fn ata_create_idempotent(
    payer: &AccountInfo,
    ata: &AccountInfo,
    owner: &AccountInfo,
    mint: &AccountInfo,
    system_program: &AccountInfo,
    token_program: &AccountInfo,
    associated_token_program: &AccountInfo,
) -> AmmResult {
    if associated_token_program.key() != &ASSOCIATED_TOKEN_PROGRAM_ID {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let metas = [
        AccountMeta::writable_signer(payer.key()),
        AccountMeta::writable(ata.key()),
        AccountMeta::readonly(owner.key()),
        AccountMeta::readonly(mint.key()),
        AccountMeta::readonly(system_program.key()),
        AccountMeta::readonly(token_program.key()),
    ];
    let ix = Instruction {
        program_id: &ASSOCIATED_TOKEN_PROGRAM_ID,
        accounts: &metas,
        data: &[1u8],
    };
    invoke(
        &ix,
        &[payer, ata, owner, mint, system_program, token_program],
    )?;
    Ok(())
}

/// Scans `trailing_accounts` for the canonical SPL Memo v2 program (`amm_abi::SPL_MEMO_PROGRAM_ID`).
#[inline]
pub fn find_memo_program<'a>(trailing_accounts: &'a [AccountInfo]) -> Option<&'a AccountInfo> {
    trailing_accounts
        .iter()
        .find(|acc| acc.key() == &amm_abi::SPL_MEMO_PROGRAM_ID)
}

/// Emits a `DEFAULT_SWAP_MEMO` CPI to SPL Memo v2 when `destination` requires incoming
/// `MemoTransfer` memos and `memo_program_opt` provides `SPL_MEMO_PROGRAM_ID`.
///
/// If `memo_program_opt` is `None` while `MemoTransfer` is active, returns `Ok(())` so the
/// subsequent Token-2022 `TransferChecked` deterministically reverts with `Custom(36)` (`NoMemo`).
pub fn maybe_emit_transfer_memo(
    token_program: &AccountInfo,
    destination: &AccountInfo,
    memo_program_opt: Option<&AccountInfo>,
) -> AmmResult {
    if !crate::firewall::account_requires_incoming_memo(destination, token_program) {
        return Ok(());
    }
    if let Some(memo) = memo_program_opt {
        if memo.key() == &amm_abi::SPL_MEMO_PROGRAM_ID {
            let ix = Instruction {
                program_id: memo.key(),
                accounts: &[],
                data: amm_abi::seeds::DEFAULT_SWAP_MEMO,
            };
            invoke(&ix, &[])?;
        }
    }
    Ok(())
}
