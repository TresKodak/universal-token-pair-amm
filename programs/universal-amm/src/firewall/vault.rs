//! Pool & escrow vault custody guards (`TOKEN_2022_MATRIX.md` §4.2).

use amm_abi::{
    seeds::TOKEN_2022_TLV_START_OFFSET, token_2022_extension, ProtocolError,
    SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID,
};
use pinocchio::{account_info::AccountInfo, pubkey::Pubkey};

use super::tlv::read_u16_le;

const BASE_ACCOUNT_LEN: usize = 165;
const MIN_T22_IMMUTABLE_ACCOUNT_LEN: usize = 170;
const ACCOUNT_TYPE_ACCOUNT: u8 = 2;
const ACCOUNT_STATE_INITIALIZED: u8 = 1;

/// Verifies vault ownership, initialization state, `ImmutableOwner`, and disabled `CpiGuard`
/// on Token-2022 vaults (`TOKEN_2022_MATRIX.md` §4.2).
pub fn verify_vault_guards(
    vault: &AccountInfo,
    mint: &AccountInfo,
    token_program: &AccountInfo,
    pool_authority: &Pubkey,
    is_token_2022: bool,
) -> Result<(), ProtocolError> {
    let expected_program = if is_token_2022 {
        &SPL_TOKEN_2022_PROGRAM_ID
    } else {
        &SPL_TOKEN_PROGRAM_ID
    };
    if token_program.key() != expected_program || !vault.is_owned_by(token_program.key()) {
        return Err(ProtocolError::InvalidTokenProgram);
    }
    let data = vault
        .try_borrow_data()
        .map_err(|_| ProtocolError::InvalidAccountOwner)?;
    verify_vault_data(&data, mint.key(), pool_authority, is_token_2022)
}

pub(crate) fn verify_vault_data(
    data: &[u8],
    mint_key: &Pubkey,
    pool_authority: &Pubkey,
    is_token_2022: bool,
) -> Result<(), ProtocolError> {
    if data.len() < BASE_ACCOUNT_LEN {
        return Err(ProtocolError::InvalidAccountDiscriminator);
    }
    if !is_token_2022 && data.len() != BASE_ACCOUNT_LEN {
        return Err(ProtocolError::InvalidAccountDiscriminator);
    }
    if &data[0..32] != mint_key || &data[32..64] != pool_authority {
        return Err(ProtocolError::InvalidPdaDerivation);
    }
    if data[108] != ACCOUNT_STATE_INITIALIZED {
        return Err(ProtocolError::VaultFrozenOrUnthawed);
    }
    if is_token_2022 {
        if data.len() < MIN_T22_IMMUTABLE_ACCOUNT_LEN || data[165] != ACCOUNT_TYPE_ACCOUNT {
            return Err(ProtocolError::VaultImmutableOwnerMissing);
        }
        let mut cursor = TOKEN_2022_TLV_START_OFFSET;
        let mut has_immutable_owner = false;
        while cursor + 4 <= data.len() {
            let ext_type = read_u16_le(&data[cursor..cursor + 2]);
            let ext_len = usize::from(read_u16_le(&data[cursor + 2..cursor + 4]));
            if ext_type == token_2022_extension::UNINITIALIZED {
                break;
            }
            let val_start = cursor + 4;
            let val_end = val_start
                .checked_add(ext_len)
                .ok_or(ProtocolError::UnsupportedMintExtension)?;
            if val_end > data.len() {
                return Err(ProtocolError::UnsupportedMintExtension);
            }
            let val = &data[val_start..val_end];

            match ext_type {
                token_2022_extension::IMMUTABLE_OWNER => {
                    has_immutable_owner = true;
                }
                token_2022_extension::CPI_GUARD => {
                    // PDA vaults sign exclusively via invoke_signed CPIs, so CpiGuard must be absent/disabled.
                    if val.is_empty() || val[0] != 0 {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                }
                _ => {}
            }
            cursor = val_end;
        }
        if !has_immutable_owner {
            return Err(ProtocolError::VaultImmutableOwnerMissing);
        }
    }
    Ok(())
}
