//! SPL & Token-2022 compatibility firewall (`TOKEN_2022_MATRIX.md`).
//!
//! For Wave 2A (`TRE-25`), implements SPL + Tier-1 Token-2022 (`TransferFeeConfig`,
//! `ImmutableOwner`, fail-closed Tier-3 / unknown TLV checks) with the exact public
//! interface consumed by Wave 2B (`TRE-26`).

use amm_abi::{
    seeds::{MAX_MINT_DECIMALS, TOKEN_2022_TLV_START_OFFSET},
    support_mint_badge, token_2022_extension, verified_hook_registry, ProtocolError,
    SupportMintBadge, VerifiedHookRegistryEntry, SPL_TOKEN_2022_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID, SUPPORT_MINT_SEED, VERIFIED_HOOK_SEED,
};
use amm_math::TransferFeeConfig;
use pinocchio::{
    account_info::AccountInfo,
    pubkey::{find_program_address, Pubkey},
};

/// Result of inspecting a mint account against the Three-Tier Token-2022 Firewall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintInspection {
    pub is_token_2022: bool,
    pub has_transfer_fee: bool,
    pub has_active_hook: bool,
    pub has_badge: bool,
    pub decimals: u8,
    pub required_vault_space: usize,
}

/// Inspects a mint account and enforces Token-2022 firewall admission rules.
pub fn inspect_mint(
    mint: &AccountInfo,
    token_program: &AccountInfo,
    badge_opt: Option<&AccountInfo>,
    hook_opt: Option<&AccountInfo>,
    sandboxed_opt_in: bool,
    _clock_unix_timestamp: i64,
) -> Result<MintInspection, ProtocolError> {
    let tp_key = token_program.key();
    let is_token_2022 = if tp_key == &SPL_TOKEN_PROGRAM_ID {
        false
    } else if tp_key == &SPL_TOKEN_2022_PROGRAM_ID {
        true
    } else {
        return Err(ProtocolError::InvalidTokenProgram);
    };

    if !mint.is_owned_by(tp_key) {
        return Err(ProtocolError::InvalidTokenProgram);
    }

    let data = mint
        .try_borrow_data()
        .map_err(|_| ProtocolError::InvalidAccountOwner)?;
    if data.len() < 82 || data[45] != 1 {
        return Err(ProtocolError::InvalidAccountDiscriminator);
    }
    let decimals = data[44];
    if decimals > MAX_MINT_DECIMALS {
        return Err(ProtocolError::InvalidFeeRateConfiguration);
    }

    if !is_token_2022 {
        if data.len() != 82 {
            return Err(ProtocolError::InvalidAccountDiscriminator);
        }
        return Ok(MintInspection {
            is_token_2022: false,
            has_transfer_fee: false,
            has_active_hook: false,
            has_badge: false,
            decimals,
            required_vault_space: 165,
        });
    }

    // Token-2022 vault always carries AccountType (1B) + ImmutableOwner TLV (4B) = 170B base.
    let mut required_vault_space = 170usize;
    let mut has_transfer_fee = false;
    let mut has_active_hook = false;
    let mut has_interest_bearing = false;
    let mut has_scaled_ui = false;
    let mut required_badge_mask: u32 = 0;

    if data.len() > 82 {
        if data.len() < TOKEN_2022_TLV_START_OFFSET || data[165] != 1 {
            return Err(ProtocolError::UnsupportedMintExtension);
        }
        let mut cursor = TOKEN_2022_TLV_START_OFFSET;
        while cursor + 4 <= data.len() {
            let ext_type = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
            let ext_len = usize::from(u16::from_le_bytes([data[cursor + 2], data[cursor + 3]]));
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
                token_2022_extension::TRANSFER_FEE_CONFIG => {
                    has_transfer_fee = true;
                    required_vault_space += 12; // 4B TLV header + 8B TransferFeeAmount
                }
                token_2022_extension::MINT_CLOSE_AUTHORITY => {
                    if val.len() >= 32 && val[0..32] != [0u8; 32] {
                        required_badge_mask |= support_mint_badge::EXT_MASK_MINT_CLOSE;
                    }
                }
                token_2022_extension::CONFIDENTIAL_TRANSFER_MINT
                | token_2022_extension::CONFIDENTIAL_TRANSFER_FEE_CONFIG
                | token_2022_extension::CONFIDENTIAL_MINT_BURN => {
                    return Err(ProtocolError::MintConfidentialUnsupported);
                }
                token_2022_extension::DEFAULT_ACCOUNT_STATE => {
                    if val.is_empty() {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    if val[0] == 2 {
                        // AccountState::Frozen requires freeze authority and SupportMintBadge.
                        if data[46..50] == [0u8; 4] {
                            return Err(ProtocolError::VaultFrozenOrUnthawed);
                        }
                        required_badge_mask |= support_mint_badge::EXT_MASK_DEFAULT_FROZEN;
                    }
                }
                token_2022_extension::NON_TRANSFERABLE => {
                    return Err(ProtocolError::MintNonTransferable);
                }
                token_2022_extension::INTEREST_BEARING_CONFIG => {
                    has_interest_bearing = true;
                }
                token_2022_extension::PERMANENT_DELEGATE => {
                    if val.len() >= 32 && val[0..32] != [0u8; 32] {
                        required_badge_mask |= support_mint_badge::EXT_MASK_PERMANENT_DELEGATE;
                    }
                }
                token_2022_extension::TRANSFER_HOOK => {
                    if val.len() < 64 {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    let authority = &val[0..32];
                    let hook_program = &val[32..64];
                    if authority != [0u8; 32] || hook_program != [0u8; 32] {
                        has_active_hook = true;
                        required_vault_space += 5; // 4B TLV header + 1B TransferHookAccount
                        if !sandboxed_opt_in {
                            let hook_entry_acc =
                                hook_opt.ok_or(ProtocolError::UnapprovedTransferHook)?;
                            verify_hook_registry_entry(hook_entry_acc, hook_program)?;
                        }
                    }
                }
                token_2022_extension::METADATA_POINTER | token_2022_extension::TOKEN_METADATA => {}
                token_2022_extension::GROUP_POINTER
                | token_2022_extension::TOKEN_GROUP
                | token_2022_extension::GROUP_MEMBER_POINTER
                | token_2022_extension::TOKEN_GROUP_MEMBER => {
                    required_badge_mask |= support_mint_badge::EXT_MASK_GROUP_MEMBER;
                }
                token_2022_extension::SCALED_UI_AMOUNT => {
                    has_scaled_ui = true;
                }
                token_2022_extension::PAUSABLE => {
                    if val.is_empty() {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    if val[0] != 0 {
                        return Err(ProtocolError::MintCurrentlyPaused);
                    }
                    required_vault_space += 4; // 4B TLV header + 0B PausableAccount
                    required_badge_mask |= support_mint_badge::EXT_MASK_PAUSABLE;
                }
                _ => return Err(ProtocolError::UnsupportedMintExtension),
            }

            cursor = val_end;
        }
    }

    if has_interest_bearing && has_scaled_ui {
        return Err(ProtocolError::ConflictingUiMultiplierExtensions);
    }

    let has_badge = if required_badge_mask != 0 {
        let badge_acc = badge_opt.ok_or(ProtocolError::MissingSupportMintBadge)?;
        verify_support_mint_badge(badge_acc, mint.key(), required_badge_mask)?;
        true
    } else {
        false
    };

    Ok(MintInspection {
        is_token_2022: true,
        has_transfer_fee,
        has_active_hook,
        has_badge,
        decimals,
        required_vault_space,
    })
}

fn verify_support_mint_badge(
    badge_acc: &AccountInfo,
    mint_key: &Pubkey,
    required_mask: u32,
) -> Result<(), ProtocolError> {
    if !badge_acc.is_owned_by(&crate::ID) {
        return Err(ProtocolError::MissingSupportMintBadge);
    }
    let (expected_pda, _) = find_program_address(&[SUPPORT_MINT_SEED, mint_key], &crate::ID);
    if badge_acc.key() != &expected_pda {
        return Err(ProtocolError::InvalidPdaDerivation);
    }
    let data = badge_acc
        .try_borrow_data()
        .map_err(|_| ProtocolError::InvalidAccountOwner)?;
    let badge = SupportMintBadge::from_bytes(&data).map_err(|e| e.to_protocol_error())?;
    if &badge.mint != mint_key {
        return Err(ProtocolError::InvalidPdaDerivation);
    }
    if badge.status != support_mint_badge::STATUS_ACTIVE
        || (badge.approved_extensions_mask & required_mask) != required_mask
    {
        return Err(ProtocolError::RevokedSupportMintBadge);
    }
    Ok(())
}

fn verify_hook_registry_entry(
    hook_acc: &AccountInfo,
    hook_program_bytes: &[u8],
) -> Result<(), ProtocolError> {
    if hook_program_bytes == [0u8; 32] {
        return Err(ProtocolError::UnapprovedTransferHook);
    }
    if !hook_acc.is_owned_by(&crate::ID) {
        return Err(ProtocolError::UnapprovedTransferHook);
    }
    let (expected_pda, _) =
        find_program_address(&[VERIFIED_HOOK_SEED, hook_program_bytes], &crate::ID);
    if hook_acc.key() != &expected_pda {
        return Err(ProtocolError::InvalidPdaDerivation);
    }
    let data = hook_acc
        .try_borrow_data()
        .map_err(|_| ProtocolError::InvalidAccountOwner)?;
    let entry = VerifiedHookRegistryEntry::from_bytes(&data).map_err(|e| e.to_protocol_error())?;
    if entry.hook_program_id != hook_program_bytes
        || entry.status != verified_hook_registry::STATUS_VERIFIED
    {
        return Err(ProtocolError::UnapprovedTransferHook);
    }
    Ok(())
}

/// Verifies vault ownership, initialization state, and `ImmutableOwner` on Token-2022 vaults.
pub fn verify_vault_guards(
    vault: &AccountInfo,
    mint: &AccountInfo,
    token_program: &AccountInfo,
    pool_authority: &Pubkey,
    is_token_2022: bool,
) -> Result<(), ProtocolError> {
    if !vault.is_owned_by(token_program.key()) {
        return Err(ProtocolError::InvalidTokenProgram);
    }
    let data = vault
        .try_borrow_data()
        .map_err(|_| ProtocolError::InvalidAccountOwner)?;
    if data.len() < 165 {
        return Err(ProtocolError::InvalidAccountDiscriminator);
    }
    if &data[0..32] != mint.key() || &data[32..64] != pool_authority {
        return Err(ProtocolError::InvalidPdaDerivation);
    }
    if data[108] != 1 {
        return Err(ProtocolError::VaultFrozenOrUnthawed);
    }
    if is_token_2022 {
        if data.len() < 170 || data[165] != 2 {
            return Err(ProtocolError::VaultImmutableOwnerMissing);
        }
        let mut cursor = TOKEN_2022_TLV_START_OFFSET;
        let mut has_immutable_owner = false;
        while cursor + 4 <= data.len() {
            let ext_type = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
            let ext_len = usize::from(u16::from_le_bytes([data[cursor + 2], data[cursor + 3]]));
            if ext_type == token_2022_extension::UNINITIALIZED {
                break;
            }
            let val_end = cursor + 4 + ext_len;
            if val_end > data.len() {
                break;
            }
            if ext_type == token_2022_extension::IMMUTABLE_OWNER {
                has_immutable_owner = true;
                break;
            }
            cursor = val_end;
        }
        if !has_immutable_owner {
            return Err(ProtocolError::VaultImmutableOwnerMissing);
        }
    }
    Ok(())
}

/// Extracts the active epoch `TransferFeeConfig` from a Token-2022 mint,
/// returning `TransferFeeConfig::NONE` for SPL or bare Token-2022 mints.
pub fn extract_active_transfer_fee(
    mint: &AccountInfo,
    current_epoch: u64,
) -> Result<TransferFeeConfig, ProtocolError> {
    if !mint.is_owned_by(&SPL_TOKEN_2022_PROGRAM_ID) {
        return Ok(TransferFeeConfig::NONE);
    }
    let data = mint
        .try_borrow_data()
        .map_err(|_| ProtocolError::InvalidAccountOwner)?;
    if data.len() <= TOKEN_2022_TLV_START_OFFSET {
        return Ok(TransferFeeConfig::NONE);
    }
    let mut cursor = TOKEN_2022_TLV_START_OFFSET;
    while cursor + 4 <= data.len() {
        let ext_type = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
        let ext_len = usize::from(u16::from_le_bytes([data[cursor + 2], data[cursor + 3]]));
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
        if ext_type == token_2022_extension::TRANSFER_FEE_CONFIG {
            let val = &data[val_start..val_end];
            if val.len() < 108 {
                return Err(ProtocolError::UnsupportedMintExtension);
            }
            // TransferFeeConfig (108B):
            //   0..64  authorities, 64..72 withheld_amount
            //  72..90  older_transfer_fee (epoch: u64, maximum_fee: u64, bps: u16)
            //  90..108 newer_transfer_fee (epoch: u64, maximum_fee: u64, bps: u16)
            let newer_epoch = read_u64_le(&val[90..98]);
            let (max_fee, bps) = if current_epoch >= newer_epoch {
                (read_u64_le(&val[98..106]), read_u16_le(&val[106..108]))
            } else {
                (read_u64_le(&val[80..88]), read_u16_le(&val[88..90]))
            };
            return TransferFeeConfig::new(bps, max_fee)
                .map_err(|_| ProtocolError::InvalidFeeRateConfiguration);
        }
        cursor = val_end;
    }
    Ok(TransferFeeConfig::NONE)
}

#[inline(always)]
fn read_u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline(always)]
fn read_u64_le(b: &[u8]) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(b);
    u64::from_le_bytes(arr)
}
