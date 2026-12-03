//! Fail-closed SPL & Token-2022 mint TLV parser and transfer-fee extractor (`TOKEN_2022_MATRIX.md`).

use amm_abi::{
    seeds::{MAX_MINT_DECIMALS, TOKEN_2022_TLV_START_OFFSET},
    support_mint_badge, token_2022_extension, ProtocolError, SupportMintBadge,
    SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, SUPPORT_MINT_SEED,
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

const BASE_MINT_LEN: usize = 82;
const BASE_SPL_VAULT_LEN: usize = 165;
const BASE_T22_IMMUTABLE_VAULT_LEN: usize = 170;
const VAULT_EXT_TRANSFER_FEE_LEN: usize = 12; // 4B TLV header + 8B TransferFeeAmount
const VAULT_EXT_TRANSFER_HOOK_LEN: usize = 5; // 4B TLV header + 1B TransferHookAccount
const VAULT_EXT_PAUSABLE_LEN: usize = 4; // 4B TLV header + 0B PausableAccount

const ACCOUNT_TYPE_MINT: u8 = 1;
const ACCOUNT_TYPE_ACCOUNT: u8 = 2;
const ACCOUNT_STATE_INITIALIZED: u8 = 1;
const ACCOUNT_STATE_FROZEN: u8 = 2;

const TRANSFER_FEE_CONFIG_LEN: usize = 108;
const MINT_CLOSE_AUTHORITY_LEN: usize = 32;
const INTEREST_BEARING_CONFIG_LEN: usize = 52;
const PERMANENT_DELEGATE_LEN: usize = 32;
const TRANSFER_HOOK_LEN: usize = 64;
const METADATA_POINTER_LEN: usize = 64;
const SCALED_UI_AMOUNT_LEN: usize = 56;
const PAUSABLE_CONFIG_LEN: usize = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ParsedMintExtensions {
    pub decimals: u8,
    pub has_transfer_fee: bool,
    pub required_vault_space: usize,
    pub required_badge_mask: u32,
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
    // M2 (`TRE-26`) deterministically rejects all non-revoked TransferHook mints;
    // `TRE-45` owns Phase-3 registry/sandbox execution.
    let _ = (hook_opt, sandboxed_opt_in);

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

    let parsed = inspect_mint_data(&data, is_token_2022)?;

    let has_badge = if parsed.required_badge_mask != 0 {
        let badge_acc = badge_opt.ok_or(ProtocolError::MissingSupportMintBadge)?;
        verify_support_mint_badge(badge_acc, mint.key(), parsed.required_badge_mask)?;
        true
    } else {
        false
    };

    Ok(MintInspection {
        is_token_2022,
        has_transfer_fee: parsed.has_transfer_fee,
        has_active_hook: false,
        has_badge,
        decimals: parsed.decimals,
        required_vault_space: parsed.required_vault_space,
    })
}

pub(crate) fn inspect_mint_data(
    data: &[u8],
    is_token_2022: bool,
) -> Result<ParsedMintExtensions, ProtocolError> {
    if data.len() < BASE_MINT_LEN || data[45] != ACCOUNT_STATE_INITIALIZED {
        return Err(ProtocolError::InvalidAccountDiscriminator);
    }
    let decimals = data[44];
    if decimals > MAX_MINT_DECIMALS {
        return Err(ProtocolError::InvalidFeeRateConfiguration);
    }

    if !is_token_2022 {
        if data.len() != BASE_MINT_LEN {
            return Err(ProtocolError::InvalidAccountDiscriminator);
        }
        return Ok(ParsedMintExtensions {
            decimals,
            has_transfer_fee: false,
            required_vault_space: BASE_SPL_VAULT_LEN,
            required_badge_mask: 0,
        });
    }

    let mut has_transfer_fee = false;
    let mut has_transfer_hook = false;
    let mut has_pausable = false;
    let mut has_interest_bearing = false;
    let mut has_scaled_ui = false;
    let mut required_badge_mask: u32 = 0;

    if data.len() > BASE_MINT_LEN {
        if data.len() < TOKEN_2022_TLV_START_OFFSET || data[165] != ACCOUNT_TYPE_MINT {
            return Err(ProtocolError::UnsupportedMintExtension);
        }
        let mut cursor = TOKEN_2022_TLV_START_OFFSET;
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
                token_2022_extension::TRANSFER_FEE_CONFIG => {
                    if val.len() < TRANSFER_FEE_CONFIG_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    has_transfer_fee = true;
                }
                token_2022_extension::MINT_CLOSE_AUTHORITY => {
                    if val.len() < MINT_CLOSE_AUTHORITY_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    if val[0..32] != [0u8; 32] {
                        required_badge_mask |= support_mint_badge::EXT_MASK_MINT_CLOSE;
                    }
                }
                token_2022_extension::CONFIDENTIAL_TRANSFER_MINT
                | token_2022_extension::CONFIDENTIAL_TRANSFER_FEE_CONFIG
                | token_2022_extension::CONFIDENTIAL_MINT_BURN => {
                    return Err(ProtocolError::MintConfidentialUnsupported);
                }
                token_2022_extension::DEFAULT_ACCOUNT_STATE => {
                    if val.len() != 1 {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    match val[0] {
                        ACCOUNT_STATE_INITIALIZED => {}
                        ACCOUNT_STATE_FROZEN => {
                            // Frozen default state requires freeze_authority (COption::Some tag = [1,0,0,0]).
                            if data[46..50] == [0u8; 4] {
                                return Err(ProtocolError::VaultFrozenOrUnthawed);
                            }
                            required_badge_mask |= support_mint_badge::EXT_MASK_DEFAULT_FROZEN;
                        }
                        _ => return Err(ProtocolError::UnsupportedMintExtension),
                    }
                }
                token_2022_extension::NON_TRANSFERABLE => {
                    return Err(ProtocolError::MintNonTransferable);
                }
                token_2022_extension::INTEREST_BEARING_CONFIG => {
                    if val.len() < INTEREST_BEARING_CONFIG_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    has_interest_bearing = true;
                }
                token_2022_extension::PERMANENT_DELEGATE => {
                    if val.len() < PERMANENT_DELEGATE_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    if val[0..32] != [0u8; 32] {
                        required_badge_mask |= support_mint_badge::EXT_MASK_PERMANENT_DELEGATE;
                    }
                }
                token_2022_extension::TRANSFER_HOOK => {
                    if val.len() < TRANSFER_HOOK_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    // Token-2022 vaults ALWAYS allocate TransferHookAccount (+5B) whenever
                    // TransferHook exists on the mint, even if permanently revoked.
                    has_transfer_hook = true;
                    let authority = &val[0..32];
                    let hook_program = &val[32..64];
                    if authority != [0u8; 32] || hook_program != [0u8; 32] {
                        return Err(ProtocolError::UnapprovedTransferHook);
                    }
                }
                token_2022_extension::METADATA_POINTER => {
                    if val.len() < METADATA_POINTER_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                }
                token_2022_extension::TOKEN_METADATA => {}
                token_2022_extension::GROUP_POINTER
                | token_2022_extension::TOKEN_GROUP
                | token_2022_extension::GROUP_MEMBER_POINTER
                | token_2022_extension::TOKEN_GROUP_MEMBER => {
                    required_badge_mask |= support_mint_badge::EXT_MASK_GROUP_MEMBER;
                }
                token_2022_extension::SCALED_UI_AMOUNT => {
                    if val.len() < SCALED_UI_AMOUNT_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    has_scaled_ui = true;
                }
                token_2022_extension::PAUSABLE => {
                    // PausableConfig layout: authority ([u8; 32] at 0..32) + paused (u8 at 32).
                    if val.len() < PAUSABLE_CONFIG_LEN {
                        return Err(ProtocolError::UnsupportedMintExtension);
                    }
                    if val[32] != 0 {
                        return Err(ProtocolError::MintCurrentlyPaused);
                    }
                    has_pausable = true;
                    required_badge_mask |= support_mint_badge::EXT_MASK_PAUSABLE;
                }
                _ => return Err(ProtocolError::UnsupportedMintExtension),
            }

            cursor = val_end;
        }
        // Fail closed on malformed non-zero trailing TLV fragments (< 4 bytes).
        if cursor < data.len() && cursor + 4 > data.len() && data[cursor..].iter().any(|&b| b != 0)
        {
            return Err(ProtocolError::UnsupportedMintExtension);
        }
    }

    if has_interest_bearing && has_scaled_ui {
        return Err(ProtocolError::ConflictingUiMultiplierExtensions);
    }

    let mut required_vault_space = BASE_T22_IMMUTABLE_VAULT_LEN;
    if has_transfer_fee {
        required_vault_space += VAULT_EXT_TRANSFER_FEE_LEN;
    }
    if has_transfer_hook {
        required_vault_space += VAULT_EXT_TRANSFER_HOOK_LEN;
    }
    if has_pausable {
        required_vault_space += VAULT_EXT_PAUSABLE_LEN;
    }

    Ok(ParsedMintExtensions {
        decimals,
        has_transfer_fee,
        required_vault_space,
        required_badge_mask,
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
    extract_active_transfer_fee_from_bytes(&data, current_epoch)
}

pub(crate) fn extract_active_transfer_fee_from_bytes(
    data: &[u8],
    current_epoch: u64,
) -> Result<TransferFeeConfig, ProtocolError> {
    if data.len() <= BASE_MINT_LEN {
        return Ok(TransferFeeConfig::NONE);
    }
    if data.len() < TOKEN_2022_TLV_START_OFFSET || data[165] != ACCOUNT_TYPE_MINT {
        return Err(ProtocolError::UnsupportedMintExtension);
    }
    let mut cursor = TOKEN_2022_TLV_START_OFFSET;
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
        if ext_type == token_2022_extension::TRANSFER_FEE_CONFIG {
            let val = &data[val_start..val_end];
            if val.len() < TRANSFER_FEE_CONFIG_LEN {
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
pub(crate) fn read_u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline(always)]
fn read_u64_le(b: &[u8]) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(b);
    u64::from_le_bytes(arr)
}

/// Returns `true` when `account` is a Token-2022 token account with an enabled
/// `MemoTransfer` (`require_incoming_transfer_memos != 0`) TLV extension.
pub fn account_requires_incoming_memo(account: &AccountInfo, token_program: &AccountInfo) -> bool {
    if token_program.key() != &SPL_TOKEN_2022_PROGRAM_ID {
        return false;
    }
    let Ok(data) = account.try_borrow_data() else {
        return false;
    };
    account_data_requires_incoming_memo(&data)
}

pub(crate) fn account_data_requires_incoming_memo(data: &[u8]) -> bool {
    if data.len() <= TOKEN_2022_TLV_START_OFFSET || data[165] != ACCOUNT_TYPE_ACCOUNT {
        return false;
    }
    let mut cursor = TOKEN_2022_TLV_START_OFFSET;
    while cursor + 4 <= data.len() {
        let ext_type = read_u16_le(&data[cursor..cursor + 2]);
        let ext_len = usize::from(read_u16_le(&data[cursor + 2..cursor + 4]));
        if ext_type == token_2022_extension::UNINITIALIZED {
            break;
        }
        let val_start = cursor + 4;
        let Some(val_end) = val_start.checked_add(ext_len) else {
            break;
        };
        if val_end > data.len() {
            break;
        }
        if ext_type == token_2022_extension::MEMO_TRANSFER {
            if ext_len >= 1 {
                return data[val_start] != 0;
            }
            return false;
        }
        cursor = val_end;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::account_data_requires_incoming_memo;
    use amm_abi::token_2022_extension;
    use std::{vec, vec::Vec};

    fn make_t22_account(account_type: u8, tlvs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut buf = vec![0u8; 166];
        buf[108] = 1; // initialized
        buf[165] = account_type;
        for (tag, val) in tlvs {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
            buf.extend_from_slice(val);
        }
        buf
    }

    #[test]
    fn account_data_requires_incoming_memo_handles_all_tlv_cases() {
        // Bare 165B SPL account and 166B Token-2022 header without TLV -> false.
        assert!(!account_data_requires_incoming_memo(&vec![0u8; 165]));
        let bare_t22 = make_t22_account(2, &[]);
        assert_eq!(bare_t22.len(), 166);
        assert!(!account_data_requires_incoming_memo(&bare_t22));

        // Mint AccountType (1) with MEMO_TRANSFER tag -> false.
        let mint_type = make_t22_account(1, &[(token_2022_extension::MEMO_TRANSFER, &[1])]);
        assert!(!account_data_requires_incoming_memo(&mint_type));

        // MEMO_TRANSFER enabled ([1]) -> true; disabled ([0]) -> false.
        let memo_on = make_t22_account(2, &[(token_2022_extension::MEMO_TRANSFER, &[1])]);
        assert!(account_data_requires_incoming_memo(&memo_on));

        let memo_off = make_t22_account(2, &[(token_2022_extension::MEMO_TRANSFER, &[0])]);
        assert!(!account_data_requires_incoming_memo(&memo_off));

        // MEMO_TRANSFER preceded by IMMUTABLE_OWNER -> true.
        let chained = make_t22_account(
            2,
            &[
                (token_2022_extension::IMMUTABLE_OWNER, &[]),
                (token_2022_extension::MEMO_TRANSFER, &[1]),
            ],
        );
        assert!(account_data_requires_incoming_memo(&chained));

        // Stops at UNINITIALIZED (0).
        let after_uninit = make_t22_account(
            2,
            &[
                (token_2022_extension::UNINITIALIZED, &[]),
                (token_2022_extension::MEMO_TRANSFER, &[1]),
            ],
        );
        assert!(!account_data_requires_incoming_memo(&after_uninit));

        // Zero-length MEMO_TRANSFER or truncated TLV -> false.
        let zero_len = make_t22_account(2, &[(token_2022_extension::MEMO_TRANSFER, &[])]);
        assert!(!account_data_requires_incoming_memo(&zero_len));

        let mut truncated = make_t22_account(2, &[]);
        truncated.extend_from_slice(&token_2022_extension::MEMO_TRANSFER.to_le_bytes());
        truncated.extend_from_slice(&4u16.to_le_bytes());
        truncated.push(1);
        assert!(!account_data_requires_incoming_memo(&truncated));
    }
}
