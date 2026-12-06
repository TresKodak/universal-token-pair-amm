//! Zero-network SPL Token & Token-2022 TLV deserialization (`TOKEN_2022_MATRIX.md`).

use amm_abi::{
    seeds::{MAX_MINT_DECIMALS, TOKEN_2022_TLV_START_OFFSET},
    token_2022_extension, SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID,
};
use amm_math::TransferFeeConfig;

use crate::types::{BridgeAccountMeta, RawKey, UniversalAmmError};

const BASE_MINT_LEN: usize = 82;
const BASE_TOKEN_ACCOUNT_LEN: usize = 165;
const ACCOUNT_TYPE_MINT: u8 = 1;
const ACCOUNT_TYPE_ACCOUNT: u8 = 2;
const TRANSFER_FEE_CONFIG_LEN: usize = 108;
const TRANSFER_HOOK_LEN: usize = 64;
const PAUSABLE_CONFIG_LEN: usize = 33;
const INTEREST_BEARING_CONFIG_LEN: usize = 52;
const SCALED_UI_AMOUNT_LEN: usize = 56;

/// Epoch-parameterized fee schedule from `TransferFeeConfig`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferFeeScheduleEntry {
    pub epoch: u64,
    pub maximum_fee: u64,
    pub basis_points: u16,
}

/// Both `older` and `newer` schedules stored on a Token-2022 `TransferFeeConfig` mint.
///
/// Storing both schedules during `update()` allows `quote()` to evaluate epoch transitions
/// deterministically from `ClockRef::epoch` with zero network I/O.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MintTransferFeeSchedule {
    pub older: TransferFeeScheduleEntry,
    pub newer: TransferFeeScheduleEntry,
}

impl MintTransferFeeSchedule {
    #[inline]
    pub fn active_config_for_epoch(
        &self,
        current_epoch: u64,
    ) -> Result<TransferFeeConfig, UniversalAmmError> {
        let entry = if current_epoch >= self.newer.epoch {
            &self.newer
        } else {
            &self.older
        };
        Ok(TransferFeeConfig::new(
            entry.basis_points,
            entry.maximum_fee,
        )?)
    }
}

/// Cached Token / Token-2022 mint metadata parsed during `update()`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedMintState {
    pub decimals: u8,
    pub is_token_2022: bool,
    pub transfer_fee: Option<MintTransferFeeSchedule>,
    pub hook_program_id: Option<RawKey>,
    pub has_active_or_updatable_hook: bool,
    pub is_paused: bool,
    pub has_interest_bearing: bool,
    pub has_scaled_ui_amount: bool,
    pub conflicting_ui_multipliers: bool,
    pub has_tier3_blocked_extension: bool,
}

impl ParsedMintState {
    #[inline]
    pub fn transfer_fee_for_epoch(
        &self,
        current_epoch: u64,
    ) -> Result<TransferFeeConfig, UniversalAmmError> {
        match &self.transfer_fee {
            Some(schedule) => schedule.active_config_for_epoch(current_epoch),
            None => Ok(TransferFeeConfig::NONE),
        }
    }
}

#[inline]
fn read_u16_le(slice: &[u8]) -> u16 {
    u16::from_le_bytes([slice[0], slice[1]])
}

#[inline]
fn read_u64_le(slice: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    u64::from_le_bytes(buf)
}

#[inline]
fn read_pubkey(slice: &[u8]) -> RawKey {
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    out
}

/// Parses an SPL Token or Token-2022 mint account from raw bytes and owner program.
pub fn parse_mint_state(data: &[u8], owner: &RawKey) -> Result<ParsedMintState, UniversalAmmError> {
    let is_token_2022 = if owner == &SPL_TOKEN_PROGRAM_ID {
        false
    } else if owner == &SPL_TOKEN_2022_PROGRAM_ID {
        true
    } else {
        return Err(UniversalAmmError::InvalidMintData(
            "mint owner is neither SPL Token nor Token-2022",
        ));
    };

    if data.len() < BASE_MINT_LEN || data[45] != 1 {
        return Err(UniversalAmmError::InvalidMintData(
            "mint buffer uninitialized or truncated",
        ));
    }
    let decimals = data[44];
    if decimals > MAX_MINT_DECIMALS {
        return Err(UniversalAmmError::InvalidMintData(
            "mint decimals exceed protocol ceiling",
        ));
    }

    if !is_token_2022 {
        if data.len() != BASE_MINT_LEN {
            return Err(UniversalAmmError::InvalidMintData(
                "legacy SPL mint must be 82 bytes",
            ));
        }
        return Ok(ParsedMintState {
            decimals,
            is_token_2022: false,
            ..ParsedMintState::default()
        });
    }

    let mut state = ParsedMintState {
        decimals,
        is_token_2022: true,
        ..ParsedMintState::default()
    };

    if data.len() <= BASE_MINT_LEN {
        return Ok(state);
    }
    if data.len() < TOKEN_2022_TLV_START_OFFSET || data[165] != ACCOUNT_TYPE_MINT {
        return Err(UniversalAmmError::InvalidMintData(
            "malformed Token-2022 mint extension header",
        ));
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
            .ok_or(UniversalAmmError::InvalidMintData("TLV length overflow"))?;
        if val_end > data.len() {
            return Err(UniversalAmmError::InvalidMintData(
                "truncated Token-2022 mint TLV entry",
            ));
        }
        let val = &data[val_start..val_end];

        match ext_type {
            token_2022_extension::TRANSFER_FEE_CONFIG => {
                if val.len() < TRANSFER_FEE_CONFIG_LEN {
                    return Err(UniversalAmmError::InvalidMintData(
                        "truncated TransferFeeConfig TLV",
                    ));
                }
                let older = TransferFeeScheduleEntry {
                    epoch: read_u64_le(&val[72..80]),
                    maximum_fee: read_u64_le(&val[80..88]),
                    basis_points: read_u16_le(&val[88..90]),
                };
                let newer = TransferFeeScheduleEntry {
                    epoch: read_u64_le(&val[90..98]),
                    maximum_fee: read_u64_le(&val[98..106]),
                    basis_points: read_u16_le(&val[106..108]),
                };
                // Validate both schedules eagerly against MAX_TRANSFER_FEE_BASIS_POINTS.
                let _ = TransferFeeConfig::new(older.basis_points, older.maximum_fee)?;
                let _ = TransferFeeConfig::new(newer.basis_points, newer.maximum_fee)?;
                state.transfer_fee = Some(MintTransferFeeSchedule { older, newer });
            }
            token_2022_extension::TRANSFER_HOOK => {
                if val.len() < TRANSFER_HOOK_LEN {
                    return Err(UniversalAmmError::InvalidMintData(
                        "truncated TransferHook TLV",
                    ));
                }
                let authority = &val[0..32];
                let hook_prog = &val[32..64];
                if authority != [0u8; 32] || hook_prog != [0u8; 32] {
                    state.has_active_or_updatable_hook = true;
                    if hook_prog != [0u8; 32] {
                        state.hook_program_id = Some(read_pubkey(hook_prog));
                    }
                }
            }
            token_2022_extension::PAUSABLE => {
                if val.len() < PAUSABLE_CONFIG_LEN {
                    return Err(UniversalAmmError::InvalidMintData("truncated Pausable TLV"));
                }
                if val[32] != 0 {
                    state.is_paused = true;
                }
            }
            token_2022_extension::INTEREST_BEARING_CONFIG => {
                if val.len() < INTEREST_BEARING_CONFIG_LEN {
                    return Err(UniversalAmmError::InvalidMintData(
                        "truncated InterestBearingConfig TLV",
                    ));
                }
                state.has_interest_bearing = true;
            }
            token_2022_extension::SCALED_UI_AMOUNT => {
                if val.len() < SCALED_UI_AMOUNT_LEN {
                    return Err(UniversalAmmError::InvalidMintData(
                        "truncated ScaledUiAmount TLV",
                    ));
                }
                state.has_scaled_ui_amount = true;
            }
            token_2022_extension::NON_TRANSFERABLE
            | token_2022_extension::CONFIDENTIAL_TRANSFER_MINT
            | token_2022_extension::CONFIDENTIAL_TRANSFER_FEE_CONFIG
            | token_2022_extension::CONFIDENTIAL_MINT_BURN => {
                state.has_tier3_blocked_extension = true;
            }
            token_2022_extension::MINT_CLOSE_AUTHORITY
            | token_2022_extension::DEFAULT_ACCOUNT_STATE
            | token_2022_extension::PERMANENT_DELEGATE
            | token_2022_extension::METADATA_POINTER
            | token_2022_extension::TOKEN_METADATA
            | token_2022_extension::GROUP_POINTER
            | token_2022_extension::TOKEN_GROUP
            | token_2022_extension::GROUP_MEMBER_POINTER
            | token_2022_extension::TOKEN_GROUP_MEMBER => {}
            _ => {
                // Fail closed on unrecognized extension types per TOKEN_2022_MATRIX.md §1.
                state.has_tier3_blocked_extension = true;
            }
        }
        cursor = val_end;
    }

    if cursor < data.len() && cursor + 4 > data.len() && data[cursor..].iter().any(|&b| b != 0) {
        return Err(UniversalAmmError::InvalidMintData(
            "malformed trailing Token-2022 mint TLV fragment",
        ));
    }

    if state.has_interest_bearing && state.has_scaled_ui_amount {
        state.conflicting_ui_multipliers = true;
    }

    Ok(state)
}

/// Parses `(mint, amount, requires_incoming_memo)` from an SPL Token or Token-2022 account.
pub fn parse_token_account_fields(
    data: &[u8],
    owner: &RawKey,
) -> Result<(RawKey, u64, bool), UniversalAmmError> {
    let is_token_2022 = if owner == &SPL_TOKEN_PROGRAM_ID {
        false
    } else if owner == &SPL_TOKEN_2022_PROGRAM_ID {
        true
    } else {
        return Err(UniversalAmmError::InvalidTokenAccountData(
            "token account owner is neither SPL Token nor Token-2022",
        ));
    };

    if data.len() < BASE_TOKEN_ACCOUNT_LEN {
        return Err(UniversalAmmError::InvalidTokenAccountData(
            "token account shorter than 165 bytes",
        ));
    }

    let mint = read_pubkey(&data[0..32]);
    let amount = read_u64_le(&data[64..72]);
    let requires_memo = if is_token_2022 {
        account_data_requires_incoming_memo(data)
    } else {
        false
    };

    Ok((mint, amount, requires_memo))
}

/// Returns `true` when raw Token-2022 token account bytes enforce `MemoTransfer` (`ext = 8`).
///
/// Mirrors `programs/universal-amm/src/firewall/tlv.rs::account_data_requires_incoming_memo`
/// byte-for-byte.
pub fn account_data_requires_incoming_memo(data: &[u8]) -> bool {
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
            return ext_len >= 1 && data[val_start] != 0;
        }
        cursor = val_end;
    }
    false
}

/// Parses static `ExtraAccountMeta` entries (`discriminator == 0`) from an `ExtraAccountMetaList`
/// account (`["extra-account-metas", mint]` PDA owned by `hook_program_id`), returning
/// `[hook_program_id, extra_metas_pda, ...resolved_static_accounts]` when non-empty.
pub fn parse_static_extra_account_metas(
    extra_metas_data: &[u8],
    extra_metas_pda: &RawKey,
    hook_program_id: &RawKey,
) -> Vec<BridgeAccountMeta> {
    // SplPod `ExtraAccountMetaList` layout:
    //   0..8   instruction discriminator ("spl-transfer-hook-interface:execute" hash)
    //   8..12  data_len (u32 LE)
    //  12..16  count (u32 LE)
    //  16..    count * 35B `ExtraAccountMeta` (`discriminator: u8`, `address_config: [u8; 32]`, `is_signer: u8`, `is_writable: u8`)
    if extra_metas_data.len() < 16 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([
        extra_metas_data[12],
        extra_metas_data[13],
        extra_metas_data[14],
        extra_metas_data[15],
    ]) as usize;
    const ITEM_SIZE: usize = 35;
    if count > 16 || extra_metas_data.len() < 16 + count * ITEM_SIZE {
        return Vec::new();
    }

    let mut metas = Vec::with_capacity(2 + count);
    metas.push(BridgeAccountMeta::new_readonly(*hook_program_id, false));
    metas.push(BridgeAccountMeta::new_readonly(*extra_metas_pda, false));

    for idx in 0..count {
        let base = 16 + idx * ITEM_SIZE;
        let disc = extra_metas_data[base];
        // Discriminator 0 = literal static Pubkey in `address_config` (bytes 1..33).
        // Seed-based PDAs (disc == 1) require full instruction context and are skipped here.
        if disc != 0 {
            return Vec::new();
        }
        let pubkey = read_pubkey(&extra_metas_data[base + 1..base + 33]);
        let is_signer = extra_metas_data[base + 33] != 0;
        let is_writable = extra_metas_data[base + 34] != 0;
        metas.push(BridgeAccountMeta {
            pubkey,
            is_signer,
            is_writable,
        });
    }

    metas
}
