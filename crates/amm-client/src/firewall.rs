use amm_math::TransferFeeConfig;
use solana_address::Address;

use crate::pda::{SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID};

pub const BASE_MINT_LEN: usize = 82;
pub const BASE_SPL_ACCOUNT_LEN: usize = 165;
pub const TOKEN_2022_TLV_START_OFFSET: usize = 166;
pub const BASE_T22_IMMUTABLE_VAULT_LEN: usize = 170;

const ACCOUNT_TYPE_MINT: u8 = 1;
const ACCOUNT_TYPE_ACCOUNT: u8 = 2;
const ACCOUNT_STATE_INITIALIZED: u8 = 1;
const ACCOUNT_STATE_FROZEN: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenCompatibilityTier {
    Tier1PermissionlessNative,
    Tier2SandboxedOrBadge,
    Tier3HardBlocked,
}

pub mod ext_type {
    pub const UNINITIALIZED: u16 = 0;
    pub const TRANSFER_FEE_CONFIG: u16 = 1;
    pub const TRANSFER_FEE_AMOUNT: u16 = 2;
    pub const MINT_CLOSE_AUTHORITY: u16 = 3;
    pub const CONFIDENTIAL_TRANSFER_MINT: u16 = 4;
    pub const CONFIDENTIAL_TRANSFER_ACCOUNT: u16 = 5;
    pub const DEFAULT_ACCOUNT_STATE: u16 = 6;
    pub const IMMUTABLE_OWNER: u16 = 7;
    pub const MEMO_TRANSFER: u16 = 8;
    pub const NON_TRANSFERABLE: u16 = 9;
    pub const INTEREST_BEARING_CONFIG: u16 = 10;
    pub const CPI_GUARD: u16 = 11;
    pub const PERMANENT_DELEGATE: u16 = 12;
    pub const NON_TRANSFERABLE_ACCOUNT: u16 = 13;
    pub const TRANSFER_HOOK: u16 = 14;
    pub const TRANSFER_HOOK_ACCOUNT: u16 = 15;
    pub const CONFIDENTIAL_TRANSFER_FEE_CONFIG: u16 = 16;
    pub const CONFIDENTIAL_TRANSFER_FEE_AMOUNT: u16 = 17;
    pub const METADATA_POINTER: u16 = 18;
    pub const TOKEN_METADATA: u16 = 19;
    pub const GROUP_POINTER: u16 = 20;
    pub const TOKEN_GROUP: u16 = 21;
    pub const GROUP_MEMBER_POINTER: u16 = 22;
    pub const TOKEN_GROUP_MEMBER: u16 = 23;
    pub const CONFIDENTIAL_MINT_BURN: u16 = 24;
    pub const SCALED_UI_AMOUNT: u16 = 25;
    pub const PAUSABLE: u16 = 26;
    pub const PAUSABLE_ACCOUNT: u16 = 27;
}

pub mod badge_mask {
    pub const PERMANENT_DELEGATE: u16 = 1 << 0;
    pub const DEFAULT_FROZEN: u16 = 1 << 1;
    pub const PAUSABLE: u16 = 1 << 2;
    pub const MINT_CLOSE: u16 = 1 << 3;
    pub const GROUP_MEMBER: u16 = 1 << 4;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterestBearingInfo {
    pub rate_authority: Address,
    pub initialization_timestamp: i64,
    pub pre_update_average_rate_bps: i16,
    pub last_update_timestamp: i64,
    pub current_rate_bps: i16,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScaledUiAmountInfo {
    pub authority: Address,
    pub multiplier: f64,
    pub new_multiplier_effective_timestamp: i64,
    pub new_multiplier: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MintClassification {
    pub tier: TokenCompatibilityTier,
    pub is_token_2022: bool,
    pub decimals: u8,
    pub extensions: Vec<u16>,
    pub has_transfer_fee: bool,
    pub transfer_fee_config: TransferFeeConfig,
    pub has_active_or_updatable_hook: bool,
    pub has_revoked_transfer_hook: bool,
    pub hook_program_id: Option<Address>,
    pub hook_authority: Option<Address>,
    pub required_badge_mask: u16,
    pub required_vault_space: usize,
    pub interest_bearing_config: Option<InterestBearingInfo>,
    pub scaled_ui_amount_config: Option<ScaledUiAmountInfo>,
    pub ui_display_badge: String,
    pub block_reason_code: Option<u32>,
    pub block_reason: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenAccountInspection {
    pub is_token_2022: bool,
    pub mint: Address,
    pub owner: Address,
    pub amount: u64,
    pub state: u8,
    pub has_immutable_owner: bool,
    pub requires_incoming_transfer_memos: bool,
    pub cpi_guard_enabled: bool,
    pub extensions: Vec<u16>,
}

fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_i16_le(data: &[u8], offset: usize) -> i16 {
    i16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&data[offset..offset + 4]);
    u32::from_le_bytes(b)
}

fn read_u64_le(data: &[u8], offset: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(b)
}

fn read_i64_le(data: &[u8], offset: usize) -> i64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[offset..offset + 8]);
    i64::from_le_bytes(b)
}

fn read_f64_le(data: &[u8], offset: usize) -> f64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[offset..offset + 8]);
    f64::from_le_bytes(b)
}

fn read_address(data: &[u8], offset: usize) -> Address {
    let mut b = [0u8; 32];
    b.copy_from_slice(&data[offset..offset + 32]);
    Address::from(b)
}

fn is_all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}

type TlvEntries<'a> = Vec<(u16, &'a [u8])>;

fn parse_tlvs(
    data: &[u8],
    expected_account_type: u8,
) -> Result<TlvEntries<'_>, (u32, &'static str)> {
    if data.len() <= BASE_SPL_ACCOUNT_LEN {
        return Ok(Vec::new());
    }
    if data.len() < TOKEN_2022_TLV_START_OFFSET {
        return Err((6049, "UnsupportedMintExtension"));
    }
    if data[BASE_SPL_ACCOUNT_LEN] != expected_account_type {
        return Err((6049, "UnsupportedMintExtension"));
    }
    let mut out = Vec::new();
    let mut offset = TOKEN_2022_TLV_START_OFFSET;
    while offset < data.len() {
        if offset + 4 > data.len() {
            if is_all_zero(&data[offset..]) {
                break;
            }
            return Err((6049, "UnsupportedMintExtension"));
        }
        let ext = read_u16_le(data, offset);
        let len = read_u16_le(data, offset + 2) as usize;
        offset += 4;
        if ext == ext_type::UNINITIALIZED {
            break;
        }
        if offset + len > data.len() {
            return Err((6049, "UnsupportedMintExtension"));
        }
        out.push((ext, &data[offset..offset + len]));
        offset += len;
    }
    Ok(out)
}

fn blocked_mint_result(
    is_token_2022: bool,
    decimals: u8,
    extensions: Vec<u16>,
    code: u32,
    reason: &'static str,
) -> MintClassification {
    MintClassification {
        tier: TokenCompatibilityTier::Tier3HardBlocked,
        is_token_2022,
        decimals,
        extensions,
        has_transfer_fee: false,
        transfer_fee_config: TransferFeeConfig::default(),
        has_active_or_updatable_hook: false,
        has_revoked_transfer_hook: false,
        hook_program_id: None,
        hook_authority: None,
        required_badge_mask: 0,
        required_vault_space: BASE_T22_IMMUTABLE_VAULT_LEN,
        interest_bearing_config: None,
        scaled_ui_amount_config: None,
        ui_display_badge: format!("Blocked ({reason})"),
        block_reason_code: Some(code),
        block_reason: Some(reason),
    }
}

/// Fail-closed Token-2022 & SPL Token mint pre-flight classifier (`REQ-FW-002`, `REQ-FW-003`).
pub fn classify_mint_data(
    data: &[u8],
    owner_program: &Address,
    current_epoch: u64,
) -> MintClassification {
    let is_spl = *owner_program == SPL_TOKEN_PROGRAM_ID;
    let is_t22 = *owner_program == SPL_TOKEN_2022_PROGRAM_ID;
    if !is_spl && !is_t22 {
        return blocked_mint_result(false, 0, Vec::new(), 6042, "InvalidTokenProgram");
    }
    if data.len() < BASE_MINT_LEN || data[45] != 1 {
        return blocked_mint_result(is_t22, 0, Vec::new(), 6049, "UnsupportedMintExtension");
    }
    let decimals = data[44];
    if is_spl && data.len() != BASE_MINT_LEN {
        return blocked_mint_result(
            false,
            decimals,
            Vec::new(),
            6049,
            "UnsupportedMintExtension",
        );
    }
    if is_spl || data.len() == BASE_MINT_LEN {
        return MintClassification {
            tier: TokenCompatibilityTier::Tier1PermissionlessNative,
            is_token_2022: is_t22,
            decimals,
            extensions: Vec::new(),
            has_transfer_fee: false,
            transfer_fee_config: TransferFeeConfig::default(),
            has_active_or_updatable_hook: false,
            has_revoked_transfer_hook: false,
            hook_program_id: None,
            hook_authority: None,
            required_badge_mask: 0,
            required_vault_space: BASE_T22_IMMUTABLE_VAULT_LEN,
            interest_bearing_config: None,
            scaled_ui_amount_config: None,
            ui_display_badge: if is_t22 {
                "Token-2022 (Base)".to_string()
            } else {
                "SPL Token".to_string()
            },
            block_reason_code: None,
            block_reason: None,
        };
    }

    let tlvs = match parse_tlvs(data, ACCOUNT_TYPE_MINT) {
        Ok(v) => v,
        Err((code, reason)) => {
            return blocked_mint_result(true, decimals, Vec::new(), code, reason)
        }
    };

    let mut extensions = Vec::with_capacity(tlvs.len());
    let mut has_transfer_fee = false;
    let mut transfer_fee_config = TransferFeeConfig::default();
    let mut has_transfer_hook_ext = false;
    let mut has_active_or_updatable_hook = false;
    let mut has_revoked_transfer_hook = false;
    let mut hook_program_id = None;
    let mut hook_authority = None;
    let mut has_pausable = false;
    let mut required_badge_mask: u16 = 0;
    let mut interest_bearing_config: Option<InterestBearingInfo> = None;
    let mut scaled_ui_amount_config: Option<ScaledUiAmountInfo> = None;
    let mut hard_block: Option<(u32, &'static str)> = None;

    let mut set_block = |code: u32, reason: &'static str| {
        if hard_block.is_none() {
            hard_block = Some((code, reason));
        }
    };

    for (ext, val) in tlvs {
        extensions.push(ext);
        match ext {
            ext_type::TRANSFER_FEE_CONFIG => {
                if val.len() < 108 {
                    set_block(6049, "UnsupportedMintExtension");
                } else {
                    has_transfer_fee = true;
                    let older_epoch = read_u64_le(val, 72);
                    let newer_epoch = read_u64_le(val, 90);
                    let (max_fee, bps) = if current_epoch >= newer_epoch {
                        (read_u64_le(val, 98), read_u16_le(val, 106))
                    } else {
                        let _ = older_epoch;
                        (read_u64_le(val, 80), read_u16_le(val, 88))
                    };
                    match TransferFeeConfig::new(bps, max_fee) {
                        Ok(cfg) => transfer_fee_config = cfg,
                        Err(_) => set_block(6049, "UnsupportedMintExtension"),
                    }
                }
            }
            ext_type::MINT_CLOSE_AUTHORITY => {
                if val.len() < 32 {
                    set_block(6049, "UnsupportedMintExtension");
                } else if !is_all_zero(&val[..32]) {
                    required_badge_mask |= badge_mask::MINT_CLOSE;
                }
            }
            ext_type::CONFIDENTIAL_TRANSFER_MINT
            | ext_type::CONFIDENTIAL_TRANSFER_FEE_CONFIG
            | ext_type::CONFIDENTIAL_MINT_BURN => {
                set_block(6041, "MintConfidentialUnsupported");
            }
            ext_type::DEFAULT_ACCOUNT_STATE => {
                if val.len() != 1 {
                    set_block(6049, "UnsupportedMintExtension");
                } else if val[0] == ACCOUNT_STATE_FROZEN {
                    if read_u32_le(data, 46) == 0 {
                        set_block(6046, "VaultFrozenOrUnthawed");
                    }
                    required_badge_mask |= badge_mask::DEFAULT_FROZEN;
                } else if val[0] != ACCOUNT_STATE_INITIALIZED {
                    set_block(6049, "UnsupportedMintExtension");
                }
            }
            ext_type::NON_TRANSFERABLE => {
                set_block(6040, "MintNonTransferable");
            }
            ext_type::INTEREST_BEARING_CONFIG => {
                if val.len() < 52 {
                    set_block(6049, "UnsupportedMintExtension");
                } else {
                    interest_bearing_config = Some(InterestBearingInfo {
                        rate_authority: read_address(val, 0),
                        initialization_timestamp: read_i64_le(val, 32),
                        pre_update_average_rate_bps: read_i16_le(val, 40),
                        last_update_timestamp: read_i64_le(val, 42),
                        current_rate_bps: read_i16_le(val, 50),
                    });
                }
            }
            ext_type::PERMANENT_DELEGATE => {
                if val.len() < 32 {
                    set_block(6049, "UnsupportedMintExtension");
                } else if !is_all_zero(&val[..32]) {
                    required_badge_mask |= badge_mask::PERMANENT_DELEGATE;
                }
            }
            ext_type::TRANSFER_HOOK => {
                if val.len() < 64 {
                    set_block(6049, "UnsupportedMintExtension");
                } else {
                    has_transfer_hook_ext = true;
                    let auth = &val[0..32];
                    let prog = &val[32..64];
                    if is_all_zero(auth) && is_all_zero(prog) {
                        has_revoked_transfer_hook = true;
                    } else {
                        has_active_or_updatable_hook = true;
                        hook_authority = if is_all_zero(auth) {
                            None
                        } else {
                            Some(read_address(val, 0))
                        };
                        hook_program_id = if is_all_zero(prog) {
                            None
                        } else {
                            Some(read_address(val, 32))
                        };
                    }
                }
            }
            ext_type::METADATA_POINTER => {
                if val.len() < 64 {
                    set_block(6049, "UnsupportedMintExtension");
                }
            }
            ext_type::TOKEN_METADATA => {}
            ext_type::GROUP_POINTER
            | ext_type::TOKEN_GROUP
            | ext_type::GROUP_MEMBER_POINTER
            | ext_type::TOKEN_GROUP_MEMBER => {
                required_badge_mask |= badge_mask::GROUP_MEMBER;
            }
            ext_type::SCALED_UI_AMOUNT => {
                if val.len() < 56 {
                    set_block(6049, "UnsupportedMintExtension");
                } else {
                    scaled_ui_amount_config = Some(ScaledUiAmountInfo {
                        authority: read_address(val, 0),
                        multiplier: read_f64_le(val, 32),
                        new_multiplier_effective_timestamp: read_i64_le(val, 40),
                        new_multiplier: read_f64_le(val, 48),
                    });
                }
            }
            ext_type::PAUSABLE => {
                if val.len() < 33 {
                    set_block(6049, "UnsupportedMintExtension");
                } else {
                    if val[32] != 0 {
                        set_block(6047, "MintCurrentlyPaused");
                    }
                    has_pausable = true;
                    required_badge_mask |= badge_mask::PAUSABLE;
                }
            }
            _ => set_block(6049, "UnsupportedMintExtension"),
        }
    }

    if interest_bearing_config.is_some() && scaled_ui_amount_config.is_some() {
        set_block(6048, "ConflictingUiMultiplierExtensions");
    }

    let mut required_vault_space = BASE_T22_IMMUTABLE_VAULT_LEN;
    if has_transfer_fee {
        required_vault_space += 12;
    }
    if has_transfer_hook_ext {
        required_vault_space += 5;
    }
    if has_pausable {
        required_vault_space += 4;
    }

    if let Some((code, reason)) = hard_block {
        return MintClassification {
            tier: TokenCompatibilityTier::Tier3HardBlocked,
            is_token_2022: true,
            decimals,
            extensions,
            has_transfer_fee,
            transfer_fee_config,
            has_active_or_updatable_hook,
            has_revoked_transfer_hook,
            hook_program_id,
            hook_authority,
            required_badge_mask,
            required_vault_space,
            interest_bearing_config,
            scaled_ui_amount_config,
            ui_display_badge: format!("Blocked ({reason})"),
            block_reason_code: Some(code),
            block_reason: Some(reason),
        };
    }

    let tier = if has_active_or_updatable_hook || required_badge_mask != 0 {
        TokenCompatibilityTier::Tier2SandboxedOrBadge
    } else {
        TokenCompatibilityTier::Tier1PermissionlessNative
    };

    let ui_display_badge = if let Some(ib) = interest_bearing_config {
        format!(
            "Interest-Bearing ({:.2}% APY, Principal Curve)",
            f64::from(ib.current_rate_bps) / 100.0
        )
    } else if let Some(sc) = scaled_ui_amount_config {
        format!("Scaled UI ({:.4}x, Principal Curve)", sc.multiplier)
    } else if has_transfer_fee {
        format!(
            "Transfer Fee ({:.2}%)",
            f64::from(transfer_fee_config.transfer_fee_basis_points) / 100.0
        )
    } else if has_active_or_updatable_hook {
        "Transfer Hook (Tier-2)".to_string()
    } else if required_badge_mask != 0 {
        "Token-2022 Badged (Tier-2B)".to_string()
    } else {
        "Token-2022".to_string()
    };

    MintClassification {
        tier,
        is_token_2022: true,
        decimals,
        extensions,
        has_transfer_fee,
        transfer_fee_config,
        has_active_or_updatable_hook,
        has_revoked_transfer_hook,
        hook_program_id,
        hook_authority,
        required_badge_mask,
        required_vault_space,
        interest_bearing_config,
        scaled_ui_amount_config,
        ui_display_badge,
        block_reason_code: None,
        block_reason: None,
    }
}

/// UI-only display conversion for Token-2022 `InterestBearingConfig`.
/// Curve math MUST always execute on raw principal `u64` balances (`REQ-FW-003`).
pub fn interest_bearing_raw_to_ui_amount(
    raw_principal_amount: u64,
    decimals: u8,
    info: &InterestBearingInfo,
    current_timestamp: i64,
) -> f64 {
    const SECONDS_PER_YEAR: f64 = 31_557_600.0;
    let elapsed_pre = (info.last_update_timestamp - info.initialization_timestamp).max(0) as f64;
    let elapsed_curr = (current_timestamp - info.last_update_timestamp).max(0) as f64;
    let rate_pre = f64::from(info.pre_update_average_rate_bps) / 10_000.0;
    let rate_curr = f64::from(info.current_rate_bps) / 10_000.0;
    let growth = ((rate_pre * elapsed_pre) / SECONDS_PER_YEAR).exp()
        * ((rate_curr * elapsed_curr) / SECONDS_PER_YEAR).exp();
    (raw_principal_amount as f64 / 10_f64.powi(i32::from(decimals))) * growth
}

/// UI-only display conversion for Token-2022 `ScaledUiAmount`.
/// Curve math MUST always execute on raw principal `u64` balances (`REQ-FW-003`).
pub fn scaled_ui_raw_to_ui_amount(
    raw_principal_amount: u64,
    decimals: u8,
    info: &ScaledUiAmountInfo,
    current_timestamp: i64,
) -> f64 {
    let active_multiplier = if current_timestamp >= info.new_multiplier_effective_timestamp {
        info.new_multiplier
    } else {
        info.multiplier
    };
    (raw_principal_amount as f64 / 10_f64.powi(i32::from(decimals))) * active_multiplier
}

/// Inspects an SPL Token or Token-2022 token account for `ImmutableOwner`, `MemoTransfer`, and `CpiGuard`.
pub fn parse_token_account_extensions(
    data: &[u8],
    owner_program: &Address,
) -> Result<TokenAccountInspection, String> {
    if *owner_program != SPL_TOKEN_PROGRAM_ID && *owner_program != SPL_TOKEN_2022_PROGRAM_ID {
        return Err(format!("Invalid token program owner {owner_program}"));
    }
    if data.len() < BASE_SPL_ACCOUNT_LEN {
        return Err(format!(
            "Token account shorter than 165 bytes ({})",
            data.len()
        ));
    }
    let is_token_2022 = *owner_program == SPL_TOKEN_2022_PROGRAM_ID;
    let mint = read_address(data, 0);
    let owner = read_address(data, 32);
    let amount = read_u64_le(data, 64);
    let state = data[108];

    if !is_token_2022 || data.len() == BASE_SPL_ACCOUNT_LEN {
        return Ok(TokenAccountInspection {
            is_token_2022,
            mint,
            owner,
            amount,
            state,
            has_immutable_owner: false,
            requires_incoming_transfer_memos: false,
            cpi_guard_enabled: false,
            extensions: Vec::new(),
        });
    }

    let tlvs = parse_tlvs(data, ACCOUNT_TYPE_ACCOUNT)
        .map_err(|(_, reason)| format!("Malformed Token-2022 account TLV: {reason}"))?;
    let mut extensions = Vec::with_capacity(tlvs.len());
    let mut has_immutable_owner = false;
    let mut requires_incoming_transfer_memos = false;
    let mut cpi_guard_enabled = false;
    for (ext, val) in tlvs {
        extensions.push(ext);
        match ext {
            ext_type::IMMUTABLE_OWNER => has_immutable_owner = true,
            ext_type::MEMO_TRANSFER if !val.is_empty() => {
                requires_incoming_transfer_memos = val[0] == 1;
            }
            ext_type::CPI_GUARD if !val.is_empty() => {
                cpi_guard_enabled = val[0] == 1;
            }
            _ => {}
        }
    }

    Ok(TokenAccountInspection {
        is_token_2022: true,
        mint,
        owner,
        amount,
        state,
        has_immutable_owner,
        requires_incoming_transfer_memos,
        cpi_guard_enabled,
        extensions,
    })
}
