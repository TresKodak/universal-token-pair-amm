use std::collections::BTreeMap;
use std::fs;
use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};

use amm_abi::instructions::{
    ACCOUNTS_LEN_CLAIM_LOCKED_FEE, ACCOUNTS_LEN_CLEANUP_UNACTIVATED_POOL,
    ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS, ACCOUNTS_LEN_DEPOSIT, ACCOUNTS_LEN_INITIALIZE,
    ACCOUNTS_LEN_INITIALIZE_AMM_CONFIG, ACCOUNTS_LEN_LOCK_LP, ACCOUNTS_LEN_SWAP_BASE,
    ACCOUNTS_LEN_UNLOCK_VESTED_LP, ACCOUNTS_LEN_UPDATE_POOL_STATUS, ACCOUNTS_LEN_WITHDRAW,
    ACCOUNTS_LEN_ZAP,
};
use amm_abi::{
    AmmConfig, ClaimLockedFeeIx, CleanupUnactivatedPoolIx, CollectCreatorFeePermissionlessIx,
    CollectExcessLamportsIx, CollectProtocolAndFundFeesIx, DepositIx, InitializeAmmConfigIx,
    InitializeIx, LockLpIx, LpEscrowState, PoolState, ProtocolError, SupportMintBadge,
    SwapBaseInIx, SwapBaseOutIx, TwapExtension, TwapObservation, UnlockVestedLpIx,
    UpdatePoolStatusIx, VerifiedHookRegistryEntry, WithdrawIx, ZapInIx, ZapOutIx,
};
use solana_address::Address;

#[allow(dead_code)]
#[path = "../../../programs/universal-amm/src/idl.rs"]
mod universal_idl_specs;

#[allow(dead_code)]
#[path = "../../../programs/lp-escrow/src/idl.rs"]
mod lp_escrow_idl_specs;

// ── Minimal Self-Contained JSON Parser (Zero External Dependencies) ──────────

#[derive(Clone, Debug, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> Result<&BTreeMap<String, JsonVal>, String> {
        match self {
            JsonVal::Obj(m) => Ok(m),
            _ => Err("expected JSON object".to_string()),
        }
    }

    fn as_arr(&self) -> Result<&[JsonVal], String> {
        match self {
            JsonVal::Arr(v) => Ok(v),
            _ => Err("expected JSON array".to_string()),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            JsonVal::Str(s) => Ok(s.as_str()),
            _ => Err("expected JSON string".to_string()),
        }
    }

    fn as_i64(&self) -> Result<i64, String> {
        match self {
            JsonVal::Num(n) => Ok(*n),
            _ => Err("expected JSON integer".to_string()),
        }
    }

    fn as_bool(&self) -> Result<bool, String> {
        match self {
            JsonVal::Bool(b) => Ok(*b),
            _ => Err("expected JSON bool".to_string()),
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj().ok()?.get(key)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "expected '{}' at {}, got {:?}",
                expected as char, self.pos, other
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = self
                    .bytes
                    .get(self.pos)
                    .copied()
                    .ok_or_else(|| "unexpected EOF in string escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("short \\u escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|e| e.to_string())?;
                        let cp = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                        out.push(char::from_u32(cp).ok_or_else(|| "invalid unicode".to_string())?);
                        self.pos += 4;
                    }
                    _ => return Err(format!("unknown escape \\{}", esc as char)),
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] >= 0x80
                    && (self.bytes[self.pos] & 0xC0) == 0x80
                {
                    self.pos += 1;
                }
                let s =
                    std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
                out.push_str(s);
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                loop {
                    let key = self.parse_string()?;
                    self.expect(b':')?;
                    let val = self.parse_value()?;
                    map.insert(key, val);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        other => return Err(format!("unexpected token in object: {other:?}")),
                    }
                }
                Ok(JsonVal::Obj(map))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut arr = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(arr));
                }
                loop {
                    arr.push(self.parse_value()?);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        other => return Err(format!("unexpected token in array: {other:?}")),
                    }
                }
                Ok(JsonVal::Arr(arr))
            }
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b't') => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("invalid literal".to_string())
                }
            }
            Some(b'f') => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("invalid literal".to_string())
                }
            }
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("invalid literal".to_string())
                }
            }
            Some(b) if b == b'-' || b.is_ascii_digit() => {
                let start = self.pos;
                if b == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s =
                    std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
                Ok(JsonVal::Num(s.parse::<i64>().map_err(|e| e.to_string())?))
            }
            other => Err(format!("unexpected JSON token {other:?} at {}", self.pos)),
        }
    }
}

fn parse_json(src: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser::new(src);
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at {}", p.pos));
    }
    Ok(val)
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/amm-client is two levels below workspace root")
        .to_path_buf()
}

fn shank_type_width(ty: &JsonVal) -> Result<usize, String> {
    match ty {
        JsonVal::Str(s) => match s.as_str() {
            "u8" | "i8" | "bool" => Ok(1),
            "u16" | "i16" => Ok(2),
            "u32" | "i32" => Ok(4),
            "u64" | "i64" => Ok(8),
            "u128" | "i128" => Ok(16),
            "publicKey" => Ok(32),
            other => Err(format!("unknown primitive Shank type {other}")),
        },
        JsonVal::Obj(obj) => {
            if let Some(arr) = obj.get("array").and_then(|v| v.as_arr().ok()) {
                if arr.len() != 2 {
                    return Err("invalid Shank array type".to_string());
                }
                let elem_w = shank_type_width(&arr[0])?;
                let count = usize::try_from(arr[1].as_i64()?).map_err(|e| e.to_string())?;
                return Ok(elem_w * count);
            }
            if let Some(defined) = obj.get("defined").and_then(|v| v.as_str().ok()) {
                return match defined {
                    "TwapObservation" => Ok(size_of::<TwapObservation>()),
                    "TwapExtension" => Ok(size_of::<TwapExtension>()),
                    other => Err(format!("unknown defined Shank type {other}")),
                };
            }
            Err("unknown Shank type object".to_string())
        }
        _ => Err("invalid Shank type node".to_string()),
    }
}

struct FieldLayoutSpec {
    idl_name: &'static str,
    offset: usize,
    width: usize,
}

macro_rules! field_spec {
    ($idl_name:expr, $struct_ty:ty, $field:ident, $field_ty:ty) => {
        FieldLayoutSpec {
            idl_name: $idl_name,
            offset: offset_of!($struct_ty, $field),
            width: size_of::<$field_ty>(),
        }
    };
}

struct IxLayoutExpectation {
    name: &'static str,
    discriminant: u8,
    total_size: usize,
    fixed_accounts_len: usize,
    fields: Vec<FieldLayoutSpec>,
}

fn universal_ix_expectations() -> Vec<IxLayoutExpectation> {
    vec![
        IxLayoutExpectation {
            name: "initialize",
            discriminant: InitializeIx::DISCRIMINANT,
            total_size: size_of::<InitializeIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_INITIALIZE,
            fields: vec![
                field_spec!("curveType", InitializeIx, curve_type, u8),
                field_spec!("addressingMode", InitializeIx, addressing_mode, u8),
                field_spec!("feeCollectionMode", InitializeIx, fee_collection_mode, u8),
                field_spec!("enableTwap", InitializeIx, enable_twap, u8),
                field_spec!("hook0AccountsLen", InitializeIx, hook_0_accounts_len, u8),
                field_spec!("hook1AccountsLen", InitializeIx, hook_1_accounts_len, u8),
                field_spec!(
                    "sandboxedHookOptIn",
                    InitializeIx,
                    sandboxed_hook_opt_in,
                    u8
                ),
                field_spec!("poolNonce", InitializeIx, pool_nonce, u16),
                field_spec!("padding", InitializeIx, padding, [u8; 2]),
                field_spec!("creatorFeeRate", InitializeIx, creator_fee_rate, u32),
                field_spec!("initAmount0", InitializeIx, init_amount_0, u64),
                field_spec!("initAmount1", InitializeIx, init_amount_1, u64),
                field_spec!("openTime", InitializeIx, open_time, i64),
            ],
        },
        IxLayoutExpectation {
            name: "deposit",
            discriminant: DepositIx::DISCRIMINANT,
            total_size: size_of::<DepositIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_DEPOSIT,
            fields: vec![
                field_spec!("hook0AccountsLen", DepositIx, hook_0_accounts_len, u8),
                field_spec!("hook1AccountsLen", DepositIx, hook_1_accounts_len, u8),
                field_spec!("padding", DepositIx, padding, [u8; 5]),
                field_spec!("lpTokenAmount", DepositIx, lp_token_amount, u64),
                field_spec!(
                    "maximumToken0Amount",
                    DepositIx,
                    maximum_token_0_amount,
                    u64
                ),
                field_spec!(
                    "maximumToken1Amount",
                    DepositIx,
                    maximum_token_1_amount,
                    u64
                ),
            ],
        },
        IxLayoutExpectation {
            name: "withdraw",
            discriminant: WithdrawIx::DISCRIMINANT,
            total_size: size_of::<WithdrawIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_WITHDRAW,
            fields: vec![
                field_spec!("hook0AccountsLen", WithdrawIx, hook_0_accounts_len, u8),
                field_spec!("hook1AccountsLen", WithdrawIx, hook_1_accounts_len, u8),
                field_spec!("padding", WithdrawIx, padding, [u8; 5]),
                field_spec!("lpTokenAmount", WithdrawIx, lp_token_amount, u64),
                field_spec!(
                    "minimumToken0Amount",
                    WithdrawIx,
                    minimum_token_0_amount,
                    u64
                ),
                field_spec!(
                    "minimumToken1Amount",
                    WithdrawIx,
                    minimum_token_1_amount,
                    u64
                ),
            ],
        },
        IxLayoutExpectation {
            name: "swapBaseIn",
            discriminant: SwapBaseInIx::DISCRIMINANT,
            total_size: size_of::<SwapBaseInIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_SWAP_BASE,
            fields: vec![
                field_spec!("hasReferral", SwapBaseInIx, has_referral, u8),
                field_spec!("hookInAccountsLen", SwapBaseInIx, hook_in_accounts_len, u8),
                field_spec!(
                    "hookOutAccountsLen",
                    SwapBaseInIx,
                    hook_out_accounts_len,
                    u8
                ),
                field_spec!("padding", SwapBaseInIx, padding, [u8; 4]),
                field_spec!("amountIn", SwapBaseInIx, amount_in, u64),
                field_spec!("minimumAmountOut", SwapBaseInIx, minimum_amount_out, u64),
            ],
        },
        IxLayoutExpectation {
            name: "swapBaseOut",
            discriminant: SwapBaseOutIx::DISCRIMINANT,
            total_size: size_of::<SwapBaseOutIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_SWAP_BASE,
            fields: vec![
                field_spec!("hasReferral", SwapBaseOutIx, has_referral, u8),
                field_spec!("hookInAccountsLen", SwapBaseOutIx, hook_in_accounts_len, u8),
                field_spec!(
                    "hookOutAccountsLen",
                    SwapBaseOutIx,
                    hook_out_accounts_len,
                    u8
                ),
                field_spec!("padding", SwapBaseOutIx, padding, [u8; 4]),
                field_spec!("maximumAmountIn", SwapBaseOutIx, maximum_amount_in, u64),
                field_spec!("amountOut", SwapBaseOutIx, amount_out, u64),
            ],
        },
        IxLayoutExpectation {
            name: "zapIn",
            discriminant: ZapInIx::DISCRIMINANT,
            total_size: size_of::<ZapInIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_ZAP,
            fields: vec![
                field_spec!("inputSide", ZapInIx, input_side, u8),
                field_spec!("padding", ZapInIx, padding, [u8; 6]),
                field_spec!("amountIn", ZapInIx, amount_in, u64),
                field_spec!("minimumLpOut", ZapInIx, minimum_lp_out, u64),
            ],
        },
        IxLayoutExpectation {
            name: "zapOut",
            discriminant: ZapOutIx::DISCRIMINANT,
            total_size: size_of::<ZapOutIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_ZAP,
            fields: vec![
                field_spec!("outputSide", ZapOutIx, output_side, u8),
                field_spec!("padding", ZapOutIx, padding, [u8; 6]),
                field_spec!("lpTokenAmount", ZapOutIx, lp_token_amount, u64),
                field_spec!("minimumAmountOut", ZapOutIx, minimum_amount_out, u64),
            ],
        },
        IxLayoutExpectation {
            name: "claimLockedFee",
            discriminant: ClaimLockedFeeIx::DISCRIMINANT,
            total_size: size_of::<ClaimLockedFeeIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_CLAIM_LOCKED_FEE,
            fields: vec![
                field_spec!(
                    "hook0AccountsLen",
                    ClaimLockedFeeIx,
                    hook_0_accounts_len,
                    u8
                ),
                field_spec!(
                    "hook1AccountsLen",
                    ClaimLockedFeeIx,
                    hook_1_accounts_len,
                    u8
                ),
                field_spec!("padding", ClaimLockedFeeIx, padding, [u8; 5]),
                field_spec!("maxLpFeeShares", ClaimLockedFeeIx, max_lp_fee_shares, u64),
            ],
        },
        IxLayoutExpectation {
            name: "collectExcessLamports",
            discriminant: CollectExcessLamportsIx::DISCRIMINANT,
            total_size: size_of::<CollectExcessLamportsIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS,
            fields: vec![
                field_spec!("accountShape", CollectExcessLamportsIx, account_shape, u8),
                field_spec!("padding", CollectExcessLamportsIx, padding, [u8; 6]),
            ],
        },
        IxLayoutExpectation {
            name: "updatePoolStatus",
            discriminant: UpdatePoolStatusIx::DISCRIMINANT,
            total_size: size_of::<UpdatePoolStatusIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_UPDATE_POOL_STATUS,
            fields: vec![
                field_spec!("newStatus", UpdatePoolStatusIx, new_status, u8),
                field_spec!("padding", UpdatePoolStatusIx, padding, [u8; 6]),
            ],
        },
        IxLayoutExpectation {
            name: "initializeAmmConfig",
            discriminant: InitializeAmmConfigIx::DISCRIMINANT,
            total_size: size_of::<InitializeAmmConfigIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_INITIALIZE_AMM_CONFIG,
            fields: vec![
                field_spec!(
                    "disableCreatePool",
                    InitializeAmmConfigIx,
                    disable_create_pool,
                    u8
                ),
                field_spec!("index", InitializeAmmConfigIx, index, u16),
                field_spec!("tradeFeeRate", InitializeAmmConfigIx, trade_fee_rate, u32),
                field_spec!(
                    "protocolFeeRate",
                    InitializeAmmConfigIx,
                    protocol_fee_rate,
                    u32
                ),
                field_spec!("fundFeeRate", InitializeAmmConfigIx, fund_fee_rate, u32),
                field_spec!(
                    "defaultCreatorFeeRate",
                    InitializeAmmConfigIx,
                    default_creator_fee_rate,
                    u32
                ),
                field_spec!(
                    "referralCarveoutRate",
                    InitializeAmmConfigIx,
                    referral_carveout_rate,
                    u32
                ),
                field_spec!(
                    "curveSupportMask",
                    InitializeAmmConfigIx,
                    curve_support_mask,
                    u32
                ),
                field_spec!("padding", InitializeAmmConfigIx, padding, [u8; 4]),
                field_spec!(
                    "createPoolFeeLamports",
                    InitializeAmmConfigIx,
                    create_pool_fee_lamports,
                    u64
                ),
            ],
        },
        IxLayoutExpectation {
            name: "collectProtocolAndFundFees",
            discriminant: CollectProtocolAndFundFeesIx::DISCRIMINANT,
            total_size: size_of::<CollectProtocolAndFundFeesIx>(),
            fixed_accounts_len: 16,
            fields: vec![
                field_spec!(
                    "claimTarget",
                    CollectProtocolAndFundFeesIx,
                    claim_target,
                    u8
                ),
                field_spec!(
                    "hook0AccountsLen",
                    CollectProtocolAndFundFeesIx,
                    hook_0_accounts_len,
                    u8
                ),
                field_spec!(
                    "hook1AccountsLen",
                    CollectProtocolAndFundFeesIx,
                    hook_1_accounts_len,
                    u8
                ),
                field_spec!("padding", CollectProtocolAndFundFeesIx, padding, [u8; 4]),
                field_spec!(
                    "maxAmount0",
                    CollectProtocolAndFundFeesIx,
                    max_amount_0,
                    u64
                ),
                field_spec!(
                    "maxAmount1",
                    CollectProtocolAndFundFeesIx,
                    max_amount_1,
                    u64
                ),
            ],
        },
        IxLayoutExpectation {
            name: "collectCreatorFeePermissionless",
            discriminant: CollectCreatorFeePermissionlessIx::DISCRIMINANT,
            total_size: size_of::<CollectCreatorFeePermissionlessIx>(),
            fixed_accounts_len: 13,
            fields: vec![
                field_spec!(
                    "hook0AccountsLen",
                    CollectCreatorFeePermissionlessIx,
                    hook_0_accounts_len,
                    u8
                ),
                field_spec!(
                    "hook1AccountsLen",
                    CollectCreatorFeePermissionlessIx,
                    hook_1_accounts_len,
                    u8
                ),
                field_spec!(
                    "padding",
                    CollectCreatorFeePermissionlessIx,
                    padding,
                    [u8; 5]
                ),
            ],
        },
        IxLayoutExpectation {
            name: "cleanupUnactivatedPool",
            discriminant: CleanupUnactivatedPoolIx::DISCRIMINANT,
            total_size: size_of::<CleanupUnactivatedPoolIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_CLEANUP_UNACTIVATED_POOL,
            fields: vec![field_spec!(
                "padding",
                CleanupUnactivatedPoolIx,
                padding,
                [u8; 7]
            )],
        },
    ]
}

fn escrow_ix_expectations() -> Vec<IxLayoutExpectation> {
    vec![
        IxLayoutExpectation {
            name: "lockLp",
            discriminant: LockLpIx::DISCRIMINANT,
            total_size: size_of::<LockLpIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_LOCK_LP,
            fields: vec![
                field_spec!("lockMode", LockLpIx, lock_mode, u8),
                field_spec!("padding", LockLpIx, padding, [u8; 6]),
                field_spec!("lpAmount", LockLpIx, lp_amount, u64),
                field_spec!("cliffTimestamp", LockLpIx, cliff_timestamp, i64),
                field_spec!("endTimestamp", LockLpIx, end_timestamp, i64),
                field_spec!(
                    "vestingBeneficiary",
                    LockLpIx,
                    vesting_beneficiary,
                    [u8; 32]
                ),
            ],
        },
        IxLayoutExpectation {
            name: "claimLockedFee",
            discriminant: ClaimLockedFeeIx::DISCRIMINANT,
            total_size: size_of::<ClaimLockedFeeIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_CLAIM_LOCKED_FEE,
            fields: vec![
                field_spec!(
                    "hook0AccountsLen",
                    ClaimLockedFeeIx,
                    hook_0_accounts_len,
                    u8
                ),
                field_spec!(
                    "hook1AccountsLen",
                    ClaimLockedFeeIx,
                    hook_1_accounts_len,
                    u8
                ),
                field_spec!("padding", ClaimLockedFeeIx, padding, [u8; 5]),
                field_spec!("maxLpFeeShares", ClaimLockedFeeIx, max_lp_fee_shares, u64),
            ],
        },
        IxLayoutExpectation {
            name: "unlockVestedLp",
            discriminant: UnlockVestedLpIx::DISCRIMINANT,
            total_size: size_of::<UnlockVestedLpIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_UNLOCK_VESTED_LP,
            fields: vec![
                field_spec!("padding", UnlockVestedLpIx, padding, [u8; 7]),
                field_spec!("maxUnlockLp", UnlockVestedLpIx, max_unlock_lp, u64),
            ],
        },
        IxLayoutExpectation {
            name: "collectExcessLamports",
            discriminant: CollectExcessLamportsIx::DISCRIMINANT,
            total_size: size_of::<CollectExcessLamportsIx>(),
            fixed_accounts_len: ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS,
            fields: vec![
                field_spec!("accountShape", CollectExcessLamportsIx, account_shape, u8),
                field_spec!("padding", CollectExcessLamportsIx, padding, [u8; 6]),
            ],
        },
    ]
}

struct AccountLayoutExpectation {
    name: &'static str,
    discriminator: Option<[u8; 8]>,
    total_size: usize,
    fields: Vec<FieldLayoutSpec>,
}

fn pool_state_expectation() -> AccountLayoutExpectation {
    AccountLayoutExpectation {
        name: "PoolState",
        discriminator: Some(PoolState::DISCRIMINATOR),
        total_size: size_of::<PoolState>(),
        fields: vec![
            field_spec!("discriminator", PoolState, discriminator, [u8; 8]),
            field_spec!("ammConfig", PoolState, amm_config, [u8; 32]),
            field_spec!("poolCreator", PoolState, pool_creator, [u8; 32]),
            field_spec!("token0Mint", PoolState, token_0_mint, [u8; 32]),
            field_spec!("token1Mint", PoolState, token_1_mint, [u8; 32]),
            field_spec!("token0Vault", PoolState, token_0_vault, [u8; 32]),
            field_spec!("token1Vault", PoolState, token_1_vault, [u8; 32]),
            field_spec!("lpMint", PoolState, lp_mint, [u8; 32]),
            field_spec!("token0Program", PoolState, token_0_program, [u8; 32]),
            field_spec!("token1Program", PoolState, token_1_program, [u8; 32]),
            field_spec!("status", PoolState, status, u8),
            field_spec!("curveType", PoolState, curve_type, u8),
            field_spec!("addressingMode", PoolState, addressing_mode, u8),
            field_spec!("poolBump", PoolState, pool_bump, u8),
            field_spec!("authorityBump", PoolState, authority_bump, u8),
            field_spec!("mint0Decimals", PoolState, mint_0_decimals, u8),
            field_spec!("mint1Decimals", PoolState, mint_1_decimals, u8),
            field_spec!("lpDecimals", PoolState, lp_decimals, u8),
            field_spec!("tokenProgramFlags", PoolState, token_program_flags, u8),
            field_spec!("feeMode", PoolState, fee_mode, u8),
            field_spec!("feeCollectionMode", PoolState, fee_collection_mode, u8),
            field_spec!("hasTwap", PoolState, has_twap, u8),
            field_spec!("reentrancyLock", PoolState, reentrancy_lock, u8),
            field_spec!("version", PoolState, version, u8),
            field_spec!("poolNonce", PoolState, pool_nonce, u16),
            field_spec!("tradeFeeRate", PoolState, trade_fee_rate, u32),
            field_spec!("protocolFeeRate", PoolState, protocol_fee_rate, u32),
            field_spec!("fundFeeRate", PoolState, fund_fee_rate, u32),
            field_spec!("creatorFeeRate", PoolState, creator_fee_rate, u32),
            field_spec!(
                "referralCarveoutRate",
                PoolState,
                referral_carveout_rate,
                u32
            ),
            field_spec!("compoundingRate", PoolState, compounding_rate, u32),
            field_spec!("lpSupply", PoolState, lp_supply, u64),
            field_spec!("vault0Amount", PoolState, vault_0_amount, u64),
            field_spec!("vault1Amount", PoolState, vault_1_amount, u64),
            field_spec!("protocolFeesToken0", PoolState, protocol_fees_token_0, u64),
            field_spec!("protocolFeesToken1", PoolState, protocol_fees_token_1, u64),
            field_spec!("fundFeesToken0", PoolState, fund_fees_token_0, u64),
            field_spec!("fundFeesToken1", PoolState, fund_fees_token_1, u64),
            field_spec!("creatorFeesToken0", PoolState, creator_fees_token_0, u64),
            field_spec!("creatorFeesToken1", PoolState, creator_fees_token_1, u64),
            field_spec!("openTime", PoolState, open_time, i64),
            field_spec!("createdAt", PoolState, created_at, i64),
            field_spec!("lastUpdateSlot", PoolState, last_update_slot, u64),
            field_spec!(
                "feeGrowthGlobal0X64",
                PoolState,
                fee_growth_global_0_x64,
                [u64; 2]
            ),
            field_spec!(
                "feeGrowthGlobal1X64",
                PoolState,
                fee_growth_global_1_x64,
                [u64; 2]
            ),
            field_spec!(
                "cumulativeVolume0",
                PoolState,
                cumulative_volume_0,
                [u64; 2]
            ),
            field_spec!(
                "cumulativeVolume1",
                PoolState,
                cumulative_volume_1,
                [u64; 2]
            ),
            field_spec!("reserved", PoolState, reserved, [u64; 2]),
        ],
    }
}

fn amm_config_expectation() -> AccountLayoutExpectation {
    AccountLayoutExpectation {
        name: "AmmConfig",
        discriminator: Some(AmmConfig::DISCRIMINATOR),
        total_size: size_of::<AmmConfig>(),
        fields: vec![
            field_spec!("discriminator", AmmConfig, discriminator, [u8; 8]),
            field_spec!("index", AmmConfig, index, u16),
            field_spec!("bump", AmmConfig, bump, u8),
            field_spec!("disableCreatePool", AmmConfig, disable_create_pool, u8),
            field_spec!("versionAndFlags", AmmConfig, version_and_flags, u32),
            field_spec!("tradeFeeRate", AmmConfig, trade_fee_rate, u32),
            field_spec!("protocolFeeRate", AmmConfig, protocol_fee_rate, u32),
            field_spec!("fundFeeRate", AmmConfig, fund_fee_rate, u32),
            field_spec!(
                "defaultCreatorFeeRate",
                AmmConfig,
                default_creator_fee_rate,
                u32
            ),
            field_spec!(
                "referralCarveoutRate",
                AmmConfig,
                referral_carveout_rate,
                u32
            ),
            field_spec!("curveSupportMask", AmmConfig, curve_support_mask, u32),
            field_spec!(
                "createPoolFeeLamports",
                AmmConfig,
                create_pool_fee_lamports,
                u64
            ),
            field_spec!("opsAuthority", AmmConfig, ops_authority, [u8; 32]),
            field_spec!(
                "protocolFeeRecipient",
                AmmConfig,
                protocol_fee_recipient,
                [u8; 32]
            ),
            field_spec!("fundFeeRecipient", AmmConfig, fund_fee_recipient, [u8; 32]),
            field_spec!(
                "emergencyPauseAuthority",
                AmmConfig,
                emergency_pause_authority,
                [u8; 32]
            ),
            field_spec!("reserved", AmmConfig, reserved, [u64; 10]),
        ],
    }
}

fn support_mint_badge_expectation() -> AccountLayoutExpectation {
    AccountLayoutExpectation {
        name: "SupportMintBadge",
        discriminator: Some(SupportMintBadge::DISCRIMINATOR),
        total_size: size_of::<SupportMintBadge>(),
        fields: vec![
            field_spec!("discriminator", SupportMintBadge, discriminator, [u8; 8]),
            field_spec!("mint", SupportMintBadge, mint, [u8; 32]),
            field_spec!("approvedBy", SupportMintBadge, approved_by, [u8; 32]),
            field_spec!("bump", SupportMintBadge, bump, u8),
            field_spec!("status", SupportMintBadge, status, u8),
            field_spec!("riskTier", SupportMintBadge, risk_tier, u8),
            field_spec!("version", SupportMintBadge, version, u8),
            field_spec!(
                "approvedExtensionsMask",
                SupportMintBadge,
                approved_extensions_mask,
                u32
            ),
            field_spec!("approvedAt", SupportMintBadge, approved_at, i64),
            field_spec!("updatedAt", SupportMintBadge, updated_at, i64),
            field_spec!("reserved", SupportMintBadge, reserved, [u64; 4]),
        ],
    }
}

fn verified_hook_registry_expectation() -> AccountLayoutExpectation {
    AccountLayoutExpectation {
        name: "VerifiedHookRegistryEntry",
        discriminator: Some(VerifiedHookRegistryEntry::DISCRIMINATOR),
        total_size: size_of::<VerifiedHookRegistryEntry>(),
        fields: vec![
            field_spec!(
                "discriminator",
                VerifiedHookRegistryEntry,
                discriminator,
                [u8; 8]
            ),
            field_spec!(
                "hookProgramId",
                VerifiedHookRegistryEntry,
                hook_program_id,
                [u8; 32]
            ),
            field_spec!(
                "approvedBy",
                VerifiedHookRegistryEntry,
                approved_by,
                [u8; 32]
            ),
            field_spec!("bump", VerifiedHookRegistryEntry, bump, u8),
            field_spec!("status", VerifiedHookRegistryEntry, status, u8),
            field_spec!(
                "allowDefaultRouting",
                VerifiedHookRegistryEntry,
                allow_default_routing,
                u8
            ),
            field_spec!("version", VerifiedHookRegistryEntry, version, u8),
            field_spec!(
                "maxHookCuBudget",
                VerifiedHookRegistryEntry,
                max_hook_cu_budget,
                u32
            ),
            field_spec!(
                "maxExtraAccounts",
                VerifiedHookRegistryEntry,
                max_extra_accounts,
                u32
            ),
            field_spec!("flags", VerifiedHookRegistryEntry, flags, u32),
            field_spec!("approvedAt", VerifiedHookRegistryEntry, approved_at, i64),
            field_spec!("updatedAt", VerifiedHookRegistryEntry, updated_at, i64),
            field_spec!("reserved", VerifiedHookRegistryEntry, reserved, [u64; 3]),
        ],
    }
}

fn lp_escrow_state_expectation() -> AccountLayoutExpectation {
    AccountLayoutExpectation {
        name: "LpEscrowState",
        discriminator: Some(LpEscrowState::DISCRIMINATOR),
        total_size: size_of::<LpEscrowState>(),
        fields: vec![
            field_spec!("discriminator", LpEscrowState, discriminator, [u8; 8]),
            field_spec!("poolState", LpEscrowState, pool_state, [u8; 32]),
            field_spec!("feeKeyMint", LpEscrowState, fee_key_mint, [u8; 32]),
            field_spec!("escrowLpVault", LpEscrowState, escrow_lp_vault, [u8; 32]),
            field_spec!(
                "vestingBeneficiary",
                LpEscrowState,
                vesting_beneficiary,
                [u8; 32]
            ),
            field_spec!("lockMode", LpEscrowState, lock_mode, u8),
            field_spec!("bump", LpEscrowState, bump, u8),
            field_spec!("vaultBump", LpEscrowState, vault_bump, u8),
            field_spec!("version", LpEscrowState, version, u8),
            field_spec!("flags", LpEscrowState, flags, u32),
            field_spec!("initialLockedLp", LpEscrowState, initial_locked_lp, u64),
            field_spec!("currentLockedLp", LpEscrowState, current_locked_lp, u64),
            field_spec!("unlockedVestedLp", LpEscrowState, unlocked_vested_lp, u64),
            field_spec!("startTimestamp", LpEscrowState, start_timestamp, i64),
            field_spec!("cliffTimestamp", LpEscrowState, cliff_timestamp, i64),
            field_spec!("endTimestamp", LpEscrowState, end_timestamp, i64),
            field_spec!(
                "lockedSqrtKPrincipal",
                LpEscrowState,
                locked_sqrt_k_principal,
                [u64; 2]
            ),
            field_spec!(
                "feeGrowthCheckpoint0X64",
                LpEscrowState,
                fee_growth_checkpoint_0_x64,
                [u64; 2]
            ),
            field_spec!(
                "feeGrowthCheckpoint1X64",
                LpEscrowState,
                fee_growth_checkpoint_1_x64,
                [u64; 2]
            ),
            field_spec!(
                "claimedFeesToken0",
                LpEscrowState,
                claimed_fees_token_0,
                u64
            ),
            field_spec!(
                "claimedFeesToken1",
                LpEscrowState,
                claimed_fees_token_1,
                u64
            ),
        ],
    }
}

fn twap_observation_expectation() -> AccountLayoutExpectation {
    AccountLayoutExpectation {
        name: "TwapObservation",
        discriminator: None,
        total_size: size_of::<TwapObservation>(),
        fields: vec![
            field_spec!("blockTimestamp", TwapObservation, block_timestamp, i64),
            field_spec!("slot", TwapObservation, slot, u64),
            field_spec!("tickCumulative", TwapObservation, tick_cumulative, [u64; 2]),
        ],
    }
}

fn twap_extension_expectation() -> AccountLayoutExpectation {
    AccountLayoutExpectation {
        name: "TwapExtension",
        discriminator: None,
        total_size: size_of::<TwapExtension>(),
        fields: vec![
            field_spec!("observationIndex", TwapExtension, observation_index, u16),
            field_spec!(
                "observationCardinality",
                TwapExtension,
                observation_cardinality,
                u16
            ),
            field_spec!(
                "maxTickDeltaPerSlot",
                TwapExtension,
                max_tick_delta_per_slot,
                u32
            ),
            field_spec!(
                "minObservationIntervalSec",
                TwapExtension,
                min_observation_interval_sec,
                u32
            ),
            field_spec!("lastTruncatedTick", TwapExtension, last_truncated_tick, i32),
            field_spec!(
                "lastObservationTimestamp",
                TwapExtension,
                last_observation_timestamp,
                i64
            ),
            field_spec!(
                "lastObservationSlot",
                TwapExtension,
                last_observation_slot,
                u64
            ),
            field_spec!(
                "lastSqrtPriceX64",
                TwapExtension,
                last_sqrt_price_x64,
                [u64; 2]
            ),
            field_spec!(
                "cumulativeTickAccumulator",
                TwapExtension,
                cumulative_tick_accumulator,
                [u64; 2]
            ),
            field_spec!(
                "cumulativeLiquidityX64",
                TwapExtension,
                cumulative_liquidity_x64,
                [u64; 2]
            ),
            field_spec!("twapReserved", TwapExtension, twap_reserved, [u64; 6]),
            field_spec!(
                "observations",
                TwapExtension,
                observations,
                [TwapObservation; 16]
            ),
        ],
    }
}

struct SpecAccountMeta {
    name: &'static str,
    is_mut: bool,
    is_signer: bool,
    is_optional_signer: bool,
    is_optional: bool,
}

struct SpecIx {
    name: &'static str,
    discriminant: u8,
    accounts: Vec<SpecAccountMeta>,
}

fn verify_program_idl(
    label: &str,
    json_src: &str,
    expected_program_id: [u8; 32],
    expected_ixs: &[IxLayoutExpectation],
    spec_ixs: &[SpecIx],
    expected_accounts: &[AccountLayoutExpectation],
    expected_types: &[AccountLayoutExpectation],
) -> Result<(), String> {
    let root = parse_json(json_src)?;
    let addr_str = root
        .get("metadata")
        .and_then(|m| m.get("address"))
        .and_then(|a| a.as_str().ok())
        .ok_or_else(|| format!("{label}: missing metadata.address"))?;
    let expected_addr = Address::new_from_array(expected_program_id).to_string();
    if addr_str != expected_addr {
        return Err(format!(
            "{label}: program ID mismatch: idl={addr_str} compiled={expected_addr}"
        ));
    }

    let json_ixs = root
        .get("instructions")
        .and_then(|v| v.as_arr().ok())
        .ok_or_else(|| format!("{label}: missing instructions array"))?;
    if json_ixs.len() != expected_ixs.len() || json_ixs.len() != spec_ixs.len() {
        return Err(format!(
            "{label}: instruction count mismatch: idl={} expected={}",
            json_ixs.len(),
            expected_ixs.len()
        ));
    }

    for (idx, (j_ix, (exp_ix, spec_ix))) in json_ixs
        .iter()
        .zip(expected_ixs.iter().zip(spec_ixs.iter()))
        .enumerate()
    {
        let j_name = j_ix
            .get("name")
            .and_then(|v| v.as_str().ok())
            .ok_or_else(|| format!("{label}: ix[{idx}] missing name"))?;
        if j_name != exp_ix.name || j_name != spec_ix.name {
            return Err(format!(
                "{label}: ix[{idx}] name mismatch: {j_name} vs {}",
                exp_ix.name
            ));
        }

        let j_disc = j_ix
            .get("discriminant")
            .and_then(|d| d.get("value"))
            .and_then(|v| v.as_i64().ok())
            .ok_or_else(|| format!("{label}.{j_name}: missing discriminant"))?;
        if j_disc != i64::from(exp_ix.discriminant) || j_disc != i64::from(spec_ix.discriminant) {
            return Err(format!(
                "{label}.{j_name}: discriminant mismatch: {j_disc} vs {}",
                exp_ix.discriminant
            ));
        }

        let j_args = j_ix
            .get("args")
            .and_then(|v| v.as_arr().ok())
            .ok_or_else(|| format!("{label}.{j_name}: missing args"))?;
        if j_args.len() != exp_ix.fields.len() {
            return Err(format!(
                "{label}.{j_name}: arg count mismatch: {} vs {}",
                j_args.len(),
                exp_ix.fields.len()
            ));
        }
        let mut cursor = 1usize; // byte 0 is discriminant
        for (arg, field_spec) in j_args.iter().zip(exp_ix.fields.iter()) {
            let arg_name = arg
                .get("name")
                .and_then(|v| v.as_str().ok())
                .ok_or_else(|| format!("{label}.{j_name}: arg missing name"))?;
            let ty_node = arg
                .get("type")
                .ok_or_else(|| format!("{label}.{j_name}.{arg_name}: missing type"))?;
            let width = shank_type_width(ty_node)?;
            if arg_name != field_spec.idl_name
                || cursor != field_spec.offset
                || width != field_spec.width
            {
                return Err(format!(
                    "{label}.{j_name}.{arg_name}: layout mismatch (offset={cursor}, width={width}) vs compiled ({}, offset={}, width={})",
                    field_spec.idl_name, field_spec.offset, field_spec.width
                ));
            }
            cursor += width;
        }
        if cursor != exp_ix.total_size {
            return Err(format!(
                "{label}.{j_name}: payload size mismatch: {cursor} vs {}",
                exp_ix.total_size
            ));
        }

        let j_accs = j_ix
            .get("accounts")
            .and_then(|v| v.as_arr().ok())
            .ok_or_else(|| format!("{label}.{j_name}: missing accounts"))?;
        if j_accs.len() != exp_ix.fixed_accounts_len || j_accs.len() != spec_ix.accounts.len() {
            return Err(format!(
                "{label}.{j_name}: account count mismatch: {} vs {} / {}",
                j_accs.len(),
                exp_ix.fixed_accounts_len,
                spec_ix.accounts.len()
            ));
        }
        for (a_idx, (ja, sa)) in j_accs.iter().zip(spec_ix.accounts.iter()).enumerate() {
            let a_name = ja
                .get("name")
                .and_then(|v| v.as_str().ok())
                .ok_or_else(|| format!("{label}.{j_name}: acc[{a_idx}] missing name"))?;
            let is_mut = ja
                .get("isMut")
                .and_then(|v| v.as_bool().ok())
                .unwrap_or(false);
            let is_signer = ja
                .get("isSigner")
                .and_then(|v| v.as_bool().ok())
                .unwrap_or(false);
            let is_opt_signer = ja
                .get("isOptionalSigner")
                .and_then(|v| v.as_bool().ok())
                .unwrap_or(false);
            let is_opt = ja
                .get("isOptional")
                .and_then(|v| v.as_bool().ok())
                .unwrap_or(false);
            if a_name != sa.name
                || is_mut != sa.is_mut
                || is_signer != sa.is_signer
                || is_opt_signer != sa.is_optional_signer
                || is_opt != sa.is_optional
            {
                return Err(format!(
                    "{label}.{j_name}.accounts[{a_idx}] ({a_name}) role mismatch"
                ));
            }
        }
    }

    let j_accounts = root
        .get("accounts")
        .and_then(|v| v.as_arr().ok())
        .ok_or_else(|| format!("{label}: missing accounts"))?;
    if j_accounts.len() != expected_accounts.len() {
        return Err(format!("{label}: account spec count mismatch"));
    }
    for (ja, exp_acc) in j_accounts.iter().zip(expected_accounts.iter()) {
        let name = ja
            .get("name")
            .and_then(|v| v.as_str().ok())
            .ok_or_else(|| format!("{label}: account missing name"))?;
        if name != exp_acc.name {
            return Err(format!("{label}: account name mismatch: {name}"));
        }
        let size = ja
            .get("size")
            .and_then(|v| v.as_i64().ok())
            .ok_or_else(|| format!("{label}.{name}: missing size"))?;
        if size != i64::try_from(exp_acc.total_size).unwrap() {
            return Err(format!(
                "{label}.{name}: size mismatch: {size} vs {}",
                exp_acc.total_size
            ));
        }
        if let Some(exp_disc) = exp_acc.discriminator {
            let j_disc = ja
                .get("discriminator")
                .and_then(|v| v.as_arr().ok())
                .ok_or_else(|| format!("{label}.{name}: missing discriminator"))?;
            if j_disc.len() != 8 {
                return Err(format!("{label}.{name}: discriminator not 8 bytes"));
            }
            for (i, b) in j_disc.iter().enumerate() {
                if b.as_i64()? != i64::from(exp_disc[i]) {
                    return Err(format!("{label}.{name}: discriminator byte {i} mismatch"));
                }
            }
        }
        let j_fields = ja
            .get("type")
            .and_then(|t| t.get("fields"))
            .and_then(|v| v.as_arr().ok())
            .ok_or_else(|| format!("{label}.{name}: missing type.fields"))?;
        if j_fields.len() != exp_acc.fields.len() {
            return Err(format!("{label}.{name}: field count mismatch"));
        }
        let mut cursor = 0usize;
        for (jf, ef) in j_fields.iter().zip(exp_acc.fields.iter()) {
            let fname = jf.get("name").and_then(|v| v.as_str().ok()).unwrap_or("");
            let width = shank_type_width(
                jf.get("type")
                    .ok_or_else(|| format!("{label}.{name}.{fname}: missing type"))?,
            )?;
            if fname != ef.idl_name || cursor != ef.offset || width != ef.width {
                return Err(format!(
                    "{label}.{name}.{fname}: offset/width mismatch ({cursor}/{width}) vs compiled ({} {}/{})",
                    ef.idl_name, ef.offset, ef.width
                ));
            }
            cursor += width;
        }
        if cursor != exp_acc.total_size {
            return Err(format!("{label}.{name}: field sum {cursor} != size"));
        }
    }

    let j_types = root
        .get("types")
        .and_then(|v| v.as_arr().ok())
        .ok_or_else(|| format!("{label}: missing types"))?;
    if j_types.len() != expected_types.len() {
        return Err(format!("{label}: type spec count mismatch"));
    }
    for (jt, exp_ty) in j_types.iter().zip(expected_types.iter()) {
        let name = jt.get("name").and_then(|v| v.as_str().ok()).unwrap_or("");
        if name != exp_ty.name {
            return Err(format!("{label}: type name mismatch: {name}"));
        }
        let j_fields = jt
            .get("type")
            .and_then(|t| t.get("fields"))
            .and_then(|v| v.as_arr().ok())
            .ok_or_else(|| format!("{label}.{name}: missing type.fields"))?;
        if j_fields.len() != exp_ty.fields.len() {
            return Err(format!("{label}.{name}: type field count mismatch"));
        }
        let mut cursor = 0usize;
        for (jf, ef) in j_fields.iter().zip(exp_ty.fields.iter()) {
            let fname = jf.get("name").and_then(|v| v.as_str().ok()).unwrap_or("");
            let width = shank_type_width(
                jf.get("type")
                    .ok_or_else(|| format!("{label}.{name}.{fname}: missing type"))?,
            )?;
            if fname != ef.idl_name || cursor != ef.offset || width != ef.width {
                return Err(format!("{label}.{name}.{fname}: offset/width mismatch"));
            }
            cursor += width;
        }
        if cursor != exp_ty.total_size {
            return Err(format!("{label}.{name}: type field sum {cursor} != size"));
        }
    }

    let j_errors = root
        .get("errors")
        .and_then(|v| v.as_arr().ok())
        .ok_or_else(|| format!("{label}: missing errors"))?;
    if j_errors.len() != ProtocolError::COUNT || j_errors.len() != 53 {
        return Err(format!("{label}: expected 53 errors"));
    }
    for (je, pe) in j_errors.iter().zip(ProtocolError::ALL.iter()) {
        let code = je.get("code").and_then(|v| v.as_i64().ok()).unwrap_or(-1);
        let name = je.get("name").and_then(|v| v.as_str().ok()).unwrap_or("");
        if code != i64::from(pe.code()) || name != pe.name() {
            return Err(format!(
                "{label}: error mismatch ({code}, {name}) vs ({}, {})",
                pe.code(),
                pe.name()
            ));
        }
    }

    Ok(())
}

fn verify_both_idls_from_paths(universal_path: &Path, escrow_path: &Path) -> Result<(), String> {
    let universal_src = fs::read_to_string(universal_path).map_err(|e| e.to_string())?;
    let escrow_src = fs::read_to_string(escrow_path).map_err(|e| e.to_string())?;

    let universal_specs: Vec<SpecIx> = universal_idl_specs::INSTRUCTION_SPECS
        .iter()
        .map(|s| SpecIx {
            name: s.name,
            discriminant: s.discriminant,
            accounts: s
                .accounts
                .iter()
                .map(|a| SpecAccountMeta {
                    name: a.name,
                    is_mut: a.is_mut,
                    is_signer: a.is_signer,
                    is_optional_signer: a.is_optional_signer,
                    is_optional: a.is_optional,
                })
                .collect(),
        })
        .collect();

    let escrow_specs: Vec<SpecIx> = lp_escrow_idl_specs::INSTRUCTION_SPECS
        .iter()
        .map(|s| SpecIx {
            name: s.name,
            discriminant: s.discriminant,
            accounts: s
                .accounts
                .iter()
                .map(|a| SpecAccountMeta {
                    name: a.name,
                    is_mut: a.is_mut,
                    is_signer: a.is_signer,
                    is_optional_signer: a.is_optional_signer,
                    is_optional: a.is_optional,
                })
                .collect(),
        })
        .collect();

    verify_program_idl(
        "universal_amm",
        &universal_src,
        universal_amm::ID,
        &universal_ix_expectations(),
        &universal_specs,
        &[
            pool_state_expectation(),
            amm_config_expectation(),
            support_mint_badge_expectation(),
            verified_hook_registry_expectation(),
        ],
        &[twap_observation_expectation(), twap_extension_expectation()],
    )?;

    verify_program_idl(
        "lp_escrow",
        &escrow_src,
        lp_escrow::ID,
        &escrow_ix_expectations(),
        &escrow_specs,
        &[lp_escrow_state_expectation()],
        &[],
    )?;

    Ok(())
}

#[test]
fn idl_matches_compiled_amm_abi_and_program_layouts() {
    let root = workspace_root();
    verify_both_idls_from_paths(
        &root.join("idl").join("universal_amm.json"),
        &root.join("idl").join("lp_escrow.json"),
    )
    .expect("committed IDLs must match compiled amm_abi and program layouts");
}

fn with_temp_mutated_idls<F>(tag: &str, mutate_universal: F) -> Result<(), String>
where
    F: FnOnce(&str) -> String,
{
    let root = workspace_root();
    let u_orig = fs::read_to_string(root.join("idl").join("universal_amm.json"))
        .unwrap()
        .replace("\r\n", "\n");
    let e_orig = fs::read_to_string(root.join("idl").join("lp_escrow.json"))
        .unwrap()
        .replace("\r\n", "\n");
    let mutated = mutate_universal(&u_orig);
    assert_ne!(
        mutated, u_orig,
        "mutation {tag} did not alter universal_amm.json"
    );
    let dir = std::env::temp_dir().join(format!("tre29_idl_mut_{tag}_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let u_path = dir.join("universal_amm.json");
    let e_path = dir.join("lp_escrow.json");
    fs::write(&u_path, mutated).unwrap();
    fs::write(&e_path, e_orig).unwrap();
    let res = verify_both_idls_from_paths(&u_path, &e_path);
    let _ = fs::remove_dir_all(&dir);
    res
}

#[test]
fn deliberate_idl_mutations_fail_closed() {
    // 1. Mutate payload length (change lpTokenAmount u64 -> u32 in deposit)
    let err_len = with_temp_mutated_idls("len", |s| {
        s.replacen(
            "\"name\": \"lpTokenAmount\",\n          \"type\": \"u64\"",
            "\"name\": \"lpTokenAmount\",\n          \"type\": \"u32\"",
            1,
        )
    })
    .unwrap_err();
    assert!(err_len.contains("layout mismatch"), "unexpected: {err_len}");

    // 2. Mutate field offset while keeping total payload size identical (swap poolNonce u16 & creatorFeeRate u32)
    let err_off = with_temp_mutated_idls("offset", |s| {
        s.replacen(
            "\"name\": \"poolNonce\",\n          \"type\": \"u16\"",
            "\"name\": \"poolNonce\",\n          \"type\": \"u32\"",
            1,
        )
        .replacen(
            "\"name\": \"creatorFeeRate\",\n          \"type\": \"u32\"",
            "\"name\": \"creatorFeeRate\",\n          \"type\": \"u16\"",
            1,
        )
    })
    .unwrap_err();
    assert!(err_off.contains("layout mismatch"), "unexpected: {err_off}");

    // 3. Mutate discriminant (deposit value 1 -> 99)
    let err_disc = with_temp_mutated_idls("disc", |s| {
        s.replacen(
            "\"discriminant\": {\n        \"type\": \"u8\",\n        \"value\": 1\n      }",
            "\"discriminant\": {\n        \"type\": \"u8\",\n        \"value\": 99\n      }",
            1,
        )
    })
    .unwrap_err();
    assert!(
        err_disc.contains("discriminant mismatch"),
        "unexpected: {err_disc}"
    );

    // 4. Mutate account role (depositor isSigner true -> false)
    let err_role = with_temp_mutated_idls("role", |s| {
        s.replacen(
            "\"name\": \"depositor\",\n          \"isMut\": false,\n          \"isSigner\": true",
            "\"name\": \"depositor\",\n          \"isMut\": false,\n          \"isSigner\": false",
            1,
        )
    })
    .unwrap_err();
    assert!(err_role.contains("role mismatch"), "unexpected: {err_role}");

    // 5. Mutate program ID in metadata.address
    let err_prog = with_temp_mutated_idls("prog", |s| {
        s.replacen(
            "uxqLM7VQu3JRtf42ChYq1Y6VqSjwxBKVGwWWozwSHg4",
            "11111111111111111111111111111111",
            1,
        )
    })
    .unwrap_err();
    assert!(
        err_prog.contains("program ID mismatch"),
        "unexpected: {err_prog}"
    );
}
