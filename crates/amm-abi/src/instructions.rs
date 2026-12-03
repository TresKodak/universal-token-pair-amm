//! Versioned Phase 1 instruction opcodes (`0x00..=0x0F`), account count constants,
//! and fixed-size little-endian wire payload codecs matching `SPEC.md` §5 byte-for-byte.
//!
//! Every `encode` / `decode` routine operates on unaligned `&[u8]` slices via explicit
//! little-endian byte conversions (`0` heap allocations, `0` undefined behavior on unaligned
//! SBF or host instruction buffers) while rejecting non-zero padding bytes fail-closed.

use crate::error::AbiError;
use crate::events::EVENT_IX_TAG_LE;
use crate::types::PubkeyBytes;

// ── Phase 1 Instruction Discriminants (`0x00..=0x0F`, `SPEC.md` §5) ──────────

pub const IX_INITIALIZE: u8 = 0x00;
pub const IX_DEPOSIT: u8 = 0x01;
pub const IX_WITHDRAW: u8 = 0x02;
pub const IX_SWAP_BASE_IN: u8 = 0x03;
pub const IX_SWAP_BASE_OUT: u8 = 0x04;
pub const IX_ZAP_IN: u8 = 0x05;
pub const IX_ZAP_OUT: u8 = 0x06;
pub const IX_LOCK_LP: u8 = 0x07;
pub const IX_CLAIM_LOCKED_FEE: u8 = 0x08;
pub const IX_UNLOCK_VESTED_LP: u8 = 0x09;
pub const IX_COLLECT_EXCESS_LAMPORTS: u8 = 0x0A;
pub const IX_UPDATE_POOL_STATUS: u8 = 0x0B;
pub const IX_INITIALIZE_AMM_CONFIG: u8 = 0x0C;
pub const IX_COLLECT_PROTOCOL_AND_FUND_FEES: u8 = 0x0D;
pub const IX_COLLECT_CREATOR_FEE_PERMISSIONLESS: u8 = 0x0E;
pub const IX_CLEANUP_UNACTIVATED_POOL: u8 = 0x0F;

// ── Fixed Account List Lengths (`SPEC.md` §5.1–§5.12) ────────────────────────

pub const ACCOUNTS_LEN_INITIALIZE: usize = 18;
pub const ACCOUNTS_LEN_DEPOSIT: usize = 16;
pub const ACCOUNTS_LEN_WITHDRAW: usize = 16;
pub const ACCOUNTS_LEN_SWAP_BASE: usize = 13; // +1 optional referral ATA when `has_referral == 1`
pub const ACCOUNTS_LEN_ZAP: usize = 13;
pub const ACCOUNTS_LEN_LOCK_LP: usize = 13;
pub const ACCOUNTS_LEN_CLAIM_LOCKED_FEE: usize = 18;
pub const ACCOUNTS_LEN_UNLOCK_VESTED_LP: usize = 9;
pub const ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS: usize = 9;
pub const ACCOUNTS_LEN_UPDATE_POOL_STATUS: usize = 5;
pub const ACCOUNTS_LEN_INITIALIZE_AMM_CONFIG: usize = 10;
pub const ACCOUNTS_LEN_CLEANUP_UNACTIVATED_POOL: usize = 10;

// ── Typed Enumerations for Instruction Arguments ─────────────────────────────

/// Solana account shape targeted by `CollectExcessLamports` (`SPEC.md` §5.11, §6).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExcessLamportsAccountShape {
    /// Program-owned data account (`PoolState`, `AmmConfig`, `LpEscrowState`).
    ProgramState = 0,
    /// Non-native SPL Token / Token-2022 vault via `WithdrawExcessLamports` (`disc = 38`).
    TokenVaultWithdrawExcess = 1,
    /// Native `wSOL` vault via atomic `SyncNative (17) -> delta -> UnwrapLamports (45)`.
    WsolSyncUnwrap = 2,
}

impl ExcessLamportsAccountShape {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::ProgramState),
            1 => Some(Self::TokenVaultWithdrawExcess),
            2 => Some(Self::WsolSyncUnwrap),
            _ => None,
        }
    }
}

/// Token side selector (`0 = Token 0`, `1 = Token 1`) used by `ZapIn` and `ZapOut`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenSide {
    Token0 = 0,
    Token1 = 1,
}

impl TokenSide {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Token0),
            1 => Some(Self::Token1),
            _ => None,
        }
    }
}

/// Fee bucket selector for `CollectProtocolAndFundFees` (`0x0D`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolAndFundClaimTarget {
    Both = 0,
    ProtocolOnly = 1,
    FundOnly = 2,
}

impl ProtocolAndFundClaimTarget {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Both),
            1 => Some(Self::ProtocolOnly),
            2 => Some(Self::FundOnly),
            _ => None,
        }
    }
}

// ── Internal LE Slice Helpers ────────────────────────────────────────────────

#[inline]
fn require_len_and_tag(data: &[u8], expected_len: usize, expected_tag: u8) -> Result<(), AbiError> {
    let Some(&tag) = data.first() else {
        return Err(AbiError::InvalidLength {
            expected: expected_len,
            actual: 0,
        });
    };
    if tag != expected_tag {
        return Err(AbiError::InvalidInstructionDiscriminant(tag));
    }
    if data.len() != expected_len {
        return Err(AbiError::InvalidLength {
            expected: expected_len,
            actual: data.len(),
        });
    }
    Ok(())
}

#[inline]
fn require_all_zero(slice: &[u8]) -> Result<(), AbiError> {
    let mut i = 0;
    while i < slice.len() {
        if slice[i] != 0 {
            return Err(AbiError::NonZeroPaddingOrReserved);
        }
        i += 1;
    }
    Ok(())
}

#[inline]
fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

#[inline]
fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[inline]
fn read_u64_le(data: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

#[inline]
fn read_i64_le(data: &[u8], offset: usize) -> i64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[offset..offset + 8]);
    i64::from_le_bytes(buf)
}

#[inline]
fn read_pubkey(data: &[u8], offset: usize) -> PubkeyBytes {
    let mut out = [0u8; 32];
    out.copy_from_slice(&data[offset..offset + 32]);
    out
}

#[inline]
fn require_bool_u8(field: &'static str, v: u8) -> Result<(), AbiError> {
    if v > 1 {
        return Err(AbiError::InvalidFieldValue { field, value: v });
    }
    Ok(())
}

// ── 5.1 `Initialize` (`0x00`, `40` Bytes Exact) ──────────────────────────────

/// `Initialize` instruction payload (`40` bytes exact, `SPEC.md` §5.1).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitializeIx {
    pub discriminant: u8,          //  0..1  (0x00)
    pub curve_type: u8,            //  1..2
    pub addressing_mode: u8,       //  2..3
    pub fee_collection_mode: u8,   //  3..4
    pub enable_twap: u8,           //  4..5
    pub hook_0_accounts_len: u8,   //  5..6
    pub hook_1_accounts_len: u8,   //  6..7
    pub sandboxed_hook_opt_in: u8, //  7..8
    pub pool_nonce: u16,           //  8..10
    pub padding: [u8; 2],          // 10..12 ([0; 2])
    pub creator_fee_rate: u32,     // 12..16
    pub init_amount_0: u64,        // 16..24
    pub init_amount_1: u64,        // 24..32
    pub open_time: i64,            // 32..40
}

const _: () = assert!(core::mem::size_of::<InitializeIx>() == 40);
const _: () = assert!(core::mem::align_of::<InitializeIx>() == 8);

impl InitializeIx {
    pub const DISCRIMINANT: u8 = IX_INITIALIZE;
    pub const LEN: usize = 40;

    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        curve_type: u8,
        addressing_mode: u8,
        fee_collection_mode: u8,
        enable_twap: u8,
        hook_0_accounts_len: u8,
        hook_1_accounts_len: u8,
        sandboxed_hook_opt_in: u8,
        pool_nonce: u16,
        creator_fee_rate: u32,
        init_amount_0: u64,
        init_amount_1: u64,
        open_time: i64,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            curve_type,
            addressing_mode,
            fee_collection_mode,
            enable_twap,
            hook_0_accounts_len,
            hook_1_accounts_len,
            sandboxed_hook_opt_in,
            pool_nonce,
            padding: [0; 2],
            creator_fee_rate,
            init_amount_0,
            init_amount_1,
            open_time,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.curve_type;
        out[2] = self.addressing_mode;
        out[3] = self.fee_collection_mode;
        out[4] = self.enable_twap;
        out[5] = self.hook_0_accounts_len;
        out[6] = self.hook_1_accounts_len;
        out[7] = self.sandboxed_hook_opt_in;
        out[8..10].copy_from_slice(&self.pool_nonce.to_le_bytes());
        out[10..12].copy_from_slice(&[0u8; 2]);
        out[12..16].copy_from_slice(&self.creator_fee_rate.to_le_bytes());
        out[16..24].copy_from_slice(&self.init_amount_0.to_le_bytes());
        out[24..32].copy_from_slice(&self.init_amount_1.to_le_bytes());
        out[32..40].copy_from_slice(&self.open_time.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[10..12])?;
        if data[1] > 3 {
            return Err(AbiError::InvalidFieldValue {
                field: "curve_type",
                value: data[1],
            });
        }
        require_bool_u8("addressing_mode", data[2])?;
        if data[3] > 3 {
            return Err(AbiError::InvalidFieldValue {
                field: "fee_collection_mode",
                value: data[3],
            });
        }
        require_bool_u8("enable_twap", data[4])?;
        require_bool_u8("sandboxed_hook_opt_in", data[7])?;
        Ok(Self {
            discriminant: data[0],
            curve_type: data[1],
            addressing_mode: data[2],
            fee_collection_mode: data[3],
            enable_twap: data[4],
            hook_0_accounts_len: data[5],
            hook_1_accounts_len: data[6],
            sandboxed_hook_opt_in: data[7],
            pool_nonce: read_u16_le(data, 8),
            padding: [0; 2],
            creator_fee_rate: read_u32_le(data, 12),
            init_amount_0: read_u64_le(data, 16),
            init_amount_1: read_u64_le(data, 24),
            open_time: read_i64_le(data, 32),
        })
    }
}

// ── 5.2 `Deposit` (`0x01`, `32` Bytes Exact) ─────────────────────────────────

/// `Deposit` instruction payload (`32` bytes exact, `SPEC.md` §5.2).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositIx {
    pub discriminant: u8,            //  0..1  (0x01)
    pub hook_0_accounts_len: u8,     //  1..2
    pub hook_1_accounts_len: u8,     //  2..3
    pub padding: [u8; 5],            //  3..8  ([0; 5])
    pub lp_token_amount: u64,        //  8..16
    pub maximum_token_0_amount: u64, // 16..24
    pub maximum_token_1_amount: u64, // 24..32
}

const _: () = assert!(core::mem::size_of::<DepositIx>() == 32);
const _: () = assert!(core::mem::align_of::<DepositIx>() == 8);

impl DepositIx {
    pub const DISCRIMINANT: u8 = IX_DEPOSIT;
    pub const LEN: usize = 32;

    pub const fn new(
        lp_token_amount: u64,
        maximum_token_0_amount: u64,
        maximum_token_1_amount: u64,
        hook_0_accounts_len: u8,
        hook_1_accounts_len: u8,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            hook_0_accounts_len,
            hook_1_accounts_len,
            padding: [0; 5],
            lp_token_amount,
            maximum_token_0_amount,
            maximum_token_1_amount,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.hook_0_accounts_len;
        out[2] = self.hook_1_accounts_len;
        out[8..16].copy_from_slice(&self.lp_token_amount.to_le_bytes());
        out[16..24].copy_from_slice(&self.maximum_token_0_amount.to_le_bytes());
        out[24..32].copy_from_slice(&self.maximum_token_1_amount.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[3..8])?;
        Ok(Self {
            discriminant: data[0],
            hook_0_accounts_len: data[1],
            hook_1_accounts_len: data[2],
            padding: [0; 5],
            lp_token_amount: read_u64_le(data, 8),
            maximum_token_0_amount: read_u64_le(data, 16),
            maximum_token_1_amount: read_u64_le(data, 24),
        })
    }
}

// ── 5.3 `Withdraw` (`0x02`, `32` Bytes Exact) ────────────────────────────────

/// `Withdraw` instruction payload (`32` bytes exact, `SPEC.md` §5.3).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawIx {
    pub discriminant: u8,            //  0..1  (0x02)
    pub hook_0_accounts_len: u8,     //  1..2
    pub hook_1_accounts_len: u8,     //  2..3
    pub padding: [u8; 5],            //  3..8  ([0; 5])
    pub lp_token_amount: u64,        //  8..16
    pub minimum_token_0_amount: u64, // 16..24
    pub minimum_token_1_amount: u64, // 24..32
}

const _: () = assert!(core::mem::size_of::<WithdrawIx>() == 32);
const _: () = assert!(core::mem::align_of::<WithdrawIx>() == 8);

impl WithdrawIx {
    pub const DISCRIMINANT: u8 = IX_WITHDRAW;
    pub const LEN: usize = 32;

    pub const fn new(
        lp_token_amount: u64,
        minimum_token_0_amount: u64,
        minimum_token_1_amount: u64,
        hook_0_accounts_len: u8,
        hook_1_accounts_len: u8,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            hook_0_accounts_len,
            hook_1_accounts_len,
            padding: [0; 5],
            lp_token_amount,
            minimum_token_0_amount,
            minimum_token_1_amount,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.hook_0_accounts_len;
        out[2] = self.hook_1_accounts_len;
        out[8..16].copy_from_slice(&self.lp_token_amount.to_le_bytes());
        out[16..24].copy_from_slice(&self.minimum_token_0_amount.to_le_bytes());
        out[24..32].copy_from_slice(&self.minimum_token_1_amount.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[3..8])?;
        Ok(Self {
            discriminant: data[0],
            hook_0_accounts_len: data[1],
            hook_1_accounts_len: data[2],
            padding: [0; 5],
            lp_token_amount: read_u64_le(data, 8),
            minimum_token_0_amount: read_u64_le(data, 16),
            minimum_token_1_amount: read_u64_le(data, 24),
        })
    }
}

// ── 5.4 `SwapBaseIn` (`0x03`, `24` Bytes Exact) ──────────────────────────────

/// `SwapBaseIn` instruction payload (`24` bytes exact, `SPEC.md` §5.4).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapBaseInIx {
    pub discriminant: u8,          //  0..1  (0x03)
    pub has_referral: u8,          //  1..2  (0 or 1)
    pub hook_in_accounts_len: u8,  //  2..3
    pub hook_out_accounts_len: u8, //  3..4
    pub padding: [u8; 4],          //  4..8  ([0; 4])
    pub amount_in: u64,            //  8..16
    pub minimum_amount_out: u64,   // 16..24
}

const _: () = assert!(core::mem::size_of::<SwapBaseInIx>() == 24);
const _: () = assert!(core::mem::align_of::<SwapBaseInIx>() == 8);

impl SwapBaseInIx {
    pub const DISCRIMINANT: u8 = IX_SWAP_BASE_IN;
    pub const LEN: usize = 24;

    pub const fn new(
        amount_in: u64,
        minimum_amount_out: u64,
        has_referral: u8,
        hook_in_accounts_len: u8,
        hook_out_accounts_len: u8,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            has_referral,
            hook_in_accounts_len,
            hook_out_accounts_len,
            padding: [0; 4],
            amount_in,
            minimum_amount_out,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.has_referral;
        out[2] = self.hook_in_accounts_len;
        out[3] = self.hook_out_accounts_len;
        out[8..16].copy_from_slice(&self.amount_in.to_le_bytes());
        out[16..24].copy_from_slice(&self.minimum_amount_out.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[4..8])?;
        require_bool_u8("has_referral", data[1])?;
        Ok(Self {
            discriminant: data[0],
            has_referral: data[1],
            hook_in_accounts_len: data[2],
            hook_out_accounts_len: data[3],
            padding: [0; 4],
            amount_in: read_u64_le(data, 8),
            minimum_amount_out: read_u64_le(data, 16),
        })
    }
}

// ── 5.5 `SwapBaseOut` (`0x04`, `24` Bytes Exact) ─────────────────────────────

/// `SwapBaseOut` instruction payload (`24` bytes exact, `SPEC.md` §5.5).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapBaseOutIx {
    pub discriminant: u8,          //  0..1  (0x04)
    pub has_referral: u8,          //  1..2  (0 or 1)
    pub hook_in_accounts_len: u8,  //  2..3
    pub hook_out_accounts_len: u8, //  3..4
    pub padding: [u8; 4],          //  4..8  ([0; 4])
    pub maximum_amount_in: u64,    //  8..16
    pub amount_out: u64,           // 16..24
}

const _: () = assert!(core::mem::size_of::<SwapBaseOutIx>() == 24);
const _: () = assert!(core::mem::align_of::<SwapBaseOutIx>() == 8);

impl SwapBaseOutIx {
    pub const DISCRIMINANT: u8 = IX_SWAP_BASE_OUT;
    pub const LEN: usize = 24;

    pub const fn new(
        maximum_amount_in: u64,
        amount_out: u64,
        has_referral: u8,
        hook_in_accounts_len: u8,
        hook_out_accounts_len: u8,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            has_referral,
            hook_in_accounts_len,
            hook_out_accounts_len,
            padding: [0; 4],
            maximum_amount_in,
            amount_out,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.has_referral;
        out[2] = self.hook_in_accounts_len;
        out[3] = self.hook_out_accounts_len;
        out[8..16].copy_from_slice(&self.maximum_amount_in.to_le_bytes());
        out[16..24].copy_from_slice(&self.amount_out.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[4..8])?;
        require_bool_u8("has_referral", data[1])?;
        Ok(Self {
            discriminant: data[0],
            has_referral: data[1],
            hook_in_accounts_len: data[2],
            hook_out_accounts_len: data[3],
            padding: [0; 4],
            maximum_amount_in: read_u64_le(data, 8),
            amount_out: read_u64_le(data, 16),
        })
    }
}

// ── 5.6 `ZapIn` (`0x05`, `24` Bytes Exact) ───────────────────────────────────

/// `ZapIn` single-transfer atomic liquidity entry payload (`24` bytes exact, `SPEC.md` §5.6).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZapInIx {
    pub discriminant: u8,    //  0..1  (0x05)
    pub input_side: u8,      //  1..2  (0 = Token 0, 1 = Token 1)
    pub padding: [u8; 6],    //  2..8  ([0; 6])
    pub amount_in: u64,      //  8..16
    pub minimum_lp_out: u64, // 16..24
}

const _: () = assert!(core::mem::size_of::<ZapInIx>() == 24);
const _: () = assert!(core::mem::align_of::<ZapInIx>() == 8);

impl ZapInIx {
    pub const DISCRIMINANT: u8 = IX_ZAP_IN;
    pub const LEN: usize = 24;

    pub const fn new(input_side: u8, amount_in: u64, minimum_lp_out: u64) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            input_side,
            padding: [0; 6],
            amount_in,
            minimum_lp_out,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.input_side;
        out[8..16].copy_from_slice(&self.amount_in.to_le_bytes());
        out[16..24].copy_from_slice(&self.minimum_lp_out.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[2..8])?;
        require_bool_u8("input_side", data[1])?;
        Ok(Self {
            discriminant: data[0],
            input_side: data[1],
            padding: [0; 6],
            amount_in: read_u64_le(data, 8),
            minimum_lp_out: read_u64_le(data, 16),
        })
    }
}

// ── 5.7 `ZapOut` (`0x06`, `24` Bytes Exact) ──────────────────────────────────

/// `ZapOut` single-transfer atomic liquidity exit payload (`24` bytes exact, `SPEC.md` §5.7).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZapOutIx {
    pub discriminant: u8,        //  0..1  (0x06)
    pub output_side: u8,         //  1..2  (0 = Token 0, 1 = Token 1)
    pub padding: [u8; 6],        //  2..8  ([0; 6])
    pub lp_token_amount: u64,    //  8..16
    pub minimum_amount_out: u64, // 16..24
}

const _: () = assert!(core::mem::size_of::<ZapOutIx>() == 24);
const _: () = assert!(core::mem::align_of::<ZapOutIx>() == 8);

impl ZapOutIx {
    pub const DISCRIMINANT: u8 = IX_ZAP_OUT;
    pub const LEN: usize = 24;

    pub const fn new(output_side: u8, lp_token_amount: u64, minimum_amount_out: u64) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            output_side,
            padding: [0; 6],
            lp_token_amount,
            minimum_amount_out,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.output_side;
        out[8..16].copy_from_slice(&self.lp_token_amount.to_le_bytes());
        out[16..24].copy_from_slice(&self.minimum_amount_out.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[2..8])?;
        require_bool_u8("output_side", data[1])?;
        Ok(Self {
            discriminant: data[0],
            output_side: data[1],
            padding: [0; 6],
            lp_token_amount: read_u64_le(data, 8),
            minimum_amount_out: read_u64_le(data, 16),
        })
    }
}

// ── 5.8 `LockLp` (`0x07`, `64` Bytes Exact) ──────────────────────────────────

/// `LockLp` Lock & Earn LP escrow creation payload (`64` bytes exact, `SPEC.md` §5.8).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockLpIx {
    pub discriminant: u8,                 //  0..1  (0x07)
    pub lock_mode: u8,                    //  1..2  (0 = Permanent, 1 = CliffLinearVesting)
    pub padding: [u8; 6],                 //  2..8  ([0; 6])
    pub lp_amount: u64,                   //  8..16
    pub cliff_timestamp: i64,             // 16..24
    pub end_timestamp: i64,               // 24..32
    pub vesting_beneficiary: PubkeyBytes, // 32..64
}

const _: () = assert!(core::mem::size_of::<LockLpIx>() == 64);
const _: () = assert!(core::mem::align_of::<LockLpIx>() == 8);

impl LockLpIx {
    pub const DISCRIMINANT: u8 = IX_LOCK_LP;
    pub const LEN: usize = 64;

    pub const fn new(
        lock_mode: u8,
        lp_amount: u64,
        cliff_timestamp: i64,
        end_timestamp: i64,
        vesting_beneficiary: PubkeyBytes,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            lock_mode,
            padding: [0; 6],
            lp_amount,
            cliff_timestamp,
            end_timestamp,
            vesting_beneficiary,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.lock_mode;
        out[8..16].copy_from_slice(&self.lp_amount.to_le_bytes());
        out[16..24].copy_from_slice(&self.cliff_timestamp.to_le_bytes());
        out[24..32].copy_from_slice(&self.end_timestamp.to_le_bytes());
        out[32..64].copy_from_slice(&self.vesting_beneficiary);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[2..8])?;
        require_bool_u8("lock_mode", data[1])?;
        Ok(Self {
            discriminant: data[0],
            lock_mode: data[1],
            padding: [0; 6],
            lp_amount: read_u64_le(data, 8),
            cliff_timestamp: read_i64_le(data, 16),
            end_timestamp: read_i64_le(data, 24),
            vesting_beneficiary: read_pubkey(data, 32),
        })
    }
}

// ── 5.9 `ClaimLockedFee` (`0x08`, `16` Bytes Exact) ──────────────────────────

/// `ClaimLockedFee` Fee Key NFT yield claim payload (`16` bytes exact, `SPEC.md` §5.9).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimLockedFeeIx {
    pub discriminant: u8,        //  0..1  (0x08)
    pub hook_0_accounts_len: u8, //  1..2
    pub hook_1_accounts_len: u8, //  2..3
    pub padding: [u8; 5],        //  3..8  ([0; 5])
    pub max_lp_fee_shares: u64,  //  8..16
}

const _: () = assert!(core::mem::size_of::<ClaimLockedFeeIx>() == 16);
const _: () = assert!(core::mem::align_of::<ClaimLockedFeeIx>() == 8);

impl ClaimLockedFeeIx {
    pub const DISCRIMINANT: u8 = IX_CLAIM_LOCKED_FEE;
    pub const LEN: usize = 16;

    pub const fn new(
        max_lp_fee_shares: u64,
        hook_0_accounts_len: u8,
        hook_1_accounts_len: u8,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            hook_0_accounts_len,
            hook_1_accounts_len,
            padding: [0; 5],
            max_lp_fee_shares,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.hook_0_accounts_len;
        out[2] = self.hook_1_accounts_len;
        out[8..16].copy_from_slice(&self.max_lp_fee_shares.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[3..8])?;
        Ok(Self {
            discriminant: data[0],
            hook_0_accounts_len: data[1],
            hook_1_accounts_len: data[2],
            padding: [0; 5],
            max_lp_fee_shares: read_u64_le(data, 8),
        })
    }
}

// ── 5.10 `UnlockVestedLp` (`0x09`, `16` Bytes Exact) ─────────────────────────

/// `UnlockVestedLp` cliff/linear principal unlock payload (`16` bytes exact, `SPEC.md` §5.10).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockVestedLpIx {
    pub discriminant: u8,   //  0..1  (0x09)
    pub padding: [u8; 7],   //  1..8  ([0; 7])
    pub max_unlock_lp: u64, //  8..16
}

const _: () = assert!(core::mem::size_of::<UnlockVestedLpIx>() == 16);
const _: () = assert!(core::mem::align_of::<UnlockVestedLpIx>() == 8);

impl UnlockVestedLpIx {
    pub const DISCRIMINANT: u8 = IX_UNLOCK_VESTED_LP;
    pub const LEN: usize = 16;

    pub const fn new(max_unlock_lp: u64) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            padding: [0; 7],
            max_unlock_lp,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[8..16].copy_from_slice(&self.max_unlock_lp.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[1..8])?;
        Ok(Self {
            discriminant: data[0],
            padding: [0; 7],
            max_unlock_lp: read_u64_le(data, 8),
        })
    }
}

// ── 5.11 `CollectExcessLamports` (`0x0A`, `8` Bytes Exact) ───────────────────

/// `CollectExcessLamports` SIMD-0437 rent-reclaim payload (`8` bytes exact, `SPEC.md` §5.11).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectExcessLamportsIx {
    pub discriminant: u8,  // 0..1 (0x0A)
    pub account_shape: u8, // 1..2 (0, 1, or 2)
    pub padding: [u8; 6],  // 2..8 ([0; 6])
}

const _: () = assert!(core::mem::size_of::<CollectExcessLamportsIx>() == 8);

impl CollectExcessLamportsIx {
    pub const DISCRIMINANT: u8 = IX_COLLECT_EXCESS_LAMPORTS;
    pub const LEN: usize = 8;

    pub const fn new(account_shape: u8) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            account_shape,
            padding: [0; 6],
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        [Self::DISCRIMINANT, self.account_shape, 0, 0, 0, 0, 0, 0]
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[2..8])?;
        if ExcessLamportsAccountShape::from_u8(data[1]).is_none() {
            return Err(AbiError::InvalidFieldValue {
                field: "account_shape",
                value: data[1],
            });
        }
        Ok(Self {
            discriminant: data[0],
            account_shape: data[1],
            padding: [0; 6],
        })
    }
}

// ── 5.12 `UpdatePoolStatus` (`0x0B`, `8` Bytes Exact) ────────────────────────

/// `UpdatePoolStatus` governance circuit-breaker payload (`8` bytes exact, `SPEC.md` §5.12).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdatePoolStatusIx {
    pub discriminant: u8, // 0..1 (0x0B)
    pub new_status: u8,   // 1..2
    pub padding: [u8; 6], // 2..8 ([0; 6])
}

const _: () = assert!(core::mem::size_of::<UpdatePoolStatusIx>() == 8);

impl UpdatePoolStatusIx {
    pub const DISCRIMINANT: u8 = IX_UPDATE_POOL_STATUS;
    pub const LEN: usize = 8;

    pub const fn new(new_status: u8) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            new_status,
            padding: [0; 6],
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        [Self::DISCRIMINANT, self.new_status, 0, 0, 0, 0, 0, 0]
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[2..8])?;
        Ok(Self {
            discriminant: data[0],
            new_status: data[1],
            padding: [0; 6],
        })
    }
}

// ── 5.13 Companion Administrative & Creator Fee Instructions (`0x0C..=0x0F`) ─

/// `InitializeAmmConfig` tier creation payload (`40` bytes exact, `SPEC.md` §5.13 & §2.4).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitializeAmmConfigIx {
    pub discriminant: u8,              //  0..1  (0x0C)
    pub disable_create_pool: u8,       //  1..2  (0 or 1)
    pub index: u16,                    //  2..4
    pub trade_fee_rate: u32,           //  4..8
    pub protocol_fee_rate: u32,        //  8..12
    pub fund_fee_rate: u32,            // 12..16
    pub default_creator_fee_rate: u32, // 16..20
    pub referral_carveout_rate: u32,   // 20..24
    pub curve_support_mask: u32,       // 24..28
    pub padding: [u8; 4],              // 28..32 ([0; 4])
    pub create_pool_fee_lamports: u64, // 32..40
}

const _: () = assert!(core::mem::size_of::<InitializeAmmConfigIx>() == 40);
const _: () = assert!(core::mem::align_of::<InitializeAmmConfigIx>() == 8);

impl InitializeAmmConfigIx {
    pub const DISCRIMINANT: u8 = IX_INITIALIZE_AMM_CONFIG;
    pub const LEN: usize = 40;

    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        index: u16,
        disable_create_pool: u8,
        trade_fee_rate: u32,
        protocol_fee_rate: u32,
        fund_fee_rate: u32,
        default_creator_fee_rate: u32,
        referral_carveout_rate: u32,
        curve_support_mask: u32,
        create_pool_fee_lamports: u64,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            disable_create_pool,
            index,
            trade_fee_rate,
            protocol_fee_rate,
            fund_fee_rate,
            default_creator_fee_rate,
            referral_carveout_rate,
            curve_support_mask,
            padding: [0; 4],
            create_pool_fee_lamports,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.disable_create_pool;
        out[2..4].copy_from_slice(&self.index.to_le_bytes());
        out[4..8].copy_from_slice(&self.trade_fee_rate.to_le_bytes());
        out[8..12].copy_from_slice(&self.protocol_fee_rate.to_le_bytes());
        out[12..16].copy_from_slice(&self.fund_fee_rate.to_le_bytes());
        out[16..20].copy_from_slice(&self.default_creator_fee_rate.to_le_bytes());
        out[20..24].copy_from_slice(&self.referral_carveout_rate.to_le_bytes());
        out[24..28].copy_from_slice(&self.curve_support_mask.to_le_bytes());
        out[32..40].copy_from_slice(&self.create_pool_fee_lamports.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[28..32])?;
        require_bool_u8("disable_create_pool", data[1])?;
        Ok(Self {
            discriminant: data[0],
            disable_create_pool: data[1],
            index: read_u16_le(data, 2),
            trade_fee_rate: read_u32_le(data, 4),
            protocol_fee_rate: read_u32_le(data, 8),
            fund_fee_rate: read_u32_le(data, 12),
            default_creator_fee_rate: read_u32_le(data, 16),
            referral_carveout_rate: read_u32_le(data, 20),
            curve_support_mask: read_u32_le(data, 24),
            padding: [0; 4],
            create_pool_fee_lamports: read_u64_le(data, 32),
        })
    }
}

/// `CollectProtocolAndFundFees` treasury fee harvest payload (`24` bytes exact, `SPEC.md` §5.13).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectProtocolAndFundFeesIx {
    pub discriminant: u8,        //  0..1  (0x0D)
    pub claim_target: u8,        //  1..2  (0 = Both, 1 = ProtocolOnly, 2 = FundOnly)
    pub hook_0_accounts_len: u8, //  2..3
    pub hook_1_accounts_len: u8, //  3..4
    pub padding: [u8; 4],        //  4..8  ([0; 4])
    pub max_amount_0: u64,       //  8..16
    pub max_amount_1: u64,       // 16..24
}

const _: () = assert!(core::mem::size_of::<CollectProtocolAndFundFeesIx>() == 24);
const _: () = assert!(core::mem::align_of::<CollectProtocolAndFundFeesIx>() == 8);

impl CollectProtocolAndFundFeesIx {
    pub const DISCRIMINANT: u8 = IX_COLLECT_PROTOCOL_AND_FUND_FEES;
    pub const LEN: usize = 24;

    pub const fn new(
        claim_target: u8,
        max_amount_0: u64,
        max_amount_1: u64,
        hook_0_accounts_len: u8,
        hook_1_accounts_len: u8,
    ) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            claim_target,
            hook_0_accounts_len,
            hook_1_accounts_len,
            padding: [0; 4],
            max_amount_0,
            max_amount_1,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::DISCRIMINANT;
        out[1] = self.claim_target;
        out[2] = self.hook_0_accounts_len;
        out[3] = self.hook_1_accounts_len;
        out[8..16].copy_from_slice(&self.max_amount_0.to_le_bytes());
        out[16..24].copy_from_slice(&self.max_amount_1.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[4..8])?;
        if ProtocolAndFundClaimTarget::from_u8(data[1]).is_none() {
            return Err(AbiError::InvalidFieldValue {
                field: "claim_target",
                value: data[1],
            });
        }
        Ok(Self {
            discriminant: data[0],
            claim_target: data[1],
            hook_0_accounts_len: data[2],
            hook_1_accounts_len: data[3],
            padding: [0; 4],
            max_amount_0: read_u64_le(data, 8),
            max_amount_1: read_u64_le(data, 16),
        })
    }
}

/// `CollectCreatorFeePermissionless` creator fee crank payload (`8` bytes exact, `SPEC.md` §5.13).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectCreatorFeePermissionlessIx {
    pub discriminant: u8,        // 0..1 (0x0E)
    pub hook_0_accounts_len: u8, // 1..2
    pub hook_1_accounts_len: u8, // 2..3
    pub padding: [u8; 5],        // 3..8 ([0; 5])
}

const _: () = assert!(core::mem::size_of::<CollectCreatorFeePermissionlessIx>() == 8);

impl CollectCreatorFeePermissionlessIx {
    pub const DISCRIMINANT: u8 = IX_COLLECT_CREATOR_FEE_PERMISSIONLESS;
    pub const LEN: usize = 8;

    pub const fn new(hook_0_accounts_len: u8, hook_1_accounts_len: u8) -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            hook_0_accounts_len,
            hook_1_accounts_len,
            padding: [0; 5],
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        [
            Self::DISCRIMINANT,
            self.hook_0_accounts_len,
            self.hook_1_accounts_len,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[3..8])?;
        Ok(Self {
            discriminant: data[0],
            hook_0_accounts_len: data[1],
            hook_1_accounts_len: data[2],
            padding: [0; 5],
        })
    }
}

/// `CleanupUnactivatedPool` zero-liquidity unactivated pool cleanup payload (`8` bytes exact, `SPEC.md` §4.4, §5.13).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleanupUnactivatedPoolIx {
    pub discriminant: u8, // 0..1 (0x0F)
    pub padding: [u8; 7], // 1..8 ([0; 7])
}

const _: () = assert!(core::mem::size_of::<CleanupUnactivatedPoolIx>() == 8);

impl CleanupUnactivatedPoolIx {
    pub const DISCRIMINANT: u8 = IX_CLEANUP_UNACTIVATED_POOL;
    pub const LEN: usize = 8;

    pub const fn new() -> Self {
        Self {
            discriminant: Self::DISCRIMINANT,
            padding: [0; 7],
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        [Self::DISCRIMINANT, 0, 0, 0, 0, 0, 0, 0]
    }

    pub fn decode(data: &[u8]) -> Result<Self, AbiError> {
        require_len_and_tag(data, Self::LEN, Self::DISCRIMINANT)?;
        require_all_zero(&data[1..8])?;
        Ok(Self {
            discriminant: data[0],
            padding: [0; 7],
        })
    }
}

impl Default for CleanupUnactivatedPoolIx {
    fn default() -> Self {
        Self::new()
    }
}

// ── Unified Instruction Dispatch Envelope ────────────────────────────────────

/// Parsed top-level or inner instruction targeting `universal-amm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmmInstruction<'a> {
    Initialize(InitializeIx),
    Deposit(DepositIx),
    Withdraw(WithdrawIx),
    SwapBaseIn(SwapBaseInIx),
    SwapBaseOut(SwapBaseOutIx),
    ZapIn(ZapInIx),
    ZapOut(ZapOutIx),
    LockLp(LockLpIx),
    ClaimLockedFee(ClaimLockedFeeIx),
    UnlockVestedLp(UnlockVestedLpIx),
    CollectExcessLamports(CollectExcessLamportsIx),
    UpdatePoolStatus(UpdatePoolStatusIx),
    InitializeAmmConfig(InitializeAmmConfigIx),
    CollectProtocolAndFundFees(CollectProtocolAndFundFeesIx),
    CollectCreatorFeePermissionless(CollectCreatorFeePermissionlessIx),
    CleanupUnactivatedPool(CleanupUnactivatedPoolIx),
    /// Self-CPI `emit_cpi!` inner instruction (`data[0..8] == EVENT_IX_TAG_LE`);
    /// entrypoint MUST authenticate `event_authority` PDA signature (`EVENTS.md` §1.3).
    SelfCpiEvent(&'a [u8]),
}

/// Decodes raw instruction data into a typed [`AmmInstruction`].
pub fn decode_instruction(data: &[u8]) -> Result<AmmInstruction<'_>, AbiError> {
    let Some(&tag) = data.first() else {
        return Err(AbiError::InvalidLength {
            expected: 1,
            actual: 0,
        });
    };
    if data.len() >= 8 && data[0..8] == EVENT_IX_TAG_LE {
        return Ok(AmmInstruction::SelfCpiEvent(data));
    }
    match tag {
        IX_INITIALIZE => InitializeIx::decode(data).map(AmmInstruction::Initialize),
        IX_DEPOSIT => DepositIx::decode(data).map(AmmInstruction::Deposit),
        IX_WITHDRAW => WithdrawIx::decode(data).map(AmmInstruction::Withdraw),
        IX_SWAP_BASE_IN => SwapBaseInIx::decode(data).map(AmmInstruction::SwapBaseIn),
        IX_SWAP_BASE_OUT => SwapBaseOutIx::decode(data).map(AmmInstruction::SwapBaseOut),
        IX_ZAP_IN => ZapInIx::decode(data).map(AmmInstruction::ZapIn),
        IX_ZAP_OUT => ZapOutIx::decode(data).map(AmmInstruction::ZapOut),
        IX_LOCK_LP => LockLpIx::decode(data).map(AmmInstruction::LockLp),
        IX_CLAIM_LOCKED_FEE => ClaimLockedFeeIx::decode(data).map(AmmInstruction::ClaimLockedFee),
        IX_UNLOCK_VESTED_LP => UnlockVestedLpIx::decode(data).map(AmmInstruction::UnlockVestedLp),
        IX_COLLECT_EXCESS_LAMPORTS => {
            CollectExcessLamportsIx::decode(data).map(AmmInstruction::CollectExcessLamports)
        }
        IX_UPDATE_POOL_STATUS => {
            UpdatePoolStatusIx::decode(data).map(AmmInstruction::UpdatePoolStatus)
        }
        IX_INITIALIZE_AMM_CONFIG => {
            InitializeAmmConfigIx::decode(data).map(AmmInstruction::InitializeAmmConfig)
        }
        IX_COLLECT_PROTOCOL_AND_FUND_FEES => CollectProtocolAndFundFeesIx::decode(data)
            .map(AmmInstruction::CollectProtocolAndFundFees),
        IX_COLLECT_CREATOR_FEE_PERMISSIONLESS => CollectCreatorFeePermissionlessIx::decode(data)
            .map(AmmInstruction::CollectCreatorFeePermissionless),
        IX_CLEANUP_UNACTIVATED_POOL => {
            CleanupUnactivatedPoolIx::decode(data).map(AmmInstruction::CleanupUnactivatedPool)
        }
        unknown => Err(AbiError::InvalidInstructionDiscriminant(unknown)),
    }
}
