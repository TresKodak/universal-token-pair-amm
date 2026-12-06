//! SDK-version-neutral bridge types mirroring `jupiter-amm-interface` v0.6.1.

use amm_abi::{AbiError, ProtocolError};
use amm_math::MathError;
use core::fmt;
use std::sync::{
    atomic::{AtomicI64, AtomicU64, Ordering},
    Arc,
};

/// SDK-version-neutral 32-byte Solana public key (`Pubkey` in v2, `Address` in v3).
pub type RawKey = [u8; 32];

/// Canonical DEX label registered with Jupiter Metis / Ultra.
pub const DEX_LABEL: &str = "Universal Pair";

/// Canonical 32-byte Universal AMM program identifier.
pub const UNIVERSAL_AMM_PROGRAM_ID: RawKey = amm_abi::UNIVERSAL_AMM_PROGRAM_ID;

/// Canonical SPL Memo v2 program identifier (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).
pub const SPL_MEMO_PROGRAM_ID: RawKey = amm_abi::SPL_MEMO_PROGRAM_ID;

/// Canonical Jupiter frontend/router signer (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`, Blueprint §5.2).
pub const JUPITER_FRONTEND_SIGNER_STR: &str = "sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF";

/// SDK-version-neutral `AccountMeta` matching both `solana-instruction` v2 and v3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeAccountMeta {
    pub pubkey: RawKey,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl BridgeAccountMeta {
    #[inline]
    pub const fn new(pubkey: RawKey, is_signer: bool) -> Self {
        Self {
            pubkey,
            is_signer,
            is_writable: true,
        }
    }

    #[inline]
    pub const fn new_readonly(pubkey: RawKey, is_signer: bool) -> Self {
        Self {
            pubkey,
            is_signer,
            is_writable: false,
        }
    }
}

/// SDK-version-neutral snapshot mirroring `jupiter_amm_interface::ClockRef` atomic fields.
#[derive(Default, Clone, Debug)]
pub struct BridgeClockRef {
    pub slot: Arc<AtomicU64>,
    pub epoch_start_timestamp: Arc<AtomicI64>,
    pub epoch: Arc<AtomicU64>,
    pub leader_schedule_epoch: Arc<AtomicU64>,
    pub unix_timestamp: Arc<AtomicI64>,
}

impl BridgeClockRef {
    pub fn from_values(
        slot: u64,
        epoch_start_timestamp: i64,
        epoch: u64,
        leader_schedule_epoch: u64,
        unix_timestamp: i64,
    ) -> Self {
        Self {
            slot: Arc::new(AtomicU64::new(slot)),
            epoch_start_timestamp: Arc::new(AtomicI64::new(epoch_start_timestamp)),
            epoch: Arc::new(AtomicU64::new(epoch)),
            leader_schedule_epoch: Arc::new(AtomicU64::new(leader_schedule_epoch)),
            unix_timestamp: Arc::new(AtomicI64::new(unix_timestamp)),
        }
    }

    pub fn update_values(
        &self,
        slot: u64,
        epoch_start_timestamp: i64,
        epoch: u64,
        leader_schedule_epoch: u64,
        unix_timestamp: i64,
    ) {
        self.slot.store(slot, Ordering::Relaxed);
        self.epoch_start_timestamp
            .store(epoch_start_timestamp, Ordering::Relaxed);
        self.epoch.store(epoch, Ordering::Relaxed);
        self.leader_schedule_epoch
            .store(leader_schedule_epoch, Ordering::Relaxed);
        self.unix_timestamp.store(unix_timestamp, Ordering::Relaxed);
    }

    #[inline]
    pub fn current_slot(&self) -> u64 {
        self.slot.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn current_unix_timestamp(&self) -> i64 {
        self.unix_timestamp.load(Ordering::Relaxed)
    }
}

/// Mirrors `jupiter_amm_interface::SwapMode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BridgeSwapMode {
    #[default]
    ExactIn,
    ExactOut,
}

/// Mirrors `jupiter_amm_interface::FeeMode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BridgeFeeMode {
    #[default]
    Normal,
    Ultra,
}

/// Mirrors `jupiter_amm_interface::AccountsType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeAccountsType {
    TransferHookA,
    TransferHookB,
    TickArray,
}

/// Mirrors `jupiter_amm_interface::RemainingAccountsSlice`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeRemainingAccountsSlice {
    pub accounts_type: BridgeAccountsType,
    pub length: u8,
}

/// Quote request parameters decoupled from Solana SDK versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeQuoteParams {
    pub amount: u64,
    pub input_mint: RawKey,
    pub output_mint: RawKey,
    pub swap_mode: BridgeSwapMode,
    pub fee_mode: BridgeFeeMode,
}

/// Deterministic quote result with explicit fee and transfer-tax breakdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeQuote {
    pub in_amount: u64,
    pub out_amount: u64,
    pub fee_amount: u64,
    pub fee_mint: RawKey,
    /// Total AMM fee rate in parts-per-million (`1_000_000 = 100%`).
    pub amm_fee_ppm: u64,
    pub inbound_transfer_fee: u64,
    pub outbound_transfer_fee: u64,
    pub trade_fee: u64,
    pub protocol_fee: u64,
    pub fund_fee: u64,
    pub creator_fee: u64,
}

/// Swap instruction construction parameters decoupled from Solana SDK versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeSwapParams {
    pub swap_mode: BridgeSwapMode,
    pub in_amount: u64,
    pub out_amount: u64,
    pub source_mint: RawKey,
    pub destination_mint: RawKey,
    pub source_token_account: RawKey,
    pub destination_token_account: RawKey,
    pub token_transfer_authority: RawKey,
    pub user: RawKey,
    pub payer: RawKey,
    pub referrer_token_account: Option<RawKey>,
    pub jupiter_program_id: RawKey,
    pub missing_dynamic_accounts_as_default: bool,
    /// Optional explicit override indicating whether `destination_token_account` enforces `MemoTransfer`.
    pub destination_requires_memo: Option<bool>,
    /// Optional explicit override indicating whether `referrer_token_account` enforces `MemoTransfer`.
    pub referral_requires_memo: Option<bool>,
}

/// Result of `UniversalAmmCore::get_swap_and_account_metas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeSwapAndAccountMetas {
    pub swap_mode: BridgeSwapMode,
    pub program_id: RawKey,
    pub instruction_data: [u8; 24],
    pub account_metas: Vec<BridgeAccountMeta>,
    pub remaining_accounts_slices: Vec<BridgeRemainingAccountsSlice>,
    pub memo_program_appended: bool,
}

/// Errors returned by `UniversalAmmCore` and signature/TLV validators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UniversalAmmError {
    Abi(AbiError),
    Protocol(ProtocolError),
    Math(MathError),
    InvalidProgramOwner {
        expected: RawKey,
        actual: RawKey,
    },
    MissingAccount(RawKey),
    InvalidMintData(&'static str),
    InvalidTokenAccountData(&'static str),
    UnsupportedMintPair,
    PoolInactive(&'static str),
    VaultSolvencyViolation {
        side: u8,
        raw_amount: u64,
        tracked_amount: u64,
    },
    MissingDynamicHookAccounts(RawKey),
    InvalidSignature(&'static str),
}

impl fmt::Display for UniversalAmmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Abi(err) => write!(f, "ABI error: {err:?}"),
            Self::Protocol(err) => write!(f, "protocol error: {err:?}"),
            Self::Math(err) => write!(f, "math error: {err:?}"),
            Self::InvalidProgramOwner { expected, actual } => {
                write!(
                    f,
                    "invalid program owner: expected {:?}, got {:?}",
                    expected, actual
                )
            }
            Self::MissingAccount(key) => write!(f, "missing required account: {:?}", key),
            Self::InvalidMintData(msg) => write!(f, "invalid mint data: {msg}"),
            Self::InvalidTokenAccountData(msg) => write!(f, "invalid token account data: {msg}"),
            Self::UnsupportedMintPair => write!(f, "input/output mints do not match pool pair"),
            Self::PoolInactive(reason) => write!(f, "pool inactive: {reason}"),
            Self::VaultSolvencyViolation {
                side,
                raw_amount,
                tracked_amount,
            } => write!(
                f,
                "vault {side} solvency violation: raw {raw_amount} < tracked {tracked_amount}"
            ),
            Self::MissingDynamicHookAccounts(mint) => {
                write!(
                    f,
                    "missing TransferHook ExtraAccountMetaList for {:?}",
                    mint
                )
            }
            Self::InvalidSignature(reason) => {
                write!(f, "invalid Jupiter frontend signature: {reason}")
            }
        }
    }
}

impl std::error::Error for UniversalAmmError {}

impl From<AbiError> for UniversalAmmError {
    fn from(err: AbiError) -> Self {
        Self::Abi(err)
    }
}

impl From<ProtocolError> for UniversalAmmError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl From<MathError> for UniversalAmmError {
    fn from(err: MathError) -> Self {
        Self::Math(err)
    }
}
