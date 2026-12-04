//! Zero-copy `#[repr(C)]` `align(8)` on-chain account state layouts matching `SPEC.md` §2
//! and `TOKEN_2022_MATRIX.md` §3 byte-for-byte with zero implicit compiler padding.

use crate::error::AbiError;
use crate::types::{I128Le, PubkeyBytes, U128Le};

// ── Account Discriminators (`sha256("account:<StructName>")[0..8]`) & Schema Versions ──

/// `sha256("account:PoolState")[0..8]` = `0xf7ede3f5d7c3de46` (`SPEC.md` §2.2).
pub const POOL_STATE_DISCRIMINATOR: [u8; 8] = [0xf7, 0xed, 0xe3, 0xf5, 0xd7, 0xc3, 0xde, 0x46];

/// `sha256("account:AmmConfig")[0..8]` = `0xdaf42168cbcb2b6f` (`SPEC.md` §2.4).
pub const AMM_CONFIG_DISCRIMINATOR: [u8; 8] = [0xda, 0xf4, 0x21, 0x68, 0xcb, 0xcb, 0x2b, 0x6f];

/// `sha256("account:LpEscrowState")[0..8]` = `0x940a4d44ee4b408d` (`SPEC.md` §2.5).
pub const LP_ESCROW_STATE_DISCRIMINATOR: [u8; 8] = [0x94, 0x0a, 0x4d, 0x44, 0xee, 0x4b, 0x40, 0x8d];

/// `sha256("account:SupportMintBadge")[0..8]` = `0xf88bbc27337cb25e` (`TOKEN_2022_MATRIX.md` §3.1).
pub const SUPPORT_MINT_BADGE_DISCRIMINATOR: [u8; 8] =
    [0xf8, 0x8b, 0xbc, 0x27, 0x33, 0x7c, 0xb2, 0x5e];

/// `sha256("account:VerifiedHookRegistryEntry")[0..8]` = `0x0852ec35da509195` (`TOKEN_2022_MATRIX.md` §3.2).
pub const VERIFIED_HOOK_REGISTRY_DISCRIMINATOR: [u8; 8] =
    [0x08, 0x52, 0xec, 0x35, 0xda, 0x50, 0x91, 0x95];

/// Current schema version for `PoolState` (`1`).
pub const POOL_STATE_VERSION: u8 = 1;

/// Current schema version for `AmmConfig` (`version_and_flags & 0xFF == 1`).
pub const AMM_CONFIG_VERSION: u8 = 1;

/// Bit `0` of `AmmConfig::flags()` (bit `8` of `version_and_flags`): enables Shape `1`
/// (`WithdrawExcessLamports` opcode `38`) on legacy SPL Token vaults (default `0` = OFF).
pub const CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED: u32 = 1 << 0;

/// Current schema version for `LpEscrowState` (`1`).
pub const LP_ESCROW_STATE_VERSION: u8 = 1;

/// Bit `0` of `LpEscrowState.flags`: marks `locked_sqrt_k_principal` `[lo, hi]` as
/// packed `(pending_fees_token_0, pending_fees_token_1)` for non-compounding (`BothTokens`)
/// escrows. Legacy `v1` `BothTokens` escrows have this bit unset (`0`) and carry `(0, 0)`
/// pending fees until lazily migrated on their first `UnlockVestedLp` or `ClaimLockedFee`.
pub const LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES: u32 = 1 << 0;

/// Current schema version for `SupportMintBadge` (`1`).
pub const SUPPORT_MINT_BADGE_VERSION: u8 = 1;

/// Current schema version for `VerifiedHookRegistryEntry` (`1`).
pub const VERIFIED_HOOK_REGISTRY_VERSION: u8 = 1;

// ── Account Byte Sizes ───────────────────────────────────────────────────────

/// Exact lean `PoolState` byte size (`512` B, `has_twap == 0`).
pub const POOL_STATE_SIZE: usize = 512;

/// Exact `TwapObservation` checkpoint byte size (`32` B).
pub const TWAP_OBSERVATION_SIZE: usize = 32;

/// Exact `TwapExtension` inline trailer byte size (`640` B = `128` B header + `16 * 32` B ring buffer).
pub const TWAP_EXTENSION_SIZE: usize = 640;

/// Exact extended `PoolState` byte size with inline 16-slot TWAP (`1,152` B, `has_twap == 1`).
pub const EXTENDED_POOL_STATE_SIZE: usize = POOL_STATE_SIZE + TWAP_EXTENSION_SIZE;

/// Exact `AmmConfig` byte size (`256` B).
pub const AMM_CONFIG_SIZE: usize = 256;

/// Exact `LpEscrowState` byte size (`256` B).
pub const LP_ESCROW_STATE_SIZE: usize = 256;

/// Exact `SupportMintBadge` byte size (`128` B).
pub const SUPPORT_MINT_BADGE_SIZE: usize = 128;

/// Exact `VerifiedHookRegistryEntry` byte size (`128` B).
pub const VERIFIED_HOOK_REGISTRY_SIZE: usize = 128;

/// Required byte alignment for all zero-copy `#[repr(C)]` account structs (`8` B).
pub const ZERO_COPY_ALIGNMENT: usize = 8;

// ── Categorical Field Enums & Bitflags (`SPEC.md` §2.2, §2.5; `TOKEN_2022_MATRIX.md` §3) ──

/// Native pricing curve model (`PoolState.curve_type`, `SPEC.md` §2.2).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CurveType {
    /// Full-range constant-product `x * y = k` (Phase 1 default).
    Cpmm = 0,
    /// Bounded / concentrated liquidity hybrid (`xy = k` fixed-range + tick-based CLMM).
    BoundedClmm = 1,
    /// Generalized asymmetric weighted pool (e.g., `80/20`).
    Weighted = 2,
    /// Amplified correlated / StableSwap invariant.
    StableSwap = 3,
}

impl CurveType {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Cpmm),
            1 => Some(Self::BoundedClmm),
            2 => Some(Self::Weighted),
            3 => Some(Self::StableSwap),
            _ => None,
        }
    }

    /// Bitmask representation `(1u32 << (self as u8))` checked against `AmmConfig.curve_support_mask`.
    #[inline]
    pub const fn support_mask_bit(self) -> u32 {
        1u32 << (self as u8)
    }
}

/// Pool account derivation & anti-front-running addressing mode (`PoolState.addressing_mode`, `SPEC.md` §4.2).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressingMode {
    /// Deterministic PDA `[b"pool", &[curve_type], amm_config, token_0_mint, token_1_mint, &nonce_le]`.
    CanonicalPda = 0,
    /// Fresh random keypair (`pool_state.is_signer() == true`, `pool_nonce == 0`, `pool_bump == 0`).
    RandomKeypair = 1,
}

impl AddressingMode {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::CanonicalPda),
            1 => Some(Self::RandomKeypair),
            _ => None,
        }
    }
}

/// Base swap fee schedule mode (`PoolState.fee_mode`, `SPEC.md` §2.2).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FeeMode {
    /// Fixed static `trade_fee_rate` (`50..=40_000` ppm; Phase 1 default).
    Fixed = 0,
    /// Linear time-decay anti-sniper fee scheduler.
    LinearTime = 1,
    /// Exponential time-decay anti-sniper fee scheduler.
    ExpTime = 2,
    /// Market-cap / sqrt-price milestone step scheduler.
    MCapStep = 3,
}

impl FeeMode {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Fixed),
            1 => Some(Self::LinearTime),
            2 => Some(Self::ExpTime),
            3 => Some(Self::MCapStep),
            _ => None,
        }
    }
}

/// Immutable fee token collection mode (`PoolState.fee_collection_mode`, `SPEC.md` §2.2).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FeeCollectionMode {
    /// Fees collected on the inbound token of each swap direction.
    BothTokens = 0,
    /// Fees collected strictly in `token_0`.
    QuoteOnlyToken0 = 1,
    /// Fees collected strictly in `token_1`.
    QuoteOnlyToken1 = 2,
    /// LP fees auto-reinvested into pool reserves (`compounding_rate`).
    Compounding = 3,
}

impl FeeCollectionMode {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::BothTokens),
            1 => Some(Self::QuoteOnlyToken0),
            2 => Some(Self::QuoteOnlyToken1),
            3 => Some(Self::Compounding),
            _ => None,
        }
    }
}

/// `PoolState.token_program_flags` bitmask constants (`SPEC.md` §2.2).
pub mod token_program_flags {
    /// Bit `0`: `token_0_mint` is owned by `spl_token_2022`.
    pub const TOKEN_0_IS_2022: u8 = 1 << 0;
    /// Bit `1`: `token_1_mint` is owned by `spl_token_2022`.
    pub const TOKEN_1_IS_2022: u8 = 1 << 1;
    /// Bit `2`: `token_0_mint` carries `TransferFeeConfig`.
    pub const TOKEN_0_HAS_TRANSFER_FEE: u8 = 1 << 2;
    /// Bit `3`: `token_1_mint` carries `TransferFeeConfig`.
    pub const TOKEN_1_HAS_TRANSFER_FEE: u8 = 1 << 3;
    /// Bit `4`: `token_0_mint` carries an active/updatable Tier-2 `TransferHook`.
    pub const TOKEN_0_HAS_ACTIVE_HOOK: u8 = 1 << 4;
    /// Bit `5`: `token_1_mint` carries an active/updatable Tier-2 `TransferHook`.
    pub const TOKEN_1_HAS_ACTIVE_HOOK: u8 = 1 << 5;
    /// Bit `6`: `token_0_mint` was admitted via a Tier-2B `SupportMintBadge`.
    pub const TOKEN_0_HAS_BADGE: u8 = 1 << 6;
    /// Bit `7`: `token_1_mint` was admitted via a Tier-2B `SupportMintBadge`.
    pub const TOKEN_1_HAS_BADGE: u8 = 1 << 7;
    /// Combined mask (`0x30`) indicating either mint has an active `TransferHook` (disables virtual Zap).
    pub const ANY_ACTIVE_HOOK_MASK: u8 = TOKEN_0_HAS_ACTIVE_HOOK | TOKEN_1_HAS_ACTIVE_HOOK;
}

/// Lock & Earn principal lock mode (`LpEscrowState.lock_mode`, `SPEC.md` §2.5).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockMode {
    /// Principal LP shares locked forever; Fee Key NFT claims swap fees indefinitely.
    Permanent = 0,
    /// Principal LP shares unlock along `[start_timestamp, cliff_timestamp, end_timestamp]`.
    CliffLinearVesting = 1,
}

impl LockMode {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Permanent),
            1 => Some(Self::CliffLinearVesting),
            _ => None,
        }
    }
}

/// `SupportMintBadge` status & `approved_extensions_mask` constants (`TOKEN_2022_MATRIX.md` §3.1).
pub mod support_mint_badge {
    pub const STATUS_ACTIVE: u8 = 1;
    pub const STATUS_REVOKED: u8 = 2;

    pub const RISK_TIER_REGULATED_TRUSTED: u8 = 1;
    pub const RISK_TIER_HIGH_ISSUER_POWER_WARNING: u8 = 2;

    pub const EXT_MASK_PERMANENT_DELEGATE: u32 = 1 << 0;
    pub const EXT_MASK_DEFAULT_FROZEN: u32 = 1 << 1;
    pub const EXT_MASK_PAUSABLE: u32 = 1 << 2;
    pub const EXT_MASK_MINT_CLOSE: u32 = 1 << 3;
    pub const EXT_MASK_GROUP_MEMBER: u32 = 1 << 4;
}

/// `VerifiedHookRegistryEntry` status, routing & flag constants (`TOKEN_2022_MATRIX.md` §3.2).
pub mod verified_hook_registry {
    pub const STATUS_VERIFIED: u8 = 1;
    pub const STATUS_SUSPENDED: u8 = 2;

    pub const ROUTING_SANDBOXED_OPT_IN_ONLY: u8 = 0;
    pub const ROUTING_ELIGIBLE_FOR_DEFAULT: u8 = 1;

    pub const FLAG_REQUIRE_IMMUTABLE_HOOK_BINARY: u32 = 1 << 0;
}

// ── Internal Pointer & Slice Casting Helpers ─────────────────────────────────

#[inline]
fn check_aligned_8(data: &[u8]) -> Result<(), AbiError> {
    if (data.as_ptr() as usize) & (ZERO_COPY_ALIGNMENT - 1) != 0 {
        return Err(AbiError::UnalignedPointer);
    }
    Ok(())
}

#[inline]
fn check_exact_len(data: &[u8], expected: usize) -> Result<(), AbiError> {
    if data.len() != expected {
        return Err(AbiError::InvalidLength {
            expected,
            actual: data.len(),
        });
    }
    Ok(())
}

#[inline]
fn check_discriminator(data: &[u8], expected: &[u8; 8]) -> Result<(), AbiError> {
    if data.len() < 8 || &data[0..8] != expected {
        return Err(AbiError::InvalidAccountDiscriminator);
    }
    Ok(())
}

#[inline]
fn check_uninitialized_discriminator(data: &[u8]) -> Result<(), AbiError> {
    if data.len() < 8 {
        return Err(AbiError::InvalidAccountDiscriminator);
    }
    if data[0..8] != [0u8; 8] {
        return Err(AbiError::AccountAlreadyInitialized);
    }
    Ok(())
}

#[inline]
fn check_version(found: u8, expected: u8) -> Result<(), AbiError> {
    if found != expected {
        return Err(AbiError::UnsupportedAccountVersion {
            found,
            min_supported: expected,
            max_supported: expected,
        });
    }
    Ok(())
}

/// Views any `#[repr(C)]` zero-padding POD state struct as its exact byte slice.
///
/// # Safety
/// Every caller inside this module invokes `struct_as_bytes` strictly on `#[repr(C)]`
/// structs whose compile-time assertions prove zero implicit padding bytes and
/// bit-validity for all byte patterns.
#[inline]
unsafe fn struct_as_bytes<T: Copy>(value: &T) -> &[u8] {
    // SAFETY: `T` is `#[repr(C)]` with 0 implicit padding bytes (verified by compile-time
    // field-size sum assertions), so all `size_of::<T>()` bytes are initialized.
    unsafe {
        core::slice::from_raw_parts((value as *const T).cast::<u8>(), core::mem::size_of::<T>())
    }
}

// ── 2.2 `PoolState` (`512` Bytes Exact Lean Layout) ──────────────────────────

/// Zero-copy `512`-byte lean pool state (`SPEC.md` §2.2).
///
/// When `has_twap == 1`, the account is allocated with `1,152` bytes and an inline
/// [`TwapExtension`] (`640` B) immediately follows at byte range `512..1152`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolState {
    pub discriminator: [u8; 8],          //   0..8   (8B)
    pub amm_config: PubkeyBytes,         //   8..40  (32B)
    pub pool_creator: PubkeyBytes,       //  40..72  (32B)
    pub token_0_mint: PubkeyBytes,       //  72..104 (32B)
    pub token_1_mint: PubkeyBytes,       // 104..136 (32B)
    pub token_0_vault: PubkeyBytes,      // 136..168 (32B)
    pub token_1_vault: PubkeyBytes,      // 168..200 (32B)
    pub lp_mint: PubkeyBytes,            // 200..232 (32B)
    pub token_0_program: PubkeyBytes,    // 232..264 (32B)
    pub token_1_program: PubkeyBytes,    // 264..296 (32B)
    pub status: u8,                      // 296..297 (1B)
    pub curve_type: u8,                  // 297..298 (1B)
    pub addressing_mode: u8,             // 298..299 (1B)
    pub pool_bump: u8,                   // 299..300 (1B)
    pub authority_bump: u8,              // 300..301 (1B)
    pub mint_0_decimals: u8,             // 301..302 (1B)
    pub mint_1_decimals: u8,             // 302..303 (1B)
    pub lp_decimals: u8,                 // 303..304 (1B)
    pub token_program_flags: u8,         // 304..305 (1B)
    pub fee_mode: u8,                    // 305..306 (1B)
    pub fee_collection_mode: u8,         // 306..307 (1B)
    pub has_twap: u8,                    // 307..308 (1B)
    pub reentrancy_lock: u8,             // 308..309 (1B)
    pub version: u8,                     // 309..310 (1B)
    pub pool_nonce: u16,                 // 310..312 (2B)
    pub trade_fee_rate: u32,             // 312..316 (4B)
    pub protocol_fee_rate: u32,          // 316..320 (4B)
    pub fund_fee_rate: u32,              // 320..324 (4B)
    pub creator_fee_rate: u32,           // 324..328 (4B)
    pub referral_carveout_rate: u32,     // 328..332 (4B)
    pub compounding_rate: u32,           // 332..336 (4B)
    pub lp_supply: u64,                  // 336..344 (8B)
    pub vault_0_amount: u64,             // 344..352 (8B)
    pub vault_1_amount: u64,             // 352..360 (8B)
    pub protocol_fees_token_0: u64,      // 360..368 (8B)
    pub protocol_fees_token_1: u64,      // 368..376 (8B)
    pub fund_fees_token_0: u64,          // 376..384 (8B)
    pub fund_fees_token_1: u64,          // 384..392 (8B)
    pub creator_fees_token_0: u64,       // 392..400 (8B)
    pub creator_fees_token_1: u64,       // 400..408 (8B)
    pub open_time: i64,                  // 408..416 (8B)
    pub created_at: i64,                 // 416..424 (8B)
    pub last_update_slot: u64,           // 424..432 (8B)
    pub fee_growth_global_0_x64: U128Le, // 432..448 (16B)
    pub fee_growth_global_1_x64: U128Le, // 448..464 (16B)
    pub cumulative_volume_0: U128Le,     // 464..480 (16B)
    pub cumulative_volume_1: U128Le,     // 480..496 (16B)
    pub reserved: [u64; 2],              // 496..512 (16B)
}

const _: () = assert!(
    core::mem::size_of::<PoolState>() == POOL_STATE_SIZE
        && core::mem::align_of::<PoolState>() == ZERO_COPY_ALIGNMENT
);

impl PoolState {
    pub const DISCRIMINATOR: [u8; 8] = POOL_STATE_DISCRIMINATOR;
    pub const VERSION: u8 = POOL_STATE_VERSION;
    pub const LEN: usize = POOL_STATE_SIZE;
    pub const EXTENDED_LEN: usize = EXTENDED_POOL_STATE_SIZE;

    /// Returns a zeroed `PoolState` pre-populated with `DISCRIMINATOR` and `VERSION = 1`.
    pub const fn new_zeroed() -> Self {
        Self {
            discriminator: Self::DISCRIMINATOR,
            amm_config: [0u8; 32],
            pool_creator: [0u8; 32],
            token_0_mint: [0u8; 32],
            token_1_mint: [0u8; 32],
            token_0_vault: [0u8; 32],
            token_1_vault: [0u8; 32],
            lp_mint: [0u8; 32],
            token_0_program: [0u8; 32],
            token_1_program: [0u8; 32],
            status: 0,
            curve_type: 0,
            addressing_mode: 0,
            pool_bump: 0,
            authority_bump: 0,
            mint_0_decimals: 0,
            mint_1_decimals: 0,
            lp_decimals: 0,
            token_program_flags: 0,
            fee_mode: 0,
            fee_collection_mode: 0,
            has_twap: 0,
            reentrancy_lock: 0,
            version: Self::VERSION,
            pool_nonce: 0,
            trade_fee_rate: 0,
            protocol_fee_rate: 0,
            fund_fee_rate: 0,
            creator_fee_rate: 0,
            referral_carveout_rate: 0,
            compounding_rate: 0,
            lp_supply: 0,
            vault_0_amount: 0,
            vault_1_amount: 0,
            protocol_fees_token_0: 0,
            protocol_fees_token_1: 0,
            fund_fees_token_0: 0,
            fund_fees_token_1: 0,
            creator_fees_token_0: 0,
            creator_fees_token_1: 0,
            open_time: 0,
            created_at: 0,
            last_update_slot: 0,
            fee_growth_global_0_x64: U128Le::ZERO,
            fee_growth_global_1_x64: U128Le::ZERO,
            cumulative_volume_0: U128Le::ZERO,
            cumulative_volume_1: U128Le::ZERO,
            reserved: [0; 2],
        }
    }

    #[inline]
    fn validate_slice_header(data: &[u8]) -> Result<bool, AbiError> {
        let expects_twap = match data.len() {
            POOL_STATE_SIZE => false,
            EXTENDED_POOL_STATE_SIZE => true,
            actual => {
                return Err(AbiError::InvalidLength {
                    expected: POOL_STATE_SIZE,
                    actual,
                });
            }
        };
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[309], Self::VERSION)?;
        if data[308] > 1 {
            return Err(AbiError::InvalidFieldValue {
                field: "reentrancy_lock",
                value: data[308],
            });
        }
        let has_twap = data[307];
        match (has_twap, expects_twap) {
            (0, false) => Ok(false),
            (1, true) => Ok(true),
            _ => Err(AbiError::InvalidTwapFlag {
                has_twap,
                data_len: data.len(),
            }),
        }
    }

    /// Zero-copy read cast from either a `512`-byte lean or `1,152`-byte extended `PoolState` buffer.
    ///
    /// Enforces exact length (`512` or `1,152`), 8-byte pointer alignment, 8-byte discriminator,
    /// `version == 1`, and `has_twap` consistency with buffer length.
    #[inline]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, AbiError> {
        let _ = Self::validate_slice_header(data)?;
        // SAFETY: `validate_slice_header` verified `data.len() >= 512` and 8-byte alignment;
        // every field in `PoolState` (`u8`, `u16`, `u32`, `u64`, `i64`, `[u8; N]`, `[u64; N]`)
        // accepts arbitrary bit patterns without undefined behavior.
        Ok(unsafe { &*data.as_ptr().cast::<Self>() })
    }

    /// Zero-copy mutable cast from either a `512`-byte lean or `1,152`-byte extended `PoolState` buffer.
    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        let _ = Self::validate_slice_header(data)?;
        // SAFETY: `validate_slice_header` verified `data.len() >= 512`, 8-byte alignment,
        // and exclusive `&mut [u8]` borrow over the first 512 bytes.
        Ok(unsafe { &mut *data.as_mut_ptr().cast::<Self>() })
    }

    /// Zero-copy read cast returning `(&PoolState, Option<&TwapExtension>)` via disjoint split at byte `512`.
    #[inline]
    pub fn from_bytes_with_twap(data: &[u8]) -> Result<(&Self, Option<&TwapExtension>), AbiError> {
        let has_twap = Self::validate_slice_header(data)?;
        let (base_bytes, ext_bytes) = data.split_at(POOL_STATE_SIZE);
        // SAFETY: `base_bytes` is 512B & 8-byte aligned; if `has_twap`, `ext_bytes` is 640B & 8-byte aligned.
        let base = unsafe { &*base_bytes.as_ptr().cast::<Self>() };
        let twap = if has_twap {
            Some(unsafe { &*ext_bytes.as_ptr().cast::<TwapExtension>() })
        } else {
            None
        };
        Ok((base, twap))
    }

    /// Zero-copy mutable cast returning disjoint `(&mut PoolState, Option<&mut TwapExtension>)`
    /// with zero aliasing under Stacked/Tree Borrows.
    #[inline]
    pub fn from_bytes_with_twap_mut(
        data: &mut [u8],
    ) -> Result<(&mut Self, Option<&mut TwapExtension>), AbiError> {
        let has_twap = Self::validate_slice_header(data)?;
        let (base_bytes, ext_bytes) = data.split_at_mut(POOL_STATE_SIZE);
        // SAFETY: `split_at_mut(512)` yields non-overlapping mutable slices, both 8-byte aligned.
        let base = unsafe { &mut *base_bytes.as_mut_ptr().cast::<Self>() };
        let twap = if has_twap {
            Some(unsafe { &mut *ext_bytes.as_mut_ptr().cast::<TwapExtension>() })
        } else {
            None
        };
        Ok((base, twap))
    }

    /// Initializes a freshly allocated, zeroed `512` B or `1,152` B account buffer in place,
    /// writing `DISCRIMINATOR`, `VERSION`, and `has_twap` (`0` or `1`).
    #[inline]
    pub fn init_uninitialized_mut(
        data: &mut [u8],
    ) -> Result<(&mut Self, Option<&mut TwapExtension>), AbiError> {
        let enable_twap = match data.len() {
            POOL_STATE_SIZE => false,
            EXTENDED_POOL_STATE_SIZE => true,
            actual => {
                return Err(AbiError::InvalidLength {
                    expected: POOL_STATE_SIZE,
                    actual,
                });
            }
        };
        check_aligned_8(data)?;
        check_uninitialized_discriminator(data)?;
        let (base_bytes, ext_bytes) = data.split_at_mut(POOL_STATE_SIZE);
        // SAFETY: `base_bytes` (512B) and `ext_bytes` (0B or 640B) are disjoint and 8-byte aligned.
        let base = unsafe { &mut *base_bytes.as_mut_ptr().cast::<Self>() };
        base.discriminator = Self::DISCRIMINATOR;
        base.version = Self::VERSION;
        base.has_twap = u8::from(enable_twap);
        let twap = if enable_twap {
            Some(unsafe { &mut *ext_bytes.as_mut_ptr().cast::<TwapExtension>() })
        } else {
            None
        };
        Ok((base, twap))
    }

    /// Returns the raw `512`-byte representation of `PoolState`.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `PoolState` is `512` B `#[repr(C)]` with 0 implicit padding bytes.
        unsafe { struct_as_bytes(self) }
    }
}

// ── 2.3 `TwapObservation` (`32` B) & `TwapExtension` (`640` B) ───────────────

/// Single geometric-mean TWAP checkpoint (`32` bytes exact, `align(8)`, `SPEC.md` §2.3).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TwapObservation {
    pub block_timestamp: i64,    //  0..8  (8B)
    pub slot: u64,               //  8..16 (8B)
    pub tick_cumulative: I128Le, // 16..32 (16B) - two's-complement i128 LE
}

const _: () = assert!(
    core::mem::size_of::<TwapObservation>() == TWAP_OBSERVATION_SIZE
        && core::mem::align_of::<TwapObservation>() == ZERO_COPY_ALIGNMENT
);

/// Inline `640`-byte 16-slot geometric-mean TWAP trailer stored at `PoolState[512..1152]` (`SPEC.md` §2.3).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwapExtension {
    pub observation_index: u16,              //   0..2   (abs  512..514, 2B)
    pub observation_cardinality: u16,        //   2..4   (abs  514..516, 2B)
    pub max_tick_delta_per_slot: u32,        //   4..8   (abs  516..520, 4B)
    pub min_observation_interval_sec: u32,   //   8..12  (abs  520..524, 4B)
    pub last_truncated_tick: i32,            //  12..16  (abs  524..528, 4B)
    pub last_observation_timestamp: i64,     //  16..24  (abs  528..536, 8B)
    pub last_observation_slot: u64,          //  24..32  (abs  536..544, 8B)
    pub last_sqrt_price_x64: U128Le,         //  32..48  (abs  544..560, 16B)
    pub cumulative_tick_accumulator: I128Le, //  48..64  (abs  560..576, 16B)
    pub cumulative_liquidity_x64: U128Le,    //  64..80  (abs  576..592, 16B)
    pub twap_reserved: [u64; 6],             //  80..128 (abs  592..640, 48B)
    pub observations: [TwapObservation; 16], // 128..640 (abs  640..1152, 512B)
}

const _: () = assert!(
    core::mem::size_of::<TwapExtension>() == TWAP_EXTENSION_SIZE
        && core::mem::align_of::<TwapExtension>() == ZERO_COPY_ALIGNMENT
);

impl TwapExtension {
    pub const LEN: usize = TWAP_EXTENSION_SIZE;

    pub const fn new_zeroed() -> Self {
        Self {
            observation_index: 0,
            observation_cardinality: 0,
            max_tick_delta_per_slot: 0,
            min_observation_interval_sec: 0,
            last_truncated_tick: 0,
            last_observation_timestamp: 0,
            last_observation_slot: 0,
            last_sqrt_price_x64: U128Le::ZERO,
            cumulative_tick_accumulator: I128Le::ZERO,
            cumulative_liquidity_x64: U128Le::ZERO,
            twap_reserved: [0; 6],
            observations: [TwapObservation {
                block_timestamp: 0,
                slot: 0,
                tick_cumulative: I128Le::ZERO,
            }; 16],
        }
    }

    /// Zero-copy read cast over a standalone `640`-byte `TwapExtension` trailer slice (`&pool_bytes[512..1152]`).
    #[inline]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        // SAFETY: `data` is 640 bytes and 8-byte aligned; all fields accept arbitrary bit patterns.
        Ok(unsafe { &*data.as_ptr().cast::<Self>() })
    }

    /// Zero-copy mutable cast over a standalone `640`-byte `TwapExtension` trailer slice.
    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        // SAFETY: `data` is 640 bytes, 8-byte aligned, and exclusively borrowed.
        Ok(unsafe { &mut *data.as_mut_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `TwapExtension` is `640` B `#[repr(C)]` with 0 implicit padding bytes.
        unsafe { struct_as_bytes(self) }
    }
}

/// Composite `1,152`-byte extended `PoolState` (`PoolState` `0..512` + `TwapExtension` `512..1152`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtendedPoolState {
    pub base: PoolState,     //   0..512  (512B)
    pub twap: TwapExtension, // 512..1152 (640B)
}

const _: () = assert!(
    core::mem::size_of::<ExtendedPoolState>() == EXTENDED_POOL_STATE_SIZE
        && core::mem::align_of::<ExtendedPoolState>() == ZERO_COPY_ALIGNMENT
);

impl ExtendedPoolState {
    pub const LEN: usize = EXTENDED_POOL_STATE_SIZE;

    #[inline]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        let _ = PoolState::validate_slice_header(data)?;
        // SAFETY: `data` is 1,152 bytes, 8-byte aligned, with verified discriminator, version=1, and has_twap=1.
        Ok(unsafe { &*data.as_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        let _ = PoolState::validate_slice_header(data)?;
        // SAFETY: `data` is 1,152 bytes, 8-byte aligned, exclusively borrowed, and header-validated.
        Ok(unsafe { &mut *data.as_mut_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `ExtendedPoolState` is `1,152` B `#[repr(C)]` with 0 implicit padding bytes.
        unsafe { struct_as_bytes(self) }
    }
}

// ── 2.4 `AmmConfig` (`256` Bytes Exact) ──────────────────────────────────────

/// Fee-tier and governance configuration account (`256` bytes exact, `align(8)`, `SPEC.md` §2.4).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmmConfig {
    pub discriminator: [u8; 8],                 //   0..8   (8B)
    pub index: u16,                             //   8..10  (2B)
    pub bump: u8,                               //  10..11  (1B)
    pub disable_create_pool: u8,                //  11..12  (1B)
    pub version_and_flags: u32, //  12..16  (4B) - low byte = version (1), upper 24b reserved (0)
    pub trade_fee_rate: u32,    //  16..20  (4B)
    pub protocol_fee_rate: u32, //  20..24  (4B)
    pub fund_fee_rate: u32,     //  24..28  (4B)
    pub default_creator_fee_rate: u32, //  28..32  (4B)
    pub referral_carveout_rate: u32, //  32..36  (4B)
    pub curve_support_mask: u32, //  36..40  (4B)
    pub create_pool_fee_lamports: u64, //  40..48  (8B)
    pub ops_authority: PubkeyBytes, //  48..80  (32B)
    pub protocol_fee_recipient: PubkeyBytes, //  80..112 (32B)
    pub fund_fee_recipient: PubkeyBytes, // 112..144 (32B)
    pub emergency_pause_authority: PubkeyBytes, // 144..176 (32B)
    pub reserved: [u64; 10],    // 176..256 (80B)
}

const _: () = assert!(
    core::mem::size_of::<AmmConfig>() == AMM_CONFIG_SIZE
        && core::mem::align_of::<AmmConfig>() == ZERO_COPY_ALIGNMENT
);

impl AmmConfig {
    pub const DISCRIMINATOR: [u8; 8] = AMM_CONFIG_DISCRIMINATOR;
    pub const VERSION: u8 = AMM_CONFIG_VERSION;
    pub const LEN: usize = AMM_CONFIG_SIZE;

    pub const fn new_zeroed() -> Self {
        Self {
            discriminator: Self::DISCRIMINATOR,
            index: 0,
            bump: 0,
            disable_create_pool: 0,
            version_and_flags: Self::VERSION as u32,
            trade_fee_rate: 0,
            protocol_fee_rate: 0,
            fund_fee_rate: 0,
            default_creator_fee_rate: 0,
            referral_carveout_rate: 0,
            curve_support_mask: 0,
            create_pool_fee_lamports: 0,
            ops_authority: [0u8; 32],
            protocol_fee_recipient: [0u8; 32],
            fund_fee_recipient: [0u8; 32],
            emergency_pause_authority: [0u8; 32],
            reserved: [0; 10],
        }
    }

    /// Extracts the low-byte schema version (`version_and_flags & 0xFF`).
    #[inline]
    pub const fn version(&self) -> u8 {
        (self.version_and_flags & 0xFF) as u8
    }

    /// Extracts the upper 24-bit flags (`version_and_flags >> 8`).
    #[inline]
    pub const fn flags(&self) -> u32 {
        self.version_and_flags >> 8
    }

    /// Returns `true` when [`CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED`] is set in `flags()`.
    #[inline]
    pub const fn has_legacy_spl_ptoken_withdraw_excess(&self) -> bool {
        (self.flags() & CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED) != 0
    }

    #[inline]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        // `version_and_flags` is u32 LE at bytes 12..16; low byte is at index 12.
        check_version(data[12], Self::VERSION)?;
        // SAFETY: `data` is 256 bytes, 8-byte aligned, with verified discriminator and version.
        Ok(unsafe { &*data.as_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[12], Self::VERSION)?;
        // SAFETY: `data` is 256 bytes, 8-byte aligned, and exclusively borrowed.
        Ok(unsafe { &mut *data.as_mut_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn init_uninitialized_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_uninitialized_discriminator(data)?;
        // SAFETY: `data` is 256 bytes, 8-byte aligned, and exclusively borrowed.
        let cfg = unsafe { &mut *data.as_mut_ptr().cast::<Self>() };
        cfg.discriminator = Self::DISCRIMINATOR;
        cfg.version_and_flags = Self::VERSION as u32;
        Ok(cfg)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `AmmConfig` is `256` B `#[repr(C)]` with 0 implicit padding bytes.
        unsafe { struct_as_bytes(self) }
    }
}

// ── 2.5 `LpEscrowState` (`256` Bytes Exact) ──────────────────────────────────

/// Lock & Earn LP escrow, cliff/linear vesting, and Fee Key NFT state (`256` bytes exact, `SPEC.md` §2.5).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpEscrowState {
    pub discriminator: [u8; 8],              //   0..8   (8B)
    pub pool_state: PubkeyBytes,             //   8..40  (32B)
    pub fee_key_mint: PubkeyBytes,           //  40..72  (32B)
    pub escrow_lp_vault: PubkeyBytes,        //  72..104 (32B)
    pub vesting_beneficiary: PubkeyBytes,    // 104..136 (32B)
    pub lock_mode: u8,                       // 136..137 (1B)
    pub bump: u8,                            // 137..138 (1B)
    pub vault_bump: u8,                      // 138..139 (1B)
    pub version: u8,                         // 139..140 (1B)
    pub flags: u32,                          // 140..144 (4B)
    pub initial_locked_lp: u64,              // 144..152 (8B)
    pub current_locked_lp: u64,              // 152..160 (8B)
    pub unlocked_vested_lp: u64,             // 160..168 (8B)
    pub start_timestamp: i64,                // 168..176 (8B)
    pub cliff_timestamp: i64,                // 176..184 (8B)
    pub end_timestamp: i64,                  // 184..192 (8B)
    pub locked_sqrt_k_principal: U128Le,     // 192..208 (16B)
    pub fee_growth_checkpoint_0_x64: U128Le, // 208..224 (16B)
    pub fee_growth_checkpoint_1_x64: U128Le, // 224..240 (16B)
    pub claimed_fees_token_0: u64,           // 240..248 (8B)
    pub claimed_fees_token_1: u64,           // 248..256 (8B)
}

const _: () = assert!(
    core::mem::size_of::<LpEscrowState>() == LP_ESCROW_STATE_SIZE
        && core::mem::align_of::<LpEscrowState>() == ZERO_COPY_ALIGNMENT
);

impl LpEscrowState {
    pub const DISCRIMINATOR: [u8; 8] = LP_ESCROW_STATE_DISCRIMINATOR;
    pub const VERSION: u8 = LP_ESCROW_STATE_VERSION;
    pub const LEN: usize = LP_ESCROW_STATE_SIZE;

    pub const fn new_zeroed() -> Self {
        Self {
            discriminator: Self::DISCRIMINATOR,
            pool_state: [0u8; 32],
            fee_key_mint: [0u8; 32],
            escrow_lp_vault: [0u8; 32],
            vesting_beneficiary: [0u8; 32],
            lock_mode: 0,
            bump: 0,
            vault_bump: 0,
            version: Self::VERSION,
            flags: 0,
            initial_locked_lp: 0,
            current_locked_lp: 0,
            unlocked_vested_lp: 0,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 0,
            locked_sqrt_k_principal: U128Le::ZERO,
            fee_growth_checkpoint_0_x64: U128Le::ZERO,
            fee_growth_checkpoint_1_x64: U128Le::ZERO,
            claimed_fees_token_0: 0,
            claimed_fees_token_1: 0,
        }
    }

    #[inline]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[139], Self::VERSION)?;
        // SAFETY: `data` is 256 bytes, 8-byte aligned, with verified discriminator and version.
        Ok(unsafe { &*data.as_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[139], Self::VERSION)?;
        // SAFETY: `data` is 256 bytes, 8-byte aligned, and exclusively borrowed.
        Ok(unsafe { &mut *data.as_mut_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn init_uninitialized_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_uninitialized_discriminator(data)?;
        // SAFETY: `data` is 256 bytes, 8-byte aligned, and exclusively borrowed.
        let escrow = unsafe { &mut *data.as_mut_ptr().cast::<Self>() };
        escrow.discriminator = Self::DISCRIMINATOR;
        escrow.version = Self::VERSION;
        Ok(escrow)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `LpEscrowState` is `256` B `#[repr(C)]` with 0 implicit padding bytes.
        unsafe { struct_as_bytes(self) }
    }

    /// Returns `true` when `flags` marks `locked_sqrt_k_principal` as packed
    /// `(pending_fees_token_0, pending_fees_token_1)` (`LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES`).
    /// Legacy `v1` `BothTokens` escrows leave this bit unset (`0`).
    #[inline]
    pub const fn has_both_tokens_pending_fees_layout(&self) -> bool {
        (self.flags & LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES) != 0
    }

    /// Reads `(pending_fees_token_0, pending_fees_token_1)` packed inside
    /// `locked_sqrt_k_principal` `[lo, hi]` for non-compounding (`BothTokens`) escrows.
    ///
    /// Returns `(0, 0)` when [`Self::has_both_tokens_pending_fees_layout`] is `false`, ensuring
    /// pre-flag legacy `v1` `BothTokens` accounts never credit their old `locked_sqrt_k_principal`
    /// field as unpaid swap fees during an in-place upgrade.
    #[inline]
    pub const fn pending_both_tokens_fees(&self) -> (u64, u64) {
        if !self.has_both_tokens_pending_fees_layout() {
            return (0, 0);
        }
        let [p0, p1] = self.locked_sqrt_k_principal.to_words();
        (p0, p1)
    }

    /// Marks `flags` with [`LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES`] and stores
    /// `(pending_fees_token_0, pending_fees_token_1)` inside `locked_sqrt_k_principal` `[lo, hi]`.
    #[inline]
    pub fn set_pending_both_tokens_fees(&mut self, pending_0: u64, pending_1: u64) {
        self.flags |= LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES;
        self.locked_sqrt_k_principal = U128Le([pending_0.to_le(), pending_1.to_le()]);
    }
}

// ── 3.1 `SupportMintBadge` (`128` Bytes Exact, `TOKEN_2022_MATRIX.md` §3.1) ──

/// Tier-2B regulated Token-2022 mint approval badge PDA (`128` bytes exact, `align(8)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupportMintBadge {
    pub discriminator: [u8; 8],        //   0..8   (8B)
    pub mint: PubkeyBytes,             //   8..40  (32B)
    pub approved_by: PubkeyBytes,      //  40..72  (32B)
    pub bump: u8,                      //  72..73  (1B)
    pub status: u8,                    //  73..74  (1B) - 1 = Active, 2 = Revoked
    pub risk_tier: u8, //  74..75  (1B) - 1 = RegulatedTrusted, 2 = HighIssuerPowerWarning
    pub version: u8,   //  75..76  (1B) - 1
    pub approved_extensions_mask: u32, //  76..80  (4B)
    pub approved_at: i64, //  80..88  (8B)
    pub updated_at: i64, //  88..96  (8B)
    pub reserved: [u64; 4], //  96..128 (32B)
}

const _: () = assert!(
    core::mem::size_of::<SupportMintBadge>() == SUPPORT_MINT_BADGE_SIZE
        && core::mem::align_of::<SupportMintBadge>() == ZERO_COPY_ALIGNMENT
);

impl SupportMintBadge {
    pub const DISCRIMINATOR: [u8; 8] = SUPPORT_MINT_BADGE_DISCRIMINATOR;
    pub const VERSION: u8 = SUPPORT_MINT_BADGE_VERSION;
    pub const LEN: usize = SUPPORT_MINT_BADGE_SIZE;

    pub const fn new_zeroed() -> Self {
        Self {
            discriminator: Self::DISCRIMINATOR,
            mint: [0u8; 32],
            approved_by: [0u8; 32],
            bump: 0,
            status: 0,
            risk_tier: 0,
            version: Self::VERSION,
            approved_extensions_mask: 0,
            approved_at: 0,
            updated_at: 0,
            reserved: [0; 4],
        }
    }

    #[inline]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[75], Self::VERSION)?;
        // SAFETY: `data` is 128 bytes, 8-byte aligned, with verified discriminator and version.
        Ok(unsafe { &*data.as_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[75], Self::VERSION)?;
        // SAFETY: `data` is 128 bytes, 8-byte aligned, and exclusively borrowed.
        Ok(unsafe { &mut *data.as_mut_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn init_uninitialized_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_uninitialized_discriminator(data)?;
        // SAFETY: `data` is 128 bytes, 8-byte aligned, and exclusively borrowed.
        let badge = unsafe { &mut *data.as_mut_ptr().cast::<Self>() };
        badge.discriminator = Self::DISCRIMINATOR;
        badge.version = Self::VERSION;
        Ok(badge)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `SupportMintBadge` is `128` B `#[repr(C)]` with 0 implicit padding bytes.
        unsafe { struct_as_bytes(self) }
    }
}

// ── 3.2 `VerifiedHookRegistryEntry` (`128` Bytes Exact, `TOKEN_2022_MATRIX.md` §3.2) ──

/// Tier-2A verified `TransferHook` program registry entry PDA (`128` bytes exact, `align(8)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedHookRegistryEntry {
    pub discriminator: [u8; 8],       //   0..8   (8B)
    pub hook_program_id: PubkeyBytes, //   8..40  (32B)
    pub approved_by: PubkeyBytes,     //  40..72  (32B)
    pub bump: u8,                     //  72..73  (1B)
    pub status: u8,                   //  73..74  (1B) - 1 = Verified, 2 = Suspended
    pub allow_default_routing: u8, //  74..75  (1B) - 0 = SandboxedOptInOnly, 1 = EligibleForDefault
    pub version: u8,               //  75..76  (1B) - 1
    pub max_hook_cu_budget: u32,   //  76..80  (4B)
    pub max_extra_accounts: u32,   //  80..84  (4B)
    pub flags: u32,                //  84..88  (4B)
    pub approved_at: i64,          //  88..96  (8B)
    pub updated_at: i64,           //  96..104 (8B)
    pub reserved: [u64; 3],        // 104..128 (24B)
}

const _: () = assert!(
    core::mem::size_of::<VerifiedHookRegistryEntry>() == VERIFIED_HOOK_REGISTRY_SIZE
        && core::mem::align_of::<VerifiedHookRegistryEntry>() == ZERO_COPY_ALIGNMENT
);

impl VerifiedHookRegistryEntry {
    pub const DISCRIMINATOR: [u8; 8] = VERIFIED_HOOK_REGISTRY_DISCRIMINATOR;
    pub const VERSION: u8 = VERIFIED_HOOK_REGISTRY_VERSION;
    pub const LEN: usize = VERIFIED_HOOK_REGISTRY_SIZE;

    pub const fn new_zeroed() -> Self {
        Self {
            discriminator: Self::DISCRIMINATOR,
            hook_program_id: [0u8; 32],
            approved_by: [0u8; 32],
            bump: 0,
            status: 0,
            allow_default_routing: 0,
            version: Self::VERSION,
            max_hook_cu_budget: 0,
            max_extra_accounts: 0,
            flags: 0,
            approved_at: 0,
            updated_at: 0,
            reserved: [0; 3],
        }
    }

    #[inline]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[75], Self::VERSION)?;
        // SAFETY: `data` is 128 bytes, 8-byte aligned, with verified discriminator and version.
        Ok(unsafe { &*data.as_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_discriminator(data, &Self::DISCRIMINATOR)?;
        check_version(data[75], Self::VERSION)?;
        // SAFETY: `data` is 128 bytes, 8-byte aligned, and exclusively borrowed.
        Ok(unsafe { &mut *data.as_mut_ptr().cast::<Self>() })
    }

    #[inline]
    pub fn init_uninitialized_mut(data: &mut [u8]) -> Result<&mut Self, AbiError> {
        check_exact_len(data, Self::LEN)?;
        check_aligned_8(data)?;
        check_uninitialized_discriminator(data)?;
        // SAFETY: `data` is 128 bytes, 8-byte aligned, and exclusively borrowed.
        let entry = unsafe { &mut *data.as_mut_ptr().cast::<Self>() };
        entry.discriminator = Self::DISCRIMINATOR;
        entry.version = Self::VERSION;
        Ok(entry)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `VerifiedHookRegistryEntry` is `128` B `#[repr(C)]` with 0 implicit padding bytes.
        unsafe { struct_as_bytes(self) }
    }
}
