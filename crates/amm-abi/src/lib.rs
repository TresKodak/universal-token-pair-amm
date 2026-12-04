//! # `amm-abi` — Versioned Zero-Copy Account, Instruction & Event Interface Contracts
//!
//! Pure `#![no_std]`, zero-dependency binary interface crate shared across:
//! - On-chain SBF Pinocchio programs (`programs/universal-amm`, `programs/lp-escrow`)
//! - Jupiter Metis / Ultra quoting adapter (`crates/jupiter-amm`)
//! - Yellowstone gRPC / LaserStream anti-wash indexer (`services/indexer`)
//! - Sovereign direct-RPC emergency exit CLI (`cli/emergency-exit`)
//! - Shank IDL & Codama `@solana/kit` SDKs (`packages/sdk`)
//!
//! ## Normative Guarantees
//! 1. **Cross-Target `align(8)` Layout Parity:** All 128-bit quantities use [`U128Le`] / [`I128Le`]
//!    (`#[repr(transparent)]` around `[u64; 2]`), eliminating the `x86_64` (`align 16`) vs
//!    Solana SBF (`align 8`) layout divergence with zero implicit compiler padding.
//! 2. **Safe Zero-Copy Account Casting:** [`PoolState`], [`TwapExtension`], [`ExtendedPoolState`],
//!    [`AmmConfig`], [`LpEscrowState`], [`SupportMintBadge`], and [`VerifiedHookRegistryEntry`]
//!    validate exact byte length, 8-byte pointer alignment, 8-byte SHA-256 discriminator, and
//!    schema `version` before casting.
//! 3. **Sovereign Exit Invariance:** [`PoolStatus`] guarantees proportional `Withdraw` and
//!    `UnlockVestedLp` remain unconditionally callable under `EMERGENCY_WITHDRAW_ONLY` (`0x08`),
//!    and prohibits untimelocked operational multisigs from setting `DISABLE_WITHDRAW` (`0x02`).
//! 4. **Unaligned-Safe Instruction & `emit_cpi!` Wire Codecs:** Every Phase 1 instruction
//!    (`0x00..=0x0F`) and all 8 Self-CPI events (`0xe445a52e51cb9a1d` outer tag) encode and
//!    decode deterministically on arbitrary alignment boundaries while failing closed on
//!    non-zero reserved/padding bytes.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(feature = "std")]
extern crate std;

pub mod error;
pub mod events;
pub mod instructions;
pub mod seeds;
pub mod state;
pub mod status;
pub mod types;

pub use error::{AbiError, ProtocolError};
pub use events::{
    decode_cpi_event, verify_event_authority_signer, AmmConfigInitializedEvent, AmmEvent,
    DepositEvent, ExcessLamportsSweptEvent, FeeClaimEvent, InitializeEvent, LpLockEvent,
    PoolCleanedUpEvent, PoolStatusUpdatedEvent, SwapEvent, WithdrawEvent, ZapEvent,
    AMM_CONFIG_INITIALIZED_EVENT_DISCRIMINATOR, DEPOSIT_EVENT_DISCRIMINATOR, EVENT_IX_TAG_HEX_U64,
    EVENT_IX_TAG_LE, EVENT_WIRE_HEADER_LEN, EXCESS_LAMPORTS_SWEPT_EVENT_DISCRIMINATOR,
    FEE_CLAIM_EVENT_DISCRIMINATOR, INITIALIZE_EVENT_DISCRIMINATOR, LP_LOCK_EVENT_DISCRIMINATOR,
    POOL_CLEANED_UP_EVENT_DISCRIMINATOR, POOL_STATUS_UPDATED_EVENT_DISCRIMINATOR,
    SWAP_EVENT_DISCRIMINATOR, WITHDRAW_EVENT_DISCRIMINATOR, ZAP_EVENT_DISCRIMINATOR,
};
pub use instructions::{
    decode_instruction, AmmInstruction, ClaimLockedFeeIx, CleanupUnactivatedPoolIx,
    CollectCreatorFeePermissionlessIx, CollectExcessLamportsIx, CollectProtocolAndFundFeesIx,
    DepositIx, ExcessLamportsAccountShape, InitializeAmmConfigIx, InitializeIx, LockLpIx,
    ProtocolAndFundClaimTarget, SwapBaseInIx, SwapBaseOutIx, TokenSide, UnlockVestedLpIx,
    UpdatePoolStatusIx, WithdrawIx, ZapInIx, ZapOutIx, IX_CLAIM_LOCKED_FEE,
    IX_CLEANUP_UNACTIVATED_POOL, IX_COLLECT_CREATOR_FEE_PERMISSIONLESS, IX_COLLECT_EXCESS_LAMPORTS,
    IX_COLLECT_PROTOCOL_AND_FUND_FEES, IX_DEPOSIT, IX_INITIALIZE, IX_INITIALIZE_AMM_CONFIG,
    IX_LOCK_LP, IX_SWAP_BASE_IN, IX_SWAP_BASE_OUT, IX_UNLOCK_VESTED_LP, IX_UPDATE_POOL_STATUS,
    IX_WITHDRAW, IX_ZAP_IN, IX_ZAP_OUT,
};
pub use seeds::{
    is_canonical_mint_order, sort_canonical_mints, token_2022_extension,
    validate_canonical_mint_order, AmmConfigPdaSeeds, PoolPdaSeeds, AMM_CONFIG_SEED,
    BPF_LOADER_UPGRADEABLE_ID, EVENT_AUTHORITY_SEED, EXTRA_ACCOUNT_METAS_SEED,
    FEE_RATE_DENOMINATOR, LP_ESCROW_PROGRAM_ID, LP_ESCROW_SEED, LP_ESCROW_VAULT_SEED,
    MAX_OPEN_TIME_FUTURE_SECONDS, MINIMUM_LIQUIDITY, MIN_INITIAL_SQRT_K, NATIVE_MINT_ID,
    POOL_AUTHORITY_SEED, POOL_LP_MINT_SEED, POOL_SEED, POOL_VAULT_SEED, SPL_MEMO_PROGRAM_ID,
    SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, SUPPORT_MINT_SEED, SYSTEM_PROGRAM_ID,
    UNACTIVATED_POOL_CLEANUP_GRACE_SECONDS, UNIVERSAL_AMM_PROGRAM_ID, VERIFIED_HOOK_SEED,
};
pub use state::{
    support_mint_badge, token_program_flags, verified_hook_registry, AddressingMode, AmmConfig,
    CurveType, ExtendedPoolState, FeeCollectionMode, FeeMode, LockMode, LpEscrowState, PoolState,
    SupportMintBadge, TwapExtension, TwapObservation, VerifiedHookRegistryEntry,
    AMM_CONFIG_DISCRIMINATOR, AMM_CONFIG_SIZE, AMM_CONFIG_VERSION,
    CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED, EXTENDED_POOL_STATE_SIZE,
    LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES, LP_ESCROW_STATE_DISCRIMINATOR, LP_ESCROW_STATE_SIZE,
    LP_ESCROW_STATE_VERSION, POOL_STATE_DISCRIMINATOR, POOL_STATE_SIZE, POOL_STATE_VERSION,
    SUPPORT_MINT_BADGE_DISCRIMINATOR, SUPPORT_MINT_BADGE_SIZE, SUPPORT_MINT_BADGE_VERSION,
    TWAP_EXTENSION_SIZE, TWAP_OBSERVATION_SIZE, VERIFIED_HOOK_REGISTRY_DISCRIMINATOR,
    VERIFIED_HOOK_REGISTRY_SIZE, VERIFIED_HOOK_REGISTRY_VERSION, ZERO_COPY_ALIGNMENT,
};
pub use status::{
    PoolStatus, DISABLE_DEPOSIT, DISABLE_SWAP, DISABLE_WITHDRAW, EMERGENCY_WITHDRAW_ONLY,
    RESERVED_STATUS_MASK, STATUS_DISABLE_DEPOSIT, STATUS_DISABLE_SWAP, STATUS_DISABLE_WITHDRAW,
    STATUS_EMERGENCY_WITHDRAW_ONLY, VALID_STATUS_MASK,
};
pub use types::{I128Le, PubkeyBytes, U128Le, ZERO_PUBKEY};
