//! Canonical PDA seed constants, protocol numeric bounds, Token-2022 extension IDs,
//! and canonical raw byte-order mint sorting helpers (`SPEC.md` §4.1, §4.2; `EVENTS.md` §1.2;
//! `TOKEN_2022_MATRIX.md` §2, §3).

use crate::error::ProtocolError;
use crate::types::PubkeyBytes;

// ── Program Identifiers ──────────────────────────────────────────────────────

/// Canonical 32-byte program identifier for `programs/universal-amm`.
pub const UNIVERSAL_AMM_PROGRAM_ID: PubkeyBytes = [
    0x0d, 0x91, 0x55, 0x41, 0x4d, 0x4d, 0x00, 0x01, 0x55, 0x6e, 0x69, 0x76, 0x65, 0x72, 0x73, 0x61,
    0x6c, 0x50, 0x61, 0x69, 0x72, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x56, 0x31, 0x00, 0x00, 0x01,
];

/// Canonical 32-byte program identifier for `programs/lp-escrow`.
pub const LP_ESCROW_PROGRAM_ID: PubkeyBytes = [
    0x0d, 0x91, 0x4c, 0x50, 0x45, 0x53, 0x43, 0x52, 0x4c, 0x6f, 0x63, 0x6b, 0x41, 0x6e, 0x64, 0x45,
    0x61, 0x72, 0x6e, 0x45, 0x73, 0x63, 0x72, 0x6f, 0x77, 0x56, 0x31, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Solana System Program ID (`11111111111111111111111111111111`).
pub const SYSTEM_PROGRAM_ID: PubkeyBytes = [0u8; 32];

/// Legacy SPL Token Program ID (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const SPL_TOKEN_PROGRAM_ID: PubkeyBytes = [
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
];

/// SPL Token-2022 (Token Extensions) Program ID (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const SPL_TOKEN_2022_PROGRAM_ID: PubkeyBytes = [
    0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde, 0x18, 0x42, 0x5d, 0xbc, 0xe4, 0x6c, 0xcd, 0xda,
    0xb6, 0x1a, 0xfc, 0x4d, 0x83, 0xb9, 0x0d, 0x27, 0xfe, 0xbd, 0xf9, 0x28, 0xd8, 0xa1, 0x8b, 0xfc,
];

/// Native Wrapped SOL (`wSOL`) Mint ID (`So11111111111111111111111111111111111111112`).
pub const NATIVE_MINT_ID: PubkeyBytes = [
    0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0, 0x35,
    0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb, 0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// SPL Memo v2 Program ID (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).
pub const SPL_MEMO_PROGRAM_ID: PubkeyBytes = [
    0x05, 0x4a, 0x53, 0x5a, 0x99, 0x29, 0x21, 0x06, 0x4d, 0x24, 0xe8, 0x71, 0x60, 0xda, 0x38, 0x7c,
    0x7c, 0x35, 0xb5, 0xdd, 0xbc, 0x92, 0xbb, 0x81, 0xe4, 0x1f, 0xa8, 0x40, 0x41, 0x05, 0x44, 0x8d,
];

/// Solana BPF Loader Upgradeable Program ID (`BPFLoaderUpgradeab1e11111111111111111111111`).
pub const BPF_LOADER_UPGRADEABLE_ID: PubkeyBytes = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];

// ── Canonical PDA Seed Prefixes (`SPEC.md` §2.4, §2.5, §4.2; `EVENTS.md` §1.2) ──

/// Canonical pool PDA seed prefix (`[b"pool", &[curve_type], amm_config, token_0_mint, token_1_mint, &pool_nonce.to_le_bytes()]`).
pub const POOL_SEED: &[u8] = b"pool";

/// Fee-tier configuration PDA seed prefix (`[b"amm_config", &index.to_le_bytes()]`).
pub const AMM_CONFIG_SEED: &[u8] = b"amm_config";

/// Pool authority PDA seed prefix (`[b"pool_authority", pool_state]`).
pub const POOL_AUTHORITY_SEED: &[u8] = b"pool_authority";

/// Pool token vault PDA seed prefix (`[b"pool_vault", pool_state, token_mint]`).
pub const POOL_VAULT_SEED: &[u8] = b"pool_vault";

/// Pool LP mint PDA seed prefix (`[b"pool_lp_mint", pool_state]`).
pub const POOL_LP_MINT_SEED: &[u8] = b"pool_lp_mint";

/// Lock & Earn LP escrow state PDA seed prefix (`[b"lp_escrow", pool_state, fee_key_mint]`).
pub const LP_ESCROW_SEED: &[u8] = b"lp_escrow";

/// Lock & Earn LP escrow vault PDA seed prefix (`[b"lp_escrow_vault", lp_escrow]`).
pub const LP_ESCROW_VAULT_SEED: &[u8] = b"lp_escrow_vault";

/// Read-only Self-CPI event authority PDA seed (`[b"__event_authority"]`).
pub const EVENT_AUTHORITY_SEED: &[u8] = b"__event_authority";

/// Tier-2B regulated mint approval badge PDA seed prefix (`[b"support_mint", mint]`).
pub const SUPPORT_MINT_SEED: &[u8] = b"support_mint";

/// Tier-2A verified `TransferHook` registry entry PDA seed prefix (`[b"verified_hook", hook_program_id]`).
pub const VERIFIED_HOOK_SEED: &[u8] = b"verified_hook";

/// SPL TransferHook `ExtraAccountMetaList` validation state PDA seed prefix (`[b"extra-account-metas", mint]`).
pub const EXTRA_ACCOUNT_METAS_SEED: &[u8] = b"extra-account-metas";

/// Default Memo payload prepended by SDK when `MemoTransfer` requires incoming memos (`TOKEN_2022_MATRIX.md` §4.4).
pub const DEFAULT_SWAP_MEMO: &[u8] = b"pair:v1";

// ── Protocol Fee, Liquidity & Timing Constants (`SPEC.md` §1.3, §2.2, §4, §7) ──

/// Parts-per-million fee rate denominator (`1_000_000` = `100%`).
pub const FEE_RATE_DENOMINATOR: u32 = 1_000_000;

/// Minimum Fixed base swap fee rate in ppm (`50` = `0.005%` / `0.5 bps`).
pub const MIN_FIXED_TRADE_FEE_RATE: u32 = 50;

/// Maximum Fixed base swap fee rate in ppm (`40_000` = `4.00%` / `400 bps`).
pub const MAX_FIXED_TRADE_FEE_RATE: u32 = 40_000;

/// Maximum protocol share of `trade_fee` in ppm (`250_000` = `25%`).
pub const MAX_PROTOCOL_FEE_RATE: u32 = 250_000;

/// Maximum treasury/fund share of `trade_fee` in ppm (`250_000` = `25%`).
pub const MAX_FUND_FEE_RATE: u32 = 250_000;

/// Maximum combined `protocol_fee_rate + fund_fee_rate` share of `trade_fee` in ppm (`500_000` = `50%`).
pub const MAX_PROTOCOL_PLUS_FUND_FEE_RATE: u32 = 500_000;

/// Maximum independent creator fee rate in ppm (`20_000` = `2.00%`).
pub const MAX_CREATOR_FEE_RATE: u32 = 20_000;

/// Default host/referral carve-out share of `protocol_fee` in ppm (`200_000` = `20%`).
pub const DEFAULT_REFERRAL_CARVEOUT_RATE: u32 = 200_000;

/// Default auto-compounding LP fee share in ppm (`1_000_000` = `100%`).
pub const FULL_COMPOUNDING_RATE: u32 = 1_000_000;

/// Permanently locked initial LP units (`MINIMUM_LIQUIDITY = 1_000`, `SPEC.md` Invariant 4).
pub const MINIMUM_LIQUIDITY: u64 = 1_000;

/// Minimum initial geometric mean floor (`isqrt(a_0 * a_1) >= 100`, `SPEC.md` Invariant 4).
pub const MIN_INITIAL_SQRT_K: u64 = 100;

/// Maximum future `open_time` horizon relative to `Clock::unix_timestamp` (`30` days = `2_592_000` s).
pub const MAX_OPEN_TIME_FUTURE_SECONDS: i64 = 2_592_000;

/// Grace window before permissionless zero-liquidity unactivated pool cleanup (`24` hours = `86_400` s).
pub const UNACTIVATED_POOL_CLEANUP_GRACE_SECONDS: i64 = 86_400;

/// Phase 1 LP token decimals (`9`).
pub const DEFAULT_LP_DECIMALS: u8 = 9;

/// Maximum supported SPL / Token-2022 mint decimals (`18`).
pub const MAX_MINT_DECIMALS: u8 = 18;

/// Default per-slot TWAP log-tick movement clamp (`2_000` ticks ~= +/-22% per slot).
pub const DEFAULT_MAX_TICK_DELTA_PER_SLOT: u32 = 2_000;

/// Default minimum seconds before advancing TWAP ring-buffer cursor (`15` seconds).
pub const DEFAULT_MIN_OBSERVATION_INTERVAL_SEC: u32 = 15;

/// Number of checkpoints in `TwapExtension.observations` (`16`).
pub const TWAP_OBSERVATION_COUNT: usize = 16;

/// Maximum extra accounts permitted on a verified `TransferHook` (`16`).
pub const MAX_VERIFIED_HOOK_EXTRA_ACCOUNTS: u32 = 16;

/// Solana runtime per-account storage overhead in bytes (`128` B, `SPEC.md` §1.3).
pub const ACCOUNT_STORAGE_OVERHEAD_BYTES: usize = 128;

// ── SPL Token / Token-2022 Instruction & Extension Constants ─────────────────

/// SPL Token / Token-2022 `TransferChecked` instruction discriminant (`12` / `0x0c`).
pub const SPL_IX_TRANSFER_CHECKED: u8 = 12;

/// SPL Token / Token-2022 `SyncNative` instruction discriminant (`17` / `0x11`).
pub const SPL_IX_SYNC_NATIVE: u8 = 17;

/// SPL Token / Token-2022 `InitializeAccount3` instruction discriminant (`18` / `0x12`).
pub const SPL_IX_INITIALIZE_ACCOUNT3: u8 = 18;

/// SPL Token-2022 `InitializeImmutableOwner` instruction discriminant (`22` / `0x16`).
pub const SPL_IX_INITIALIZE_IMMUTABLE_OWNER: u8 = 22;

/// SPL Token-2022 `WithdrawExcessLamports` instruction discriminant (`38` / `0x26`).
pub const SPL_IX_WITHDRAW_EXCESS_LAMPORTS: u8 = 38;

/// SPL Token / Token-2022 `UnwrapLamports` instruction discriminant (`45` / `0x2d`).
pub const SPL_IX_UNWRAP_LAMPORTS: u8 = 45;

/// Byte offset where Token-2022 TLV extensions start after `82B` Mint + `83B` pad + `1B` `AccountType` (`166`).
pub const TOKEN_2022_TLV_START_OFFSET: usize = 166;

/// Exact `spl_token_2022::extension::ExtensionType` `u16` TLV tags (`#[repr(u16)]`).
pub mod token_2022_extension {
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

// ── Canonical Mint Byte-Order Comparator (`SPEC.md` §4.1) ────────────────────

/// `const`-compatible raw 32-byte lexicographical check returning `true` iff `token_0_mint < token_1_mint`.
#[inline]
pub const fn is_canonical_mint_order(
    token_0_mint: &PubkeyBytes,
    token_1_mint: &PubkeyBytes,
) -> bool {
    let mut i = 0;
    while i < 32 {
        if token_0_mint[i] < token_1_mint[i] {
            return true;
        }
        if token_0_mint[i] > token_1_mint[i] {
            return false;
        }
        i += 1;
    }
    false
}

/// Enforces `SPEC.md` §4.1 canonical byte-order mint sorting:
/// - Returns `Err(ProtocolError::IdenticalTokenMints)` (`6004`) if `token_0_mint == token_1_mint`.
/// - Returns `Err(ProtocolError::NonCanonicalMintOrder)` (`6005`) if `token_0_mint > token_1_mint`.
/// - Returns `Ok(())` iff `token_0_mint < token_1_mint`.
#[inline]
pub const fn validate_canonical_mint_order(
    token_0_mint: &PubkeyBytes,
    token_1_mint: &PubkeyBytes,
) -> Result<(), ProtocolError> {
    let mut i = 0;
    while i < 32 {
        if token_0_mint[i] < token_1_mint[i] {
            return Ok(());
        }
        if token_0_mint[i] > token_1_mint[i] {
            return Err(ProtocolError::NonCanonicalMintOrder);
        }
        i += 1;
    }
    Err(ProtocolError::IdenticalTokenMints)
}

/// Deterministically sorts an arbitrary `(mint_a, mint_b)` pair into canonical `(token_0_mint, token_1_mint)`
/// order (`token_0_mint < token_1_mint`), returning `(token_0, token_1, swapped)`.
///
/// Fails with [`ProtocolError::IdenticalTokenMints`] (`6004`) when `mint_a == mint_b`.
#[inline]
pub const fn sort_canonical_mints(
    mint_a: PubkeyBytes,
    mint_b: PubkeyBytes,
) -> Result<(PubkeyBytes, PubkeyBytes, bool), ProtocolError> {
    match validate_canonical_mint_order(&mint_a, &mint_b) {
        Ok(()) => Ok((mint_a, mint_b, false)),
        Err(ProtocolError::NonCanonicalMintOrder) => Ok((mint_b, mint_a, true)),
        Err(err) => Err(err),
    }
}

// ── Deterministic PDA Seed Tuple Builders ────────────────────────────────────

/// Stack-allocated canonical `PoolState` PDA seed components matching `SPEC.md` §4.2:
/// `[b"pool", &[curve_type], amm_config, token_0_mint, token_1_mint, &pool_nonce.to_le_bytes()]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolPdaSeeds {
    pub curve_type_seed: [u8; 1],
    pub amm_config: PubkeyBytes,
    pub token_0_mint: PubkeyBytes,
    pub token_1_mint: PubkeyBytes,
    pub nonce_le: [u8; 2],
}

impl PoolPdaSeeds {
    /// Constructs canonical `PoolState` PDA seed buffers after verifying `token_0_mint < token_1_mint`.
    #[inline]
    pub const fn new(
        curve_type: u8,
        amm_config: PubkeyBytes,
        token_0_mint: PubkeyBytes,
        token_1_mint: PubkeyBytes,
        pool_nonce: u16,
    ) -> Result<Self, ProtocolError> {
        if let Err(err) = validate_canonical_mint_order(&token_0_mint, &token_1_mint) {
            return Err(err);
        }
        Ok(Self {
            curve_type_seed: [curve_type],
            amm_config,
            token_0_mint,
            token_1_mint,
            nonce_le: pool_nonce.to_le_bytes(),
        })
    }

    /// Returns the exact 6-element seed slice array expected by `Pubkey::find_program_address`.
    #[inline]
    pub fn as_slices(&self) -> [&[u8]; 6] {
        [
            POOL_SEED,
            &self.curve_type_seed,
            &self.amm_config,
            &self.token_0_mint,
            &self.token_1_mint,
            &self.nonce_le,
        ]
    }
}

/// Stack-allocated `AmmConfig` PDA seed components (`[b"amm_config", &index.to_le_bytes()]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmmConfigPdaSeeds {
    pub index_le: [u8; 2],
}

impl AmmConfigPdaSeeds {
    #[inline]
    pub const fn new(index: u16) -> Self {
        Self {
            index_le: index.to_le_bytes(),
        }
    }

    #[inline]
    pub fn as_slices(&self) -> [&[u8]; 2] {
        [AMM_CONFIG_SEED, &self.index_le]
    }
}
