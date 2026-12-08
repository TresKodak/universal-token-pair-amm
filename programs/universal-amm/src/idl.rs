//! Feature-gated (`idl-build`) Shank-compatible IDL specification tables and compile-time
//! ABI invariants for `programs/universal-amm` (`TRE-29`).
//!
//! Consumed by `scripts/generate-sdk.mjs` (a deterministic Shank-compatible IDL & Codama
//! generator cross-checked against compiled `crates/amm-abi` — not `shank-cli` proc-macro
//! extraction) and verified by `crates/amm-client/tests/idl_abi_parity.rs`.
//! Never compiled into default SBF builds (`cargo-build-sbf`), preserving `#![no_std]`,
//! `rust-version = "1.79"`, and zero proc-macro/external dependencies.

use amm_abi::{
    AmmConfig, AmmConfigInitializedEvent, CleanupUnactivatedPoolIx,
    CollectCreatorFeePermissionlessIx, CollectExcessLamportsIx, CollectProtocolAndFundFeesIx,
    DepositEvent, DepositIx, ExcessLamportsSweptEvent, ExtendedPoolState, FeeClaimEvent,
    InitializeAmmConfigIx, InitializeEvent, InitializeIx, PoolCleanedUpEvent, PoolState,
    PoolStatusUpdatedEvent, ProtocolError, SupportMintBadge, SwapBaseInIx, SwapBaseOutIx,
    SwapEvent, TwapExtension, TwapObservation, UpdatePoolStatusIx, VerifiedHookRegistryEntry,
    WithdrawEvent, WithdrawIx, ZapEvent, ZapInIx, ZapOutIx, IX_CLAIM_LOCKED_FEE,
    IX_CLEANUP_UNACTIVATED_POOL, IX_COLLECT_CREATOR_FEE_PERMISSIONLESS, IX_COLLECT_EXCESS_LAMPORTS,
    IX_COLLECT_PROTOCOL_AND_FUND_FEES, IX_DEPOSIT, IX_INITIALIZE, IX_INITIALIZE_AMM_CONFIG,
    IX_SWAP_BASE_IN, IX_SWAP_BASE_OUT, IX_UPDATE_POOL_STATUS, IX_WITHDRAW, IX_ZAP_IN, IX_ZAP_OUT,
};

/// Canonical Base58 address of `programs/universal-amm`.
pub const PROGRAM_ADDRESS: &str = "uxqLM7VQu3JRtf42ChYq1Y6VqSjwxBKVGwWWozwSHg4";

/// Shank-compatible account metadata descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankAccountMeta {
    pub index: u8,
    pub name: &'static str,
    pub is_mut: bool,
    pub is_signer: bool,
    pub is_optional_signer: bool,
    pub is_optional: bool,
    pub desc: &'static str,
}

/// Shank-compatible field descriptor for instruction payloads, account state, and events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankFieldSpec {
    pub name: &'static str,
    pub ty: &'static str,
    pub default_zero_bytes: usize,
    pub docs: &'static str,
}

/// Shank-compatible instruction descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankInstructionSpec {
    pub name: &'static str,
    pub discriminant: u8,
    pub payload_len: usize,
    pub accounts: &'static [ShankAccountMeta],
    pub args: &'static [ShankFieldSpec],
    pub docs: &'static str,
}

/// Shank-compatible account state descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankAccountSpec {
    pub name: &'static str,
    pub discriminator: [u8; 8],
    pub size: usize,
    pub fields: &'static [ShankFieldSpec],
    pub docs: &'static str,
}

/// Shank-compatible defined type / event descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankTypeSpec {
    pub name: &'static str,
    pub discriminator: Option<[u8; 8]>,
    pub size: usize,
    pub fields: &'static [ShankFieldSpec],
    pub docs: &'static str,
}

/// Shank-compatible enum error descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankErrorSpec {
    pub code: u32,
    pub name: &'static str,
    pub msg: &'static str,
}

/// Shank-annotated instruction enum matching `programs/universal-amm` entrypoint (`0x00..=0x0F`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniversalAmmShankInstruction {
    /// #[account(0, writable, signer, name="creator")]
    /// #[account(1, name="amm_config")]
    /// #[account(2, name="pool_authority")]
    /// #[account(3, writable, optional_signer, name="pool_state")]
    /// #[account(4, name="token_0_mint")]
    /// #[account(5, name="token_1_mint")]
    /// #[account(6, writable, name="lp_mint")]
    /// #[account(7, writable, name="creator_token_0")]
    /// #[account(8, writable, name="creator_token_1")]
    /// #[account(9, writable, optional_signer, name="creator_lp_ata")]
    /// #[account(10, writable, name="token_0_vault")]
    /// #[account(11, writable, name="token_1_vault")]
    /// #[account(12, name="token_0_program")]
    /// #[account(13, name="token_1_program")]
    /// #[account(14, name="lp_token_program")]
    /// #[account(15, name="system_program")]
    /// #[account(16, name="event_authority")]
    /// #[account(17, name="program")]
    Initialize(InitializeIx),
    Deposit(DepositIx),
    Withdraw(WithdrawIx),
    SwapBaseIn(SwapBaseInIx),
    SwapBaseOut(SwapBaseOutIx),
    ZapIn(ZapInIx),
    ZapOut(ZapOutIx),
    ClaimLockedFee(amm_abi::ClaimLockedFeeIx),
    CollectExcessLamports(CollectExcessLamportsIx),
    UpdatePoolStatus(UpdatePoolStatusIx),
    InitializeAmmConfig(InitializeAmmConfigIx),
    CollectProtocolAndFundFees(CollectProtocolAndFundFeesIx),
    CollectCreatorFeePermissionless(CollectCreatorFeePermissionlessIx),
    CleanupUnactivatedPool(CleanupUnactivatedPoolIx),
}

// Compile-time invariants locking `idl.rs` to `crates/amm-abi`.
const _: () = assert!(InitializeIx::LEN == 40);
const _: () = assert!(DepositIx::LEN == 32);
const _: () = assert!(WithdrawIx::LEN == 32);
const _: () = assert!(SwapBaseInIx::LEN == 24);
const _: () = assert!(SwapBaseOutIx::LEN == 24);
const _: () = assert!(ZapInIx::LEN == 24);
const _: () = assert!(ZapOutIx::LEN == 24);
const _: () = assert!(amm_abi::ClaimLockedFeeIx::LEN == 16);
const _: () = assert!(CollectExcessLamportsIx::LEN == 8);
const _: () = assert!(UpdatePoolStatusIx::LEN == 8);
const _: () = assert!(InitializeAmmConfigIx::LEN == 40);
const _: () = assert!(CollectProtocolAndFundFeesIx::LEN == 24);
const _: () = assert!(CollectCreatorFeePermissionlessIx::LEN == 8);
const _: () = assert!(CleanupUnactivatedPoolIx::LEN == 8);
const _: () = assert!(PoolState::LEN == 512);
const _: () = assert!(ExtendedPoolState::LEN == 1152);
const _: () = assert!(TwapExtension::LEN == 640);
const _: () = assert!(core::mem::size_of::<TwapObservation>() == 32);
const _: () = assert!(AmmConfig::LEN == 256);
const _: () = assert!(SupportMintBadge::LEN == 128);
const _: () = assert!(VerifiedHookRegistryEntry::LEN == 128);
const _: () = assert!(InitializeEvent::PAYLOAD_LEN == 280);
const _: () = assert!(DepositEvent::PAYLOAD_LEN == 160);
const _: () = assert!(WithdrawEvent::PAYLOAD_LEN == 160);
const _: () = assert!(SwapEvent::PAYLOAD_LEN == 224);
const _: () = assert!(ZapEvent::PAYLOAD_LEN == 184);
const _: () = assert!(FeeClaimEvent::PAYLOAD_LEN == 176);
const _: () = assert!(ExcessLamportsSweptEvent::PAYLOAD_LEN == 136);
const _: () = assert!(PoolStatusUpdatedEvent::PAYLOAD_LEN == 120);
const _: () = assert!(AmmConfigInitializedEvent::PAYLOAD_LEN == 248);
const _: () = assert!(PoolCleanedUpEvent::PAYLOAD_LEN == 120);

pub const INSTRUCTION_SPECS: &[ShankInstructionSpec] = &[
    ShankInstructionSpec {
        name: "initialize",
        discriminant: IX_INITIALIZE,
        payload_len: InitializeIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "creator", is_mut: true, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Pool creator and rent payer" },
            ShankAccountMeta { index: 1, name: "ammConfig", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Fee-tier AmmConfig PDA" },
            ShankAccountMeta { index: 2, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 3, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: true, is_optional: false, desc: "PoolState account (signer when addressingMode == 1)" },
            ShankAccountMeta { index: 4, name: "token0Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Canonical lower mint (token_0 < token_1)" },
            ShankAccountMeta { index: 5, name: "token1Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Canonical higher mint" },
            ShankAccountMeta { index: 6, name: "lpMint", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool LP mint PDA" },
            ShankAccountMeta { index: 7, name: "creatorToken0", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Creator token_0 source account" },
            ShankAccountMeta { index: 8, name: "creatorToken1", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Creator token_1 source account" },
            ShankAccountMeta { index: 9, name: "creatorLpAta", is_mut: true, is_signer: false, is_optional_signer: true, is_optional: false, desc: "Creator LP destination account" },
            ShankAccountMeta { index: 10, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault PDA" },
            ShankAccountMeta { index: 11, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault PDA" },
            ShankAccountMeta { index: 12, name: "token0Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "SPL Token or Token-2022 program for token_0" },
            ShankAccountMeta { index: 13, name: "token1Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "SPL Token or Token-2022 program for token_1" },
            ShankAccountMeta { index: 14, name: "lpTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Legacy SPL Token program for LP mint" },
            ShankAccountMeta { index: 15, name: "systemProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Solana System Program" },
            ShankAccountMeta { index: 16, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 17, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "curveType", ty: "u8", default_zero_bytes: 0, docs: "0 = CPMM" },
            ShankFieldSpec { name: "addressingMode", ty: "u8", default_zero_bytes: 0, docs: "0 = CanonicalPda, 1 = RandomKeypair" },
            ShankFieldSpec { name: "feeCollectionMode", ty: "u8", default_zero_bytes: 0, docs: "0 = BothTokens, 3 = Compounding" },
            ShankFieldSpec { name: "enableTwap", ty: "u8", default_zero_bytes: 0, docs: "0 = Lean 512B, 1 = TWAP 1152B" },
            ShankFieldSpec { name: "hook0AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_0" },
            ShankFieldSpec { name: "hook1AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_1" },
            ShankFieldSpec { name: "sandboxedHookOptIn", ty: "u8", default_zero_bytes: 0, docs: "0 = standard, 1 = sandboxed hook opt-in" },
            ShankFieldSpec { name: "poolNonce", ty: "u16", default_zero_bytes: 0, docs: "Canonical PDA pool nonce (0 for RandomKeypair)" },
            ShankFieldSpec { name: "padding", ty: "[u8; 2]", default_zero_bytes: 2, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "creatorFeeRate", ty: "u32", default_zero_bytes: 0, docs: "Creator fee rate in ppm" },
            ShankFieldSpec { name: "initAmount0", ty: "u64", default_zero_bytes: 0, docs: "Initial gross token_0 deposit" },
            ShankFieldSpec { name: "initAmount1", ty: "u64", default_zero_bytes: 0, docs: "Initial gross token_1 deposit" },
            ShankFieldSpec { name: "openTime", ty: "i64", default_zero_bytes: 0, docs: "Unix timestamp when trading opens" },
        ],
        docs: "Initialize a canonical or keypair-addressed Universal AMM pool",
    },
    ShankInstructionSpec {
        name: "deposit",
        discriminant: IX_DEPOSIT,
        payload_len: DepositIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "depositor", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "LP depositor signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "lpMint", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool LP mint" },
            ShankAccountMeta { index: 4, name: "userToken0", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User token_0 source account" },
            ShankAccountMeta { index: 5, name: "userToken1", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User token_1 source account" },
            ShankAccountMeta { index: 6, name: "userLpToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User LP destination account" },
            ShankAccountMeta { index: 7, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault" },
            ShankAccountMeta { index: 8, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault" },
            ShankAccountMeta { index: 9, name: "token0Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 mint" },
            ShankAccountMeta { index: 10, name: "token1Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 mint" },
            ShankAccountMeta { index: 11, name: "token0Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 program" },
            ShankAccountMeta { index: 12, name: "token1Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 program" },
            ShankAccountMeta { index: 13, name: "lpTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Legacy SPL Token program" },
            ShankAccountMeta { index: 14, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 15, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "hook0AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_0" },
            ShankFieldSpec { name: "hook1AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_1" },
            ShankFieldSpec { name: "padding", ty: "[u8; 5]", default_zero_bytes: 5, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "lpTokenAmount", ty: "u64", default_zero_bytes: 0, docs: "Target LP tokens to mint" },
            ShankFieldSpec { name: "maximumToken0Amount", ty: "u64", default_zero_bytes: 0, docs: "Maximum gross token_0 input" },
            ShankFieldSpec { name: "maximumToken1Amount", ty: "u64", default_zero_bytes: 0, docs: "Maximum gross token_1 input" },
        ],
        docs: "Dual-sided proportional liquidity deposit",
    },
    ShankInstructionSpec {
        name: "withdraw",
        discriminant: IX_WITHDRAW,
        payload_len: WithdrawIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "withdrawer", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "LP owner signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "lpMint", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool LP mint" },
            ShankAccountMeta { index: 4, name: "userToken0", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User token_0 destination account" },
            ShankAccountMeta { index: 5, name: "userToken1", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User token_1 destination account" },
            ShankAccountMeta { index: 6, name: "userLpToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User LP source account" },
            ShankAccountMeta { index: 7, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault" },
            ShankAccountMeta { index: 8, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault" },
            ShankAccountMeta { index: 9, name: "token0Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 mint" },
            ShankAccountMeta { index: 10, name: "token1Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 mint" },
            ShankAccountMeta { index: 11, name: "token0Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 program" },
            ShankAccountMeta { index: 12, name: "token1Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 program" },
            ShankAccountMeta { index: 13, name: "lpTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Legacy SPL Token program" },
            ShankAccountMeta { index: 14, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 15, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "hook0AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_0" },
            ShankFieldSpec { name: "hook1AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_1" },
            ShankFieldSpec { name: "padding", ty: "[u8; 5]", default_zero_bytes: 5, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "lpTokenAmount", ty: "u64", default_zero_bytes: 0, docs: "LP tokens to burn" },
            ShankFieldSpec { name: "minimumToken0Amount", ty: "u64", default_zero_bytes: 0, docs: "Minimum net token_0 received" },
            ShankFieldSpec { name: "minimumToken1Amount", ty: "u64", default_zero_bytes: 0, docs: "Minimum net token_1 received" },
        ],
        docs: "Proportional two-token withdrawal (sovereign exit unconditionally permitted under EmergencyWithdrawOnly)",
    },
    ShankInstructionSpec {
        name: "swapBaseIn",
        discriminant: IX_SWAP_BASE_IN,
        payload_len: SwapBaseInIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "payer", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Trader or CpiGuard delegate signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "userInputToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User input token account" },
            ShankAccountMeta { index: 4, name: "userOutputToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User output token account" },
            ShankAccountMeta { index: 5, name: "inputVault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool input token vault" },
            ShankAccountMeta { index: 6, name: "outputVault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool output token vault" },
            ShankAccountMeta { index: 7, name: "inputTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Input token program" },
            ShankAccountMeta { index: 8, name: "outputTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Output token program" },
            ShankAccountMeta { index: 9, name: "inputTokenMint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Input token mint" },
            ShankAccountMeta { index: 10, name: "outputTokenMint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Output token mint" },
            ShankAccountMeta { index: 11, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 12, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "hasReferral", ty: "u8", default_zero_bytes: 0, docs: "1 if optional referral token account follows fixed accounts" },
            ShankFieldSpec { name: "hookInAccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for input mint" },
            ShankFieldSpec { name: "hookOutAccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for output mint" },
            ShankFieldSpec { name: "padding", ty: "[u8; 4]", default_zero_bytes: 4, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "amountIn", ty: "u64", default_zero_bytes: 0, docs: "Gross input token amount" },
            ShankFieldSpec { name: "minimumAmountOut", ty: "u64", default_zero_bytes: 0, docs: "Minimum net output token amount" },
        ],
        docs: "Exact-input constant-product swap with Token-2022 transfer-tax measurement",
    },
    ShankInstructionSpec {
        name: "swapBaseOut",
        discriminant: IX_SWAP_BASE_OUT,
        payload_len: SwapBaseOutIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "payer", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Trader or CpiGuard delegate signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "userInputToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User input token account" },
            ShankAccountMeta { index: 4, name: "userOutputToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User output token account" },
            ShankAccountMeta { index: 5, name: "inputVault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool input token vault" },
            ShankAccountMeta { index: 6, name: "outputVault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool output token vault" },
            ShankAccountMeta { index: 7, name: "inputTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Input token program" },
            ShankAccountMeta { index: 8, name: "outputTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Output token program" },
            ShankAccountMeta { index: 9, name: "inputTokenMint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Input token mint" },
            ShankAccountMeta { index: 10, name: "outputTokenMint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Output token mint" },
            ShankAccountMeta { index: 11, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 12, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "hasReferral", ty: "u8", default_zero_bytes: 0, docs: "1 if optional referral token account follows fixed accounts" },
            ShankFieldSpec { name: "hookInAccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for input mint" },
            ShankFieldSpec { name: "hookOutAccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for output mint" },
            ShankFieldSpec { name: "padding", ty: "[u8; 4]", default_zero_bytes: 4, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "maximumAmountIn", ty: "u64", default_zero_bytes: 0, docs: "Maximum gross input token amount" },
            ShankFieldSpec { name: "amountOut", ty: "u64", default_zero_bytes: 0, docs: "Desired net output token amount" },
        ],
        docs: "Exact-output constant-product swap solving inverse Token-2022 transfer fees",
    },
    ShankInstructionSpec {
        name: "zapIn",
        discriminant: IX_ZAP_IN,
        payload_len: ZapInIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "user", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Zap depositor signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "lpMint", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool LP mint" },
            ShankAccountMeta { index: 4, name: "userToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User input token account" },
            ShankAccountMeta { index: 5, name: "userLpToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User LP destination account" },
            ShankAccountMeta { index: 6, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault" },
            ShankAccountMeta { index: 7, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault" },
            ShankAccountMeta { index: 8, name: "tokenMint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Supplied token mint" },
            ShankAccountMeta { index: 9, name: "tokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Supplied token program" },
            ShankAccountMeta { index: 10, name: "lpTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Legacy SPL Token program" },
            ShankAccountMeta { index: 11, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 12, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "inputSide", ty: "u8", default_zero_bytes: 0, docs: "0 = Token0, 1 = Token1" },
            ShankFieldSpec { name: "padding", ty: "[u8; 6]", default_zero_bytes: 6, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "amountIn", ty: "u64", default_zero_bytes: 0, docs: "Gross single-sided token input" },
            ShankFieldSpec { name: "minimumLpOut", ty: "u64", default_zero_bytes: 0, docs: "Minimum LP tokens minted" },
        ],
        docs: "Single-transfer native atomic Zap-In using closed-form s* solver",
    },
    ShankInstructionSpec {
        name: "zapOut",
        discriminant: IX_ZAP_OUT,
        payload_len: ZapOutIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "user", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Zap withdrawer signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "lpMint", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool LP mint" },
            ShankAccountMeta { index: 4, name: "userToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User output token destination account" },
            ShankAccountMeta { index: 5, name: "userLpToken", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "User LP source account" },
            ShankAccountMeta { index: 6, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault" },
            ShankAccountMeta { index: 7, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault" },
            ShankAccountMeta { index: 8, name: "tokenMint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Desired output token mint" },
            ShankAccountMeta { index: 9, name: "tokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Desired output token program" },
            ShankAccountMeta { index: 10, name: "lpTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Legacy SPL Token program" },
            ShankAccountMeta { index: 11, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 12, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "outputSide", ty: "u8", default_zero_bytes: 0, docs: "0 = Token0, 1 = Token1" },
            ShankFieldSpec { name: "padding", ty: "[u8; 6]", default_zero_bytes: 6, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "lpTokenAmount", ty: "u64", default_zero_bytes: 0, docs: "LP shares to burn" },
            ShankFieldSpec { name: "minimumAmountOut", ty: "u64", default_zero_bytes: 0, docs: "Minimum net output token received" },
        ],
        docs: "Single-transfer native atomic Zap-Out",
    },
    ShankInstructionSpec {
        name: "claimLockedFee",
        discriminant: IX_CLAIM_LOCKED_FEE,
        payload_len: amm_abi::ClaimLockedFeeIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "feeKeyHolder", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Fee Key NFT holder signer" },
            ShankAccountMeta { index: 1, name: "feeKeyTokenAccount", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Holder Fee Key NFT token account" },
            ShankAccountMeta { index: 2, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 3, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 4, name: "lpEscrow", is_mut: true, is_signer: true, is_optional_signer: false, is_optional: false, desc: "LpEscrowState PDA signer (via lp-escrow CPI)" },
            ShankAccountMeta { index: 5, name: "escrowLpVault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Escrow LP vault account" },
            ShankAccountMeta { index: 6, name: "lpMint", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool LP mint" },
            ShankAccountMeta { index: 7, name: "recipientToken0", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Recipient token_0 account" },
            ShankAccountMeta { index: 8, name: "recipientToken1", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Recipient token_1 account" },
            ShankAccountMeta { index: 9, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault" },
            ShankAccountMeta { index: 10, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault" },
            ShankAccountMeta { index: 11, name: "token0Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 mint" },
            ShankAccountMeta { index: 12, name: "token1Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 mint" },
            ShankAccountMeta { index: 13, name: "token0Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 program" },
            ShankAccountMeta { index: 14, name: "token1Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 program" },
            ShankAccountMeta { index: 15, name: "lpTokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Legacy SPL Token program" },
            ShankAccountMeta { index: 16, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 17, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "hook0AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_0" },
            ShankFieldSpec { name: "hook1AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_1" },
            ShankFieldSpec { name: "padding", ty: "[u8; 5]", default_zero_bytes: 5, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "maxLpFeeShares", ty: "u64", default_zero_bytes: 0, docs: "Maximum excess LP fee shares to burn/claim" },
        ],
        docs: "Pool-side CPI handler settling ClaimLockedFee from lp-escrow",
    },
    ShankInstructionSpec {
        name: "collectExcessLamports",
        discriminant: IX_COLLECT_EXCESS_LAMPORTS,
        payload_len: CollectExcessLamportsIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "opsAuthority", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "AmmConfig ops_authority signer" },
            ShankAccountMeta { index: 1, name: "ammConfig", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "AmmConfig PDA" },
            ShankAccountMeta { index: 2, name: "recipient", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "amm_config.fund_fee_recipient treasury account" },
            ShankAccountMeta { index: 3, name: "poolState", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Associated PoolState account" },
            ShankAccountMeta { index: 4, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 5, name: "targetAccount", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Target PoolState, AmmConfig, or Token Vault" },
            ShankAccountMeta { index: 6, name: "tokenProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token program for Shape 1/2" },
            ShankAccountMeta { index: 7, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 8, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "accountShape", ty: "u8", default_zero_bytes: 0, docs: "0 = ProgramState, 1 = TokenVaultWithdrawExcess, 2 = WsolSyncUnwrap" },
            ShankFieldSpec { name: "padding", ty: "[u8; 6]", default_zero_bytes: 6, docs: "Explicit zero alignment padding" },
        ],
        docs: "SIMD-0437 dynamic Rent excess lamports sweep across Shapes 0, 1, and 2",
    },
    ShankInstructionSpec {
        name: "updatePoolStatus",
        discriminant: IX_UPDATE_POOL_STATUS,
        payload_len: UpdatePoolStatusIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "authority", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Ops, emergency pause, or upgrade authority signer" },
            ShankAccountMeta { index: 1, name: "ammConfig", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "AmmConfig PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 4, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "newStatus", ty: "u8", default_zero_bytes: 0, docs: "New PoolState.status bitmask (0x00..=0x0F)" },
            ShankFieldSpec { name: "padding", ty: "[u8; 6]", default_zero_bytes: 6, docs: "Explicit zero alignment padding" },
        ],
        docs: "Update PoolState status circuit-breaker bitmask",
    },
    ShankInstructionSpec {
        name: "initializeAmmConfig",
        discriminant: IX_INITIALIZE_AMM_CONFIG,
        payload_len: InitializeAmmConfigIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "authority", is_mut: true, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Upgrade authority or root ops_authority signer" },
            ShankAccountMeta { index: 1, name: "ammConfig", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "New AmmConfig PDA" },
            ShankAccountMeta { index: 2, name: "protocolFeeRecipient", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Protocol fee treasury owner" },
            ShankAccountMeta { index: 3, name: "fundFeeRecipient", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Fund fee & rent sweep treasury owner" },
            ShankAccountMeta { index: 4, name: "emergencyPauseAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Emergency guardian authority" },
            ShankAccountMeta { index: 5, name: "systemProgram", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Solana System Program" },
            ShankAccountMeta { index: 6, name: "governanceProof", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "ProgramData PDA or root AmmConfig[0] PDA" },
            ShankAccountMeta { index: 7, name: "opsAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Operations multisig address" },
            ShankAccountMeta { index: 8, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 9, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "disableCreatePool", ty: "u8", default_zero_bytes: 0, docs: "0 = enabled, 1 = disabled" },
            ShankFieldSpec { name: "index", ty: "u16", default_zero_bytes: 0, docs: "Fee-tier config PDA index" },
            ShankFieldSpec { name: "tradeFeeRate", ty: "u32", default_zero_bytes: 0, docs: "Base swap fee rate in ppm" },
            ShankFieldSpec { name: "protocolFeeRate", ty: "u32", default_zero_bytes: 0, docs: "Protocol share of trade fee in ppm" },
            ShankFieldSpec { name: "fundFeeRate", ty: "u32", default_zero_bytes: 0, docs: "Fund share of trade fee in ppm" },
            ShankFieldSpec { name: "defaultCreatorFeeRate", ty: "u32", default_zero_bytes: 0, docs: "Max allowed creator fee rate in ppm" },
            ShankFieldSpec { name: "referralCarveoutRate", ty: "u32", default_zero_bytes: 0, docs: "Referral carveout from protocol fee in ppm" },
            ShankFieldSpec { name: "curveSupportMask", ty: "u32", default_zero_bytes: 0, docs: "Allowed curve bitmask" },
            ShankFieldSpec { name: "padding", ty: "[u8; 4]", default_zero_bytes: 4, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "createPoolFeeLamports", ty: "u64", default_zero_bytes: 0, docs: "Upfront pool creation fee (0 in Phase 1)" },
        ],
        docs: "Governance-bound AmmConfig tier creation",
    },
    ShankInstructionSpec {
        name: "collectProtocolAndFundFees",
        discriminant: IX_COLLECT_PROTOCOL_AND_FUND_FEES,
        payload_len: CollectProtocolAndFundFeesIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "opsAuthority", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "AmmConfig ops_authority signer" },
            ShankAccountMeta { index: 1, name: "ammConfig", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "AmmConfig PDA" },
            ShankAccountMeta { index: 2, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 3, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 4, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault" },
            ShankAccountMeta { index: 5, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault" },
            ShankAccountMeta { index: 6, name: "protocolRecipientToken0", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Protocol recipient canonical token_0 ATA" },
            ShankAccountMeta { index: 7, name: "protocolRecipientToken1", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Protocol recipient canonical token_1 ATA" },
            ShankAccountMeta { index: 8, name: "fundRecipientToken0", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Fund recipient canonical token_0 ATA" },
            ShankAccountMeta { index: 9, name: "fundRecipientToken1", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Fund recipient canonical token_1 ATA" },
            ShankAccountMeta { index: 10, name: "token0Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 mint" },
            ShankAccountMeta { index: 11, name: "token1Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 mint" },
            ShankAccountMeta { index: 12, name: "token0Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 program" },
            ShankAccountMeta { index: 13, name: "token1Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 program" },
            ShankAccountMeta { index: 14, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 15, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "claimTarget", ty: "u8", default_zero_bytes: 0, docs: "0 = Both, 1 = ProtocolOnly, 2 = FundOnly" },
            ShankFieldSpec { name: "hook0AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_0" },
            ShankFieldSpec { name: "hook1AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_1" },
            ShankFieldSpec { name: "padding", ty: "[u8; 4]", default_zero_bytes: 4, docs: "Explicit zero alignment padding" },
            ShankFieldSpec { name: "maxAmount0", ty: "u64", default_zero_bytes: 0, docs: "Max token_0 fee amount to harvest" },
            ShankFieldSpec { name: "maxAmount1", ty: "u64", default_zero_bytes: 0, docs: "Max token_1 fee amount to harvest" },
        ],
        docs: "Harvest accrued protocol and fund fees to canonical treasury ATAs",
    },
    ShankInstructionSpec {
        name: "collectCreatorFeePermissionless",
        discriminant: IX_COLLECT_CREATOR_FEE_PERMISSIONLESS,
        payload_len: CollectCreatorFeePermissionlessIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "crank", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Permissionless crank signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "PoolState account" },
            ShankAccountMeta { index: 3, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_0 vault" },
            ShankAccountMeta { index: 4, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool token_1 vault" },
            ShankAccountMeta { index: 5, name: "creatorToken0", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool creator canonical token_0 ATA" },
            ShankAccountMeta { index: 6, name: "creatorToken1", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool creator canonical token_1 ATA" },
            ShankAccountMeta { index: 7, name: "token0Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 mint" },
            ShankAccountMeta { index: 8, name: "token1Mint", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 mint" },
            ShankAccountMeta { index: 9, name: "token0Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 program" },
            ShankAccountMeta { index: 10, name: "token1Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 program" },
            ShankAccountMeta { index: 11, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 12, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "hook0AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_0" },
            ShankFieldSpec { name: "hook1AccountsLen", ty: "u8", default_zero_bytes: 0, docs: "Trailing TransferHook extra accounts for token_1" },
            ShankFieldSpec { name: "padding", ty: "[u8; 5]", default_zero_bytes: 5, docs: "Explicit zero alignment padding" },
        ],
        docs: "Permissionlessly crank accrued creator fees to pool_creator canonical ATAs",
    },
    ShankInstructionSpec {
        name: "cleanupUnactivatedPool",
        discriminant: IX_CLEANUP_UNACTIVATED_POOL,
        payload_len: CleanupUnactivatedPoolIx::LEN,
        accounts: &[
            ShankAccountMeta { index: 0, name: "caller", is_mut: false, is_signer: true, is_optional_signer: false, is_optional: false, desc: "Caller signer" },
            ShankAccountMeta { index: 1, name: "poolAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Pool authority PDA" },
            ShankAccountMeta { index: 2, name: "poolState", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Unactivated PoolState account" },
            ShankAccountMeta { index: 3, name: "poolCreatorRecipient", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "pool_state.pool_creator lamport recipient" },
            ShankAccountMeta { index: 4, name: "token0Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Empty token_0 vault" },
            ShankAccountMeta { index: 5, name: "token1Vault", is_mut: true, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Empty token_1 vault" },
            ShankAccountMeta { index: 6, name: "token0Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_0 program" },
            ShankAccountMeta { index: 7, name: "token1Program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Token_1 program" },
            ShankAccountMeta { index: 8, name: "eventAuthority", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "Self-CPI event authority PDA" },
            ShankAccountMeta { index: 9, name: "program", is_mut: false, is_signer: false, is_optional_signer: false, is_optional: false, desc: "universal-amm program ID" },
        ],
        args: &[
            ShankFieldSpec { name: "padding", ty: "[u8; 7]", default_zero_bytes: 7, docs: "Explicit zero alignment padding" },
        ],
        docs: "Close an unactivated zero-liquidity pool and return rent to pool_creator",
    },
];

pub const ACCOUNT_SPECS: &[ShankAccountSpec] = &[
    ShankAccountSpec {
        name: "PoolState",
        discriminator: PoolState::DISCRIMINATOR,
        size: PoolState::LEN,
        fields: &[
            ShankFieldSpec {
                name: "discriminator",
                ty: "[u8; 8]",
                default_zero_bytes: 0,
                docs: "sha256('account:PoolState')[0..8]",
            },
            ShankFieldSpec {
                name: "ammConfig",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "AmmConfig PDA",
            },
            ShankFieldSpec {
                name: "poolCreator",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Pool creator",
            },
            ShankFieldSpec {
                name: "token0Mint",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Canonical token_0 mint",
            },
            ShankFieldSpec {
                name: "token1Mint",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Canonical token_1 mint",
            },
            ShankFieldSpec {
                name: "token0Vault",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Token_0 vault PDA",
            },
            ShankFieldSpec {
                name: "token1Vault",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Token_1 vault PDA",
            },
            ShankFieldSpec {
                name: "lpMint",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Pool LP mint PDA",
            },
            ShankFieldSpec {
                name: "token0Program",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Token_0 program",
            },
            ShankFieldSpec {
                name: "token1Program",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Token_1 program",
            },
            ShankFieldSpec {
                name: "status",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Operational status bitmask",
            },
            ShankFieldSpec {
                name: "curveType",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Curve type (0 = CPMM)",
            },
            ShankFieldSpec {
                name: "addressingMode",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Addressing mode",
            },
            ShankFieldSpec {
                name: "poolBump",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Pool PDA bump",
            },
            ShankFieldSpec {
                name: "authorityBump",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Pool authority PDA bump",
            },
            ShankFieldSpec {
                name: "mint0Decimals",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Token_0 decimals",
            },
            ShankFieldSpec {
                name: "mint1Decimals",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Token_1 decimals",
            },
            ShankFieldSpec {
                name: "lpDecimals",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "LP decimals (9)",
            },
            ShankFieldSpec {
                name: "tokenProgramFlags",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Token-2022 / fee / hook / badge bitmask",
            },
            ShankFieldSpec {
                name: "feeMode",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Fee schedule mode",
            },
            ShankFieldSpec {
                name: "feeCollectionMode",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Fee collection mode",
            },
            ShankFieldSpec {
                name: "hasTwap",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "1 if TwapExtension follows at offset 512",
            },
            ShankFieldSpec {
                name: "reentrancyLock",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "CPI reentrancy guard",
            },
            ShankFieldSpec {
                name: "version",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Layout schema version (1)",
            },
            ShankFieldSpec {
                name: "poolNonce",
                ty: "u16",
                default_zero_bytes: 0,
                docs: "Canonical pool nonce",
            },
            ShankFieldSpec {
                name: "tradeFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Trade fee rate in ppm",
            },
            ShankFieldSpec {
                name: "protocolFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Protocol fee share in ppm",
            },
            ShankFieldSpec {
                name: "fundFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Fund fee share in ppm",
            },
            ShankFieldSpec {
                name: "creatorFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Creator fee rate in ppm",
            },
            ShankFieldSpec {
                name: "referralCarveoutRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Referral carveout rate in ppm",
            },
            ShankFieldSpec {
                name: "compoundingRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "LP fee compounding rate in ppm",
            },
            ShankFieldSpec {
                name: "lpSupply",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Tracked total LP supply (incl. MINIMUM_LIQUIDITY)",
            },
            ShankFieldSpec {
                name: "vault0Amount",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Tracked gross token_0 vault amount",
            },
            ShankFieldSpec {
                name: "vault1Amount",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Tracked gross token_1 vault amount",
            },
            ShankFieldSpec {
                name: "protocolFeesToken0",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Accrued protocol fees token_0",
            },
            ShankFieldSpec {
                name: "protocolFeesToken1",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Accrued protocol fees token_1",
            },
            ShankFieldSpec {
                name: "fundFeesToken0",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Accrued fund fees token_0",
            },
            ShankFieldSpec {
                name: "fundFeesToken1",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Accrued fund fees token_1",
            },
            ShankFieldSpec {
                name: "creatorFeesToken0",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Accrued creator fees token_0",
            },
            ShankFieldSpec {
                name: "creatorFeesToken1",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Accrued creator fees token_1",
            },
            ShankFieldSpec {
                name: "openTime",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Unix timestamp when trading opens",
            },
            ShankFieldSpec {
                name: "createdAt",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Pool creation unix timestamp",
            },
            ShankFieldSpec {
                name: "lastUpdateSlot",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Last state update slot",
            },
            ShankFieldSpec {
                name: "feeGrowthGlobal0X64",
                ty: "u128",
                default_zero_bytes: 0,
                docs: "Q64.64 global fee growth token_0",
            },
            ShankFieldSpec {
                name: "feeGrowthGlobal1X64",
                ty: "u128",
                default_zero_bytes: 0,
                docs: "Q64.64 global fee growth token_1",
            },
            ShankFieldSpec {
                name: "cumulativeVolume0",
                ty: "u128",
                default_zero_bytes: 0,
                docs: "Lifetime gross volume token_0",
            },
            ShankFieldSpec {
                name: "cumulativeVolume1",
                ty: "u128",
                default_zero_bytes: 0,
                docs: "Lifetime gross volume token_1",
            },
            ShankFieldSpec {
                name: "reserved",
                ty: "[u64; 2]",
                default_zero_bytes: 0,
                docs: "Reserved future fields",
            },
        ],
        docs: "512-byte zero-copy lean PoolState account",
    },
    ShankAccountSpec {
        name: "AmmConfig",
        discriminator: AmmConfig::DISCRIMINATOR,
        size: AmmConfig::LEN,
        fields: &[
            ShankFieldSpec {
                name: "discriminator",
                ty: "[u8; 8]",
                default_zero_bytes: 0,
                docs: "sha256('account:AmmConfig')[0..8]",
            },
            ShankFieldSpec {
                name: "index",
                ty: "u16",
                default_zero_bytes: 0,
                docs: "Config tier index",
            },
            ShankFieldSpec {
                name: "bump",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Config PDA bump",
            },
            ShankFieldSpec {
                name: "disableCreatePool",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Pool creation disable flag",
            },
            ShankFieldSpec {
                name: "versionAndFlags",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Low byte = version (1), upper 24b = flags",
            },
            ShankFieldSpec {
                name: "tradeFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Default trade fee rate in ppm",
            },
            ShankFieldSpec {
                name: "protocolFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Protocol fee share in ppm",
            },
            ShankFieldSpec {
                name: "fundFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Fund fee share in ppm",
            },
            ShankFieldSpec {
                name: "defaultCreatorFeeRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Max creator fee rate in ppm",
            },
            ShankFieldSpec {
                name: "referralCarveoutRate",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Referral carveout rate in ppm",
            },
            ShankFieldSpec {
                name: "curveSupportMask",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Supported curve bitmask",
            },
            ShankFieldSpec {
                name: "createPoolFeeLamports",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Upfront create pool fee",
            },
            ShankFieldSpec {
                name: "opsAuthority",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Operations & Treasury multisig",
            },
            ShankFieldSpec {
                name: "protocolFeeRecipient",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Protocol fee recipient owner",
            },
            ShankFieldSpec {
                name: "fundFeeRecipient",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Fund fee & rent sweep recipient owner",
            },
            ShankFieldSpec {
                name: "emergencyPauseAuthority",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Emergency guardian authority",
            },
            ShankFieldSpec {
                name: "reserved",
                ty: "[u64; 10]",
                default_zero_bytes: 0,
                docs: "Reserved future fields",
            },
        ],
        docs: "256-byte zero-copy AmmConfig fee-tier governance PDA",
    },
    ShankAccountSpec {
        name: "SupportMintBadge",
        discriminator: SupportMintBadge::DISCRIMINATOR,
        size: SupportMintBadge::LEN,
        fields: &[
            ShankFieldSpec {
                name: "discriminator",
                ty: "[u8; 8]",
                default_zero_bytes: 0,
                docs: "sha256('account:SupportMintBadge')[0..8]",
            },
            ShankFieldSpec {
                name: "mint",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Approved Token-2022 mint",
            },
            ShankFieldSpec {
                name: "approvedBy",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Approving ops authority",
            },
            ShankFieldSpec {
                name: "bump",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Badge PDA bump",
            },
            ShankFieldSpec {
                name: "status",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "1 = Active, 2 = Revoked",
            },
            ShankFieldSpec {
                name: "riskTier",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "1 = RegulatedTrusted, 2 = HighIssuerPowerWarning",
            },
            ShankFieldSpec {
                name: "version",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Schema version (1)",
            },
            ShankFieldSpec {
                name: "approvedExtensionsMask",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Approved Tier-2B extension bitmask",
            },
            ShankFieldSpec {
                name: "approvedAt",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Approval timestamp",
            },
            ShankFieldSpec {
                name: "updatedAt",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Last update timestamp",
            },
            ShankFieldSpec {
                name: "reserved",
                ty: "[u64; 4]",
                default_zero_bytes: 0,
                docs: "Reserved future fields",
            },
        ],
        docs: "128-byte Tier-2B regulated Token-2022 mint approval badge PDA",
    },
    ShankAccountSpec {
        name: "VerifiedHookRegistryEntry",
        discriminator: VerifiedHookRegistryEntry::DISCRIMINATOR,
        size: VerifiedHookRegistryEntry::LEN,
        fields: &[
            ShankFieldSpec {
                name: "discriminator",
                ty: "[u8; 8]",
                default_zero_bytes: 0,
                docs: "sha256('account:VerifiedHookRegistryEntry')[0..8]",
            },
            ShankFieldSpec {
                name: "hookProgramId",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Verified TransferHook program ID",
            },
            ShankFieldSpec {
                name: "approvedBy",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Approving ops authority",
            },
            ShankFieldSpec {
                name: "bump",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Registry PDA bump",
            },
            ShankFieldSpec {
                name: "status",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "1 = Verified, 2 = Suspended",
            },
            ShankFieldSpec {
                name: "allowDefaultRouting",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "0 = SandboxedOptInOnly, 1 = EligibleForDefault",
            },
            ShankFieldSpec {
                name: "version",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Schema version (1)",
            },
            ShankFieldSpec {
                name: "maxHookCuBudget",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Max allowed hook CU budget",
            },
            ShankFieldSpec {
                name: "maxExtraAccounts",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Max extra accounts",
            },
            ShankFieldSpec {
                name: "flags",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Registry flags",
            },
            ShankFieldSpec {
                name: "approvedAt",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Approval timestamp",
            },
            ShankFieldSpec {
                name: "updatedAt",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Last update timestamp",
            },
            ShankFieldSpec {
                name: "reserved",
                ty: "[u64; 3]",
                default_zero_bytes: 0,
                docs: "Reserved future fields",
            },
        ],
        docs: "128-byte Tier-2A verified TransferHook registry entry PDA",
    },
];

pub const TYPE_SPECS: &[ShankTypeSpec] = &[
    ShankTypeSpec {
        name: "TwapObservation",
        discriminator: None,
        size: core::mem::size_of::<TwapObservation>(),
        fields: &[
            ShankFieldSpec {
                name: "blockTimestamp",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Checkpoint timestamp",
            },
            ShankFieldSpec {
                name: "slot",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Checkpoint slot",
            },
            ShankFieldSpec {
                name: "tickCumulative",
                ty: "i128",
                default_zero_bytes: 0,
                docs: "Cumulative log-price tick",
            },
        ],
        docs: "32-byte TWAP observation checkpoint",
    },
    ShankTypeSpec {
        name: "TwapExtension",
        discriminator: None,
        size: TwapExtension::LEN,
        fields: &[
            ShankFieldSpec {
                name: "observationIndex",
                ty: "u16",
                default_zero_bytes: 0,
                docs: "Ring buffer write cursor",
            },
            ShankFieldSpec {
                name: "observationCardinality",
                ty: "u16",
                default_zero_bytes: 0,
                docs: "Populated observation count",
            },
            ShankFieldSpec {
                name: "maxTickDeltaPerSlot",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Max tick movement per slot",
            },
            ShankFieldSpec {
                name: "minObservationIntervalSec",
                ty: "u32",
                default_zero_bytes: 0,
                docs: "Minimum seconds between checkpoints",
            },
            ShankFieldSpec {
                name: "lastTruncatedTick",
                ty: "i32",
                default_zero_bytes: 0,
                docs: "Last clamped log-price tick",
            },
            ShankFieldSpec {
                name: "lastObservationTimestamp",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Last observation timestamp",
            },
            ShankFieldSpec {
                name: "lastObservationSlot",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Last observation slot",
            },
            ShankFieldSpec {
                name: "lastSqrtPriceX64",
                ty: "u128",
                default_zero_bytes: 0,
                docs: "Last Q64.64 sqrt price",
            },
            ShankFieldSpec {
                name: "cumulativeTickAccumulator",
                ty: "i128",
                default_zero_bytes: 0,
                docs: "Running cumulative tick",
            },
            ShankFieldSpec {
                name: "cumulativeLiquidityX64",
                ty: "u128",
                default_zero_bytes: 0,
                docs: "Cumulative liquidity",
            },
            ShankFieldSpec {
                name: "twapReserved",
                ty: "[u64; 6]",
                default_zero_bytes: 0,
                docs: "Reserved header bytes",
            },
            ShankFieldSpec {
                name: "observations",
                ty: "[TwapObservation; 16]",
                default_zero_bytes: 0,
                docs: "16-slot ring buffer",
            },
        ],
        docs: "640-byte inline 16-slot TWAP trailer",
    },
];

/// Returns all 53 canonical `ProtocolError` specs from `crates/amm-abi`.
pub fn error_specs() -> [ShankErrorSpec; ProtocolError::COUNT] {
    let mut out = [ShankErrorSpec {
        code: 0,
        name: "",
        msg: "",
    }; ProtocolError::COUNT];
    let mut i = 0;
    while i < ProtocolError::COUNT {
        let err = ProtocolError::ALL[i];
        out[i] = ShankErrorSpec {
            code: err.code(),
            name: err.name(),
            msg: err.name(),
        };
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shank_idl_specs_cover_all_universal_amm_instructions_and_errors() {
        assert_eq!(INSTRUCTION_SPECS.len(), 14);
        assert_eq!(ACCOUNT_SPECS.len(), 4);
        assert_eq!(TYPE_SPECS.len(), 2);
        let errs = error_specs();
        assert_eq!(errs.len(), 53);
        assert_eq!(errs[0].code, 6000);
        assert_eq!(errs[52].code, 6077);
    }
}
