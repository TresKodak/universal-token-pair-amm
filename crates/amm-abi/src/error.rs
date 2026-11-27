//! Canonical numeric error code registry (`6000..=6077`, 53 variants) and zero-copy
//! ABI decoding diagnostics (`AbiError`), matching `TOKEN_2022_MATRIX.md` §5 and `SPEC.md`.

use core::fmt;

/// Canonical `#[repr(u32)]` custom error registry shared across `universal-amm`, `lp-escrow`,
/// `amm-math`, Shank IDL, `jupiter-amm`, `services/indexer`, and `@solana/kit` SDKs.
///
/// Every variant maps 1-to-1 to `ProgramError::Custom(code as u32)` on-chain.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolError {
    // ── State & Initialization (6000..=6009) ────────────────────────────────
    /// `6000` (`0x1770`): Unknown instruction tag or malformed payload length.
    InvalidInstructionDiscriminant = 6000,
    /// `6001` (`0x1771`): Account `data[0..8]` does not match expected `sha256("account:<Name>")[0..8]`.
    InvalidAccountDiscriminator = 6001,
    /// `6002` (`0x1772`): Account owner does not match expected program ID.
    InvalidAccountOwner = 6002,
    /// `6003` (`0x1773`): Derived PDA address or bump does not match supplied account.
    InvalidPdaDerivation = 6003,
    /// `6004` (`0x1774`): `token_0_mint == token_1_mint`.
    IdenticalTokenMints = 6004,
    /// `6005` (`0x1775`): `token_0_mint > token_1_mint` (violates canonical raw byte-order sorting).
    NonCanonicalMintOrder = 6005,
    /// `6006` (`0x1776`): `open_time > Clock::unix_timestamp + 2_592_000` (> 30 days).
    OpenTimeTooFarInFuture = 6006,
    /// `6007` (`0x1777`): `Clock::unix_timestamp < pool.open_time`.
    PoolNotYetOpen = 6007,
    /// `6008` (`0x1778`): `addressing_mode == 1` (`RandomKeypair`) without `pool_state.is_signer() == true`.
    MissingPoolKeypairSignature = 6008,
    /// `6009` (`0x1779`): `emit_cpi!` entrypoint called without `event_authority` PDA signature.
    UnauthorizedEventEmission = 6009,

    // ── Governance & Pool Status (6010..=6018) ──────────────────────────────
    /// `6010` (`0x177a`): Signer does not match required `ops_authority`, `emergency_pause_authority`, or beneficiary.
    UnauthorizedAuthority = 6010,
    /// `6011` (`0x177b`): `amm_config.disable_create_pool != 0` or unsupported `curve_type`.
    PoolCreationDisabledOnConfig = 6011,
    /// `6012` (`0x177c`): Reserved status bits set (`status & 0xF0 != 0`) or Ops attempted `STATUS_DISABLE_WITHDRAW` (`0x02`).
    InvalidPoolStatusBits = 6012,
    /// `6013` (`0x177d`): `status` blocks deposits (`(status & 0x09) != 0`).
    PoolDepositsDisabled = 6013,
    /// `6014` (`0x177e`): `status` blocks withdrawals (`(status & 0x02) != 0 && (status & 0x08) == 0`).
    PoolWithdrawalsDisabled = 6014,
    /// `6015` (`0x177f`): `status` blocks swaps (`(status & 0x0C) != 0`).
    PoolSwapsDisabled = 6015,
    /// `6016` (`0x1780`): `STATUS_EMERGENCY_WITHDRAW_ONLY` (`0x08`) active; only sovereign exits permitted.
    PoolEmergencyModeActive = 6016,
    /// `6017` (`0x1781`): Fee rate exceeds protocol bounds (`trade_fee_rate > 40_000`, `creator_fee_rate > default`, etc.).
    InvalidFeeRateConfiguration = 6017,
    /// `6018` (`0x1782`): `CleanupUnactivatedPool` called on pool with non-zero liquidity, vault balance, or unexpired grace period.
    PoolNotEmptyForCleanup = 6018,

    // ── Math & Curve Accounting (6020..=6029) ───────────────────────────────
    /// `6020` (`0x1784`): Initial `floor(sqrt(a_0 * a_1)) < 100` or `<= MINIMUM_LIQUIDITY` (`1_000`).
    InitLpAmountTooLess = 6020,
    /// `6021` (`0x1785`): Input, output, or LP share amount equals `0` after fees/rounding.
    ZeroAmount = 6021,
    /// `6022` (`0x1786`): Checked `u64`/`u128`/`u256` addition, multiplication, or cast overflowed.
    MathOverflow = 6022,
    /// `6023` (`0x1787`): Zero denominator in `mul_div_floor`, `mul_div_ceil`, or empty reserve.
    DivisionByZero = 6023,
    /// `6024` (`0x1788`): `checked_sub` underflow on `vault_balance - protocol_fees - fund_fees - creator_fees` or LP supply.
    FeeAccountingUnderflow = 6024,
    /// `6025` (`0x1789`): Requested `SwapBaseOut` or `Withdraw` exceeds effective pool reserve.
    InsufficientReserves = 6025,
    /// `6026` (`0x178a`): Actual `net_out < minimum_amount_out` or `gross_in > maximum_amount_in`.
    SlippageExceeded = 6026,
    /// `6027` (`0x178b`): Post-swap `k_after < k_before` or post-instruction reserve invariant failed.
    InvariantViolation = 6027,
    /// `6028` (`0x178c`): Raw `token_vault.amount < pool.vault_{0,1}_amount` (e.g., external `PermanentDelegate` sweep detected).
    VaultSolvencyViolation = 6028,
    /// `6029` (`0x178d`): Inverse or forward `TransferFeeConfig` arithmetic exceeded `u64::MAX`.
    TransferFeeCalculationOverflow = 6029,

    // ── Token-2022 Compatibility Firewall (6040..=6055) ─────────────────────
    /// `6040` (`0x1798`): Tier-3 hard block: mint carries `NonTransferable` (`ext = 9`).
    MintNonTransferable = 6040,
    /// `6041` (`0x1799`): Tier-3 hard block: mint carries confidential transfer/mint-burn extension (`ext = 4, 16, 24`).
    MintConfidentialUnsupported = 6041,
    /// `6042` (`0x179a`): Tier-3 hard block: mint or vault owner is neither `spl_token::ID` nor `spl_token_2022::ID`.
    InvalidTokenProgram = 6042,
    /// `6043` (`0x179b`): Tier-2 block: active/updatable `TransferHook` lacks active `VerifiedHookRegistryEntry` or sandbox opt-in.
    UnapprovedTransferHook = 6043,
    /// `6044` (`0x179c`): Tier-2B mint missing `SupportMintBadge` PDA.
    MissingSupportMintBadge = 6044,
    /// `6045` (`0x179d`): `SupportMintBadge.status != 1` or extension bit not covered in `approved_extensions_mask`.
    RevokedSupportMintBadge = 6045,
    /// `6046` (`0x179e`): `DefaultAccountState::Frozen` mint lacks freeze authority or pool vault is not thawed (`Initialized`).
    VaultFrozenOrUnthawed = 6046,
    /// `6047` (`0x179f`): `PausableConfig.paused == true` on mint.
    MintCurrentlyPaused = 6047,
    /// `6048` (`0x17a0`): Both `InterestBearingConfig` (`ext = 10`) and `ScaledUiAmount` (`ext = 25`) present on one mint.
    ConflictingUiMultiplierExtensions = 6048,
    /// `6049` (`0x17a1`): Fail-closed firewall encountered an unrecognized Token-2022 TLV `ExtensionType`.
    UnsupportedMintExtension = 6049,
    /// `6050` (`0x17a2`): Active `TransferHook` mint invoked without required `ExtraAccountMetaList` accounts.
    MissingTransferHookExtraAccounts = 6050,
    /// `6051` (`0x17a3`): Remaining accounts slice lengths or hook program / validate-state PDA order invalid.
    InvalidTransferHookAccountOrder = 6051,
    /// `6052` (`0x17a4`): In-program virtual `ZapIn`/`ZapOut` invoked on a pool with an active `TransferHook`.
    VirtualZapDisabledOnHookPool = 6052,
    /// `6053` (`0x17a5`): `PoolState.reentrancy_lock == 1` on instruction entry (reentrant CPI blocked).
    ReentrancyDetected = 6053,
    /// `6054` (`0x17a6`): Remaining Solana CPI call stack depth insufficient for `TransferHook` execution.
    CpiDepthExceeded = 6054,
    /// `6055` (`0x17a7`): Token-2022 pool or escrow vault lacks `ImmutableOwner` extension (`ext = 7`).
    VaultImmutableOwnerMissing = 6055,

    // ── LP Escrow, Vesting & Rent Sweep (6070..=6077) ───────────────────────
    /// `6070` (`0x17b6`): `UnlockVestedLp` invoked on `LpEscrowState` with `lock_mode == 0` (`Permanent`).
    LockIsPermanent = 6070,
    /// `6071` (`0x17b7`): `Clock::unix_timestamp < lp_escrow.cliff_timestamp` or zero newly vested LP shares.
    VestingCliffNotReached = 6071,
    /// `6072` (`0x17b8`): `cliff_timestamp < start_timestamp`, `end_timestamp < cliff_timestamp`, or missing `vesting_beneficiary`.
    InvalidVestingSchedule = 6072,
    /// `6073` (`0x17b9`): Caller does not hold `amount == 1` of `lp_escrow.fee_key_mint`.
    InvalidFeeKeyNftHolder = 6073,
    /// `6074` (`0x17ba`): Permanent lock attempted on a non-full-range Bounded/CLMM position.
    TightRangePermanentLockForbidden = 6074,
    /// `6075` (`0x17bb`): Accrued locked LP swap fees round to `0` at current reserve checkpoint.
    ZeroClaimableLockedFees = 6075,
    /// `6076` (`0x17bc`): `CollectExcessLamports` Shape `1` (`WithdrawExcessLamports`) called on native `wSOL` vault instead of Shape `2`.
    NativeVaultRequiresSyncUnwrap = 6076,
    /// `6077` (`0x17bd`): Swept account post-instruction lamports fell below dynamic `Rent::get()?.minimum_balance(data_len)`.
    PostSweepRentInvariantFailed = 6077,
}

impl ProtocolError {
    /// Total number of normative `ProtocolError` variants in Phase 1 (`53`).
    pub const COUNT: usize = 53;

    /// Complete ordered table of all `53` `ProtocolError` variants.
    pub const ALL: [Self; Self::COUNT] = [
        Self::InvalidInstructionDiscriminant,
        Self::InvalidAccountDiscriminator,
        Self::InvalidAccountOwner,
        Self::InvalidPdaDerivation,
        Self::IdenticalTokenMints,
        Self::NonCanonicalMintOrder,
        Self::OpenTimeTooFarInFuture,
        Self::PoolNotYetOpen,
        Self::MissingPoolKeypairSignature,
        Self::UnauthorizedEventEmission,
        Self::UnauthorizedAuthority,
        Self::PoolCreationDisabledOnConfig,
        Self::InvalidPoolStatusBits,
        Self::PoolDepositsDisabled,
        Self::PoolWithdrawalsDisabled,
        Self::PoolSwapsDisabled,
        Self::PoolEmergencyModeActive,
        Self::InvalidFeeRateConfiguration,
        Self::PoolNotEmptyForCleanup,
        Self::InitLpAmountTooLess,
        Self::ZeroAmount,
        Self::MathOverflow,
        Self::DivisionByZero,
        Self::FeeAccountingUnderflow,
        Self::InsufficientReserves,
        Self::SlippageExceeded,
        Self::InvariantViolation,
        Self::VaultSolvencyViolation,
        Self::TransferFeeCalculationOverflow,
        Self::MintNonTransferable,
        Self::MintConfidentialUnsupported,
        Self::InvalidTokenProgram,
        Self::UnapprovedTransferHook,
        Self::MissingSupportMintBadge,
        Self::RevokedSupportMintBadge,
        Self::VaultFrozenOrUnthawed,
        Self::MintCurrentlyPaused,
        Self::ConflictingUiMultiplierExtensions,
        Self::UnsupportedMintExtension,
        Self::MissingTransferHookExtraAccounts,
        Self::InvalidTransferHookAccountOrder,
        Self::VirtualZapDisabledOnHookPool,
        Self::ReentrancyDetected,
        Self::CpiDepthExceeded,
        Self::VaultImmutableOwnerMissing,
        Self::LockIsPermanent,
        Self::VestingCliffNotReached,
        Self::InvalidVestingSchedule,
        Self::InvalidFeeKeyNftHolder,
        Self::TightRangePermanentLockForbidden,
        Self::ZeroClaimableLockedFees,
        Self::NativeVaultRequiresSyncUnwrap,
        Self::PostSweepRentInvariantFailed,
    ];

    /// Returns the numeric `u32` custom program error code (`6000..=6077`).
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Decodes a `u32` custom program error code back into `ProtocolError`, if recognized.
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            6000 => Some(Self::InvalidInstructionDiscriminant),
            6001 => Some(Self::InvalidAccountDiscriminator),
            6002 => Some(Self::InvalidAccountOwner),
            6003 => Some(Self::InvalidPdaDerivation),
            6004 => Some(Self::IdenticalTokenMints),
            6005 => Some(Self::NonCanonicalMintOrder),
            6006 => Some(Self::OpenTimeTooFarInFuture),
            6007 => Some(Self::PoolNotYetOpen),
            6008 => Some(Self::MissingPoolKeypairSignature),
            6009 => Some(Self::UnauthorizedEventEmission),
            6010 => Some(Self::UnauthorizedAuthority),
            6011 => Some(Self::PoolCreationDisabledOnConfig),
            6012 => Some(Self::InvalidPoolStatusBits),
            6013 => Some(Self::PoolDepositsDisabled),
            6014 => Some(Self::PoolWithdrawalsDisabled),
            6015 => Some(Self::PoolSwapsDisabled),
            6016 => Some(Self::PoolEmergencyModeActive),
            6017 => Some(Self::InvalidFeeRateConfiguration),
            6018 => Some(Self::PoolNotEmptyForCleanup),
            6020 => Some(Self::InitLpAmountTooLess),
            6021 => Some(Self::ZeroAmount),
            6022 => Some(Self::MathOverflow),
            6023 => Some(Self::DivisionByZero),
            6024 => Some(Self::FeeAccountingUnderflow),
            6025 => Some(Self::InsufficientReserves),
            6026 => Some(Self::SlippageExceeded),
            6027 => Some(Self::InvariantViolation),
            6028 => Some(Self::VaultSolvencyViolation),
            6029 => Some(Self::TransferFeeCalculationOverflow),
            6040 => Some(Self::MintNonTransferable),
            6041 => Some(Self::MintConfidentialUnsupported),
            6042 => Some(Self::InvalidTokenProgram),
            6043 => Some(Self::UnapprovedTransferHook),
            6044 => Some(Self::MissingSupportMintBadge),
            6045 => Some(Self::RevokedSupportMintBadge),
            6046 => Some(Self::VaultFrozenOrUnthawed),
            6047 => Some(Self::MintCurrentlyPaused),
            6048 => Some(Self::ConflictingUiMultiplierExtensions),
            6049 => Some(Self::UnsupportedMintExtension),
            6050 => Some(Self::MissingTransferHookExtraAccounts),
            6051 => Some(Self::InvalidTransferHookAccountOrder),
            6052 => Some(Self::VirtualZapDisabledOnHookPool),
            6053 => Some(Self::ReentrancyDetected),
            6054 => Some(Self::CpiDepthExceeded),
            6055 => Some(Self::VaultImmutableOwnerMissing),
            6070 => Some(Self::LockIsPermanent),
            6071 => Some(Self::VestingCliffNotReached),
            6072 => Some(Self::InvalidVestingSchedule),
            6073 => Some(Self::InvalidFeeKeyNftHolder),
            6074 => Some(Self::TightRangePermanentLockForbidden),
            6075 => Some(Self::ZeroClaimableLockedFees),
            6076 => Some(Self::NativeVaultRequiresSyncUnwrap),
            6077 => Some(Self::PostSweepRentInvariantFailed),
            _ => None,
        }
    }

    /// Canonical identifier string matching Shank IDL and `TOKEN_2022_MATRIX.md` §5.
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidInstructionDiscriminant => "InvalidInstructionDiscriminant",
            Self::InvalidAccountDiscriminator => "InvalidAccountDiscriminator",
            Self::InvalidAccountOwner => "InvalidAccountOwner",
            Self::InvalidPdaDerivation => "InvalidPdaDerivation",
            Self::IdenticalTokenMints => "IdenticalTokenMints",
            Self::NonCanonicalMintOrder => "NonCanonicalMintOrder",
            Self::OpenTimeTooFarInFuture => "OpenTimeTooFarInFuture",
            Self::PoolNotYetOpen => "PoolNotYetOpen",
            Self::MissingPoolKeypairSignature => "MissingPoolKeypairSignature",
            Self::UnauthorizedEventEmission => "UnauthorizedEventEmission",
            Self::UnauthorizedAuthority => "UnauthorizedAuthority",
            Self::PoolCreationDisabledOnConfig => "PoolCreationDisabledOnConfig",
            Self::InvalidPoolStatusBits => "InvalidPoolStatusBits",
            Self::PoolDepositsDisabled => "PoolDepositsDisabled",
            Self::PoolWithdrawalsDisabled => "PoolWithdrawalsDisabled",
            Self::PoolSwapsDisabled => "PoolSwapsDisabled",
            Self::PoolEmergencyModeActive => "PoolEmergencyModeActive",
            Self::InvalidFeeRateConfiguration => "InvalidFeeRateConfiguration",
            Self::PoolNotEmptyForCleanup => "PoolNotEmptyForCleanup",
            Self::InitLpAmountTooLess => "InitLpAmountTooLess",
            Self::ZeroAmount => "ZeroAmount",
            Self::MathOverflow => "MathOverflow",
            Self::DivisionByZero => "DivisionByZero",
            Self::FeeAccountingUnderflow => "FeeAccountingUnderflow",
            Self::InsufficientReserves => "InsufficientReserves",
            Self::SlippageExceeded => "SlippageExceeded",
            Self::InvariantViolation => "InvariantViolation",
            Self::VaultSolvencyViolation => "VaultSolvencyViolation",
            Self::TransferFeeCalculationOverflow => "TransferFeeCalculationOverflow",
            Self::MintNonTransferable => "MintNonTransferable",
            Self::MintConfidentialUnsupported => "MintConfidentialUnsupported",
            Self::InvalidTokenProgram => "InvalidTokenProgram",
            Self::UnapprovedTransferHook => "UnapprovedTransferHook",
            Self::MissingSupportMintBadge => "MissingSupportMintBadge",
            Self::RevokedSupportMintBadge => "RevokedSupportMintBadge",
            Self::VaultFrozenOrUnthawed => "VaultFrozenOrUnthawed",
            Self::MintCurrentlyPaused => "MintCurrentlyPaused",
            Self::ConflictingUiMultiplierExtensions => "ConflictingUiMultiplierExtensions",
            Self::UnsupportedMintExtension => "UnsupportedMintExtension",
            Self::MissingTransferHookExtraAccounts => "MissingTransferHookExtraAccounts",
            Self::InvalidTransferHookAccountOrder => "InvalidTransferHookAccountOrder",
            Self::VirtualZapDisabledOnHookPool => "VirtualZapDisabledOnHookPool",
            Self::ReentrancyDetected => "ReentrancyDetected",
            Self::CpiDepthExceeded => "CpiDepthExceeded",
            Self::VaultImmutableOwnerMissing => "VaultImmutableOwnerMissing",
            Self::LockIsPermanent => "LockIsPermanent",
            Self::VestingCliffNotReached => "VestingCliffNotReached",
            Self::InvalidVestingSchedule => "InvalidVestingSchedule",
            Self::InvalidFeeKeyNftHolder => "InvalidFeeKeyNftHolder",
            Self::TightRangePermanentLockForbidden => "TightRangePermanentLockForbidden",
            Self::ZeroClaimableLockedFees => "ZeroClaimableLockedFees",
            Self::NativeVaultRequiresSyncUnwrap => "NativeVaultRequiresSyncUnwrap",
            Self::PostSweepRentInvariantFailed => "PostSweepRentInvariantFailed",
        }
    }
}

impl From<ProtocolError> for u32 {
    #[inline]
    fn from(err: ProtocolError) -> Self {
        err.code()
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name(), self.code())
    }
}

/// Zero-copy account casting, version negotiation, instruction decoding, and event wire
/// validation errors.
///
/// Maps deterministically into [`ProtocolError`] for SBF on-chain entrypoints while retaining
/// rich structural details for `crates/jupiter-amm`, `services/indexer`, and SDK decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiError {
    /// Account or payload slice length did not match the expected byte size.
    InvalidLength { expected: usize, actual: usize },
    /// Account buffer pointer is not 8-byte aligned (`ptr as usize % 8 != 0`).
    UnalignedPointer,
    /// Account 8-byte discriminator did not match `sha256("account:<Name>")[0..8]`.
    InvalidAccountDiscriminator,
    /// Uninitialized zero-copy cast attempted on an account with non-zero discriminator bytes.
    AccountAlreadyInitialized,
    /// Account `version` byte is outside the supported reader version range (`[min..=max]`).
    UnsupportedAccountVersion {
        found: u8,
        min_supported: u8,
        max_supported: u8,
    },
    /// `PoolState.has_twap` flag is inconsistent with the account byte length (`512` vs `1,152`)
    /// or holds a value outside `{0, 1}`.
    InvalidTwapFlag { has_twap: u8, data_len: usize },
    /// Unknown instruction opcode byte (`0x00..=0x0F` expected) or truncated buffer.
    InvalidInstructionDiscriminant(u8),
    /// Reserved or padding bytes in an instruction, event, or header were non-zero.
    NonZeroPaddingOrReserved,
    /// Categorical `u8` enum field held a value outside its valid variant range.
    InvalidFieldValue { field: &'static str, value: u8 },
    /// Inner-instruction bytes did not start with `EVENT_IX_TAG_LE` (`0xe445a52e51cb9a1d`).
    InvalidOuterEventTag,
    /// Inner-instruction bytes carried an unrecognized 8-byte event discriminator.
    UnknownEventDiscriminator([u8; 8]),
}

impl AbiError {
    /// Converts `AbiError` into the deterministic on-chain [`ProtocolError`] code.
    #[inline]
    pub const fn to_protocol_error(self) -> ProtocolError {
        match self {
            Self::InvalidLength { .. }
            | Self::InvalidInstructionDiscriminant(_)
            | Self::NonZeroPaddingOrReserved
            | Self::InvalidFieldValue { .. }
            | Self::InvalidOuterEventTag
            | Self::UnknownEventDiscriminator(_) => ProtocolError::InvalidInstructionDiscriminant,
            Self::UnalignedPointer
            | Self::InvalidAccountDiscriminator
            | Self::AccountAlreadyInitialized
            | Self::UnsupportedAccountVersion { .. }
            | Self::InvalidTwapFlag { .. } => ProtocolError::InvalidAccountDiscriminator,
        }
    }
}

impl From<AbiError> for ProtocolError {
    #[inline]
    fn from(err: AbiError) -> Self {
        err.to_protocol_error()
    }
}

impl fmt::Display for AbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid byte length: expected {expected}, got {actual}")
            }
            Self::UnalignedPointer => write!(f, "pointer is not 8-byte aligned"),
            Self::InvalidAccountDiscriminator => write!(f, "invalid 8-byte account discriminator"),
            Self::AccountAlreadyInitialized => {
                write!(f, "account discriminator is already non-zero")
            }
            Self::UnsupportedAccountVersion {
                found,
                min_supported,
                max_supported,
            } => write!(
                f,
                "unsupported account schema version {found} (supported {min_supported}..={max_supported})"
            ),
            Self::InvalidTwapFlag { has_twap, data_len } => write!(
                f,
                "invalid PoolState.has_twap={has_twap} for account length {data_len}"
            ),
            Self::InvalidInstructionDiscriminant(tag) => {
                write!(f, "invalid instruction discriminant 0x{tag:02x}")
            }
            Self::NonZeroPaddingOrReserved => {
                write!(f, "explicit padding or reserved bytes must be zero")
            }
            Self::InvalidFieldValue { field, value } => {
                write!(f, "invalid value {value} for field `{field}`")
            }
            Self::InvalidOuterEventTag => {
                write!(f, "missing emit_cpi! outer tag 0xe445a52e51cb9a1d")
            }
            Self::UnknownEventDiscriminator(disc) => {
                write!(f, "unknown event discriminator {:02x?}", disc)
            }
        }
    }
}
