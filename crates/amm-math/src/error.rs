//! Typed error definitions for `amm-math`.
//!
//! Every arithmetic, reserve, fee, transfer-tax, and curve invariant failure
//! returns an explicit [`MathError`] variant—never panicking or silently
//! saturating accounting seams.

use core::fmt;

/// Canonical error type returned by all `amm-math` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum MathError {
    /// Integer addition, multiplication, shift, or narrowing cast overflowed.
    Overflow = 6000,
    /// Checked integer subtraction underflowed.
    Underflow = 6001,
    /// Division or modulo by zero denominator.
    DivisionByZero = 6002,
    /// Tracked fee buckets exceed raw vault balance (`vault < protocol + fund + creator`).
    ReserveUnderflow = 6003,
    /// Pool reserve or LP supply is zero when positive liquidity is required.
    InsufficientLiquidity = 6004,
    /// Initial deposit geometric mean fails `isqrt(amount_0 * amount_1) >= 100`
    /// or `<= MINIMUM_LIQUIDITY` (`1_000` locked LP shares).
    InitLpAmountTooLess = 6005,
    /// Invalid fee configuration (e.g., total fee rate >= denominator or > max cap,
    /// or Token-2022 transfer fee > `10_000` bps).
    InvalidFeeRate = 6006,
    /// Swap input amount is zero or wholly consumed by minimum fees.
    InsufficientInputAmount = 6007,
    /// Requested output is zero or >= available pool output reserve.
    InsufficientOutputAmount = 6008,
    /// Swap produced zero output tokens after pool-favoring floor rounding.
    ZeroSwapOutput = 6009,
    /// Liquidity deposit would mint zero LP shares after floor rounding.
    ZeroLiquidityMinted = 6010,
    /// Liquidity withdrawal would return zero of both tokens or breach locked minimum liquidity.
    ZeroWithdrawalOutput = 6011,
    /// Post-operation constant-product or LP non-dilution invariant check failed.
    InvariantViolation = 6012,
}

impl MathError {
    /// Returns the distinct `MathError` discriminant (`6000..=6012`).
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Maps fine-grained `MathError` variants to the canonical protocol custom error codes
    /// (`6017`, `6020..=6027`) specified in `docs/TOKEN_2022_MATRIX.md` Section 5.
    #[inline]
    pub const fn canonical_protocol_code(self) -> u32 {
        match self {
            Self::InvalidFeeRate => 6017, // InvalidFeeRateConfiguration
            Self::InitLpAmountTooLess => 6020,
            Self::InsufficientInputAmount
            | Self::ZeroSwapOutput
            | Self::ZeroLiquidityMinted
            | Self::ZeroWithdrawalOutput => 6021, // ZeroAmount
            Self::Overflow => 6022, // MathOverflow
            Self::DivisionByZero => 6023,
            Self::Underflow | Self::ReserveUnderflow => 6024, // FeeAccountingUnderflow
            Self::InsufficientLiquidity | Self::InsufficientOutputAmount => 6025, // InsufficientReserves
            Self::InvariantViolation => 6027,
        }
    }
}

impl fmt::Display for MathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Overflow => "mathematical overflow",
            Self::Underflow => "mathematical underflow",
            Self::DivisionByZero => "division by zero",
            Self::ReserveUnderflow => "tracked fee buckets exceed vault balance",
            Self::InsufficientLiquidity => "insufficient pool liquidity",
            Self::InitLpAmountTooLess => "initial deposit LP amount below minimum threshold",
            Self::InvalidFeeRate => "invalid fee rate configuration",
            Self::InsufficientInputAmount => "insufficient input amount after fees",
            Self::InsufficientOutputAmount => "invalid or excessive requested output amount",
            Self::ZeroSwapOutput => "swap output rounded to zero",
            Self::ZeroLiquidityMinted => "minted LP shares rounded to zero",
            Self::ZeroWithdrawalOutput => "withdrawal payout rounded to zero",
            Self::InvariantViolation => "curve invariant violation",
        };
        f.write_str(msg)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for MathError {}
