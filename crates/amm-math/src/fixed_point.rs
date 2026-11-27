//! Q64.64 and Q64.96 fixed-point conversion and `sqrt_price` helpers.
//!
//! Enforces Blueprint Section 3.2 Invariant 1: all fixed-point conversions divide
//! by the exact power-of-two denominator `Q64 = 1u128 << 64` (or `Q96 = 1 << 96`),
//! NEVER by `u64::MAX` (`FRAC_MASK`), eliminating fractional denominator drift.

use crate::error::MathError;
use crate::uint::{
    isqrt_u256, mul_div_ceil, mul_div_ceil_u256, mul_div_floor, mul_div_floor_u256, U256,
};

/// Fractional bit-width for Q64.64 fixed-point numbers.
pub const Q64_SHIFT: u32 = 64;

/// Exact Q64.64 unit denominator (`2^64 = 18_446_744_073_709_551_616`).
///
/// Must always be used instead of `u64::MAX` (`FRAC_MASK`).
pub const Q64: u128 = 1u128 << Q64_SHIFT;

/// Fractional bit-width for Q64.96 fixed-point numbers.
pub const Q96_SHIFT: u32 = 96;

/// Exact `2^64` represented as [`U256`].
pub const Q64_U256: U256 = U256::from_le_limbs([0, 1, 0, 0]);

/// Exact `2^96` represented as [`U256`].
pub const Q96_U256: U256 = U256::from_le_limbs([0, 1u64 << 32, 0, 0]);

/// Exact `2^128` represented as [`U256`] (`Q64^2`, used for exact Q64.64 `sqrt_price` scaling).
pub const Q128_U256: U256 = U256::from_le_limbs([0, 0, 1, 0]);

/// Exact `2^192` represented as [`U256`] (`Q96^2`, used for exact Q64.96 `sqrt_price` scaling).
pub const Q192_U256: U256 = U256::from_le_limbs([0, 0, 0, 1]);

/// Converts an integer ratio `numerator / denominator` into Q64.64 (`u128`) rounded down (`floor`).
#[inline]
pub fn ratio_to_q64_64_floor(numerator: u128, denominator: u128) -> Result<u128, MathError> {
    mul_div_floor(numerator, Q64, denominator)
}

/// Converts an integer ratio `numerator / denominator` into Q64.64 (`u128`) rounded up (`ceil`).
#[inline]
pub fn ratio_to_q64_64_ceil(numerator: u128, denominator: u128) -> Result<u128, MathError> {
    mul_div_ceil(numerator, Q64, denominator)
}

/// Multiplies `amount` by a Q64.64 fixed-point `rate_q64`, rounding down (`floor`)
/// with exact `Q64 = 1u128 << 64` denominator.
#[inline]
pub fn mul_q64_64_floor(amount: u128, rate_q64: u128) -> Result<u128, MathError> {
    mul_div_floor(amount, rate_q64, Q64)
}

/// Multiplies `amount` by a Q64.64 fixed-point `rate_q64`, rounding up (`ceil`)
/// with exact `Q64 = 1u128 << 64` denominator.
#[inline]
pub fn mul_q64_64_ceil(amount: u128, rate_q64: u128) -> Result<u128, MathError> {
    mul_div_ceil(amount, rate_q64, Q64)
}

/// Converts an integer ratio `numerator / denominator` into Q64.96 (`U256`) rounded down (`floor`).
#[inline]
pub fn ratio_to_q64_96_floor(numerator: u128, denominator: u128) -> Result<U256, MathError> {
    mul_div_floor_u256(
        U256::from_u128(numerator),
        Q96_U256,
        U256::from_u128(denominator),
    )
}

/// Converts an integer ratio `numerator / denominator` into Q64.96 (`U256`) rounded up (`ceil`).
#[inline]
pub fn ratio_to_q64_96_ceil(numerator: u128, denominator: u128) -> Result<U256, MathError> {
    mul_div_ceil_u256(
        U256::from_u128(numerator),
        Q96_U256,
        U256::from_u128(denominator),
    )
}

/// Multiplies `amount` by a Q64.96 fixed-point value, rounding down (`floor`)
/// with exact `Q96 = 2^96` denominator.
#[inline]
pub fn mul_q64_96_floor(amount: u128, rate_q96: U256) -> Result<u128, MathError> {
    let res = mul_div_floor_u256(U256::from_u128(amount), rate_q96, Q96_U256)?;
    res.as_u128()
}

/// Multiplies `amount` by a Q64.96 fixed-point value, rounding up (`ceil`)
/// with exact `Q96 = 2^96` denominator.
#[inline]
pub fn mul_q64_96_ceil(amount: u128, rate_q96: U256) -> Result<u128, MathError> {
    let res = mul_div_ceil_u256(U256::from_u128(amount), rate_q96, Q96_U256)?;
    res.as_u128()
}

/// Computes Q64.64 `sqrt_price_x64 = floor(sqrt(reserve_1 / reserve_0) * 2^64)`
/// using exact `2^128` (`Q64^2`) intermediate scaling.
#[inline]
pub fn reserves_to_sqrt_price_q64_64_floor(
    reserve_0: u128,
    reserve_1: u128,
) -> Result<u128, MathError> {
    if reserve_0 == 0 {
        return Err(MathError::DivisionByZero);
    }
    if reserve_1 == 0 {
        return Ok(0);
    }
    let scaled = mul_div_floor_u256(
        U256::from_u128(reserve_1),
        Q128_U256,
        U256::from_u128(reserve_0),
    )?;
    isqrt_u256(scaled).as_u128()
}

/// Computes Q64.96 `sqrt_price_x96 = floor(sqrt(reserve_1 / reserve_0) * 2^96)`
/// using exact `2^192` (`Q96^2`) intermediate scaling.
#[inline]
pub fn reserves_to_sqrt_price_q64_96_floor(
    reserve_0: u128,
    reserve_1: u128,
) -> Result<U256, MathError> {
    if reserve_0 == 0 {
        return Err(MathError::DivisionByZero);
    }
    if reserve_1 == 0 {
        return Ok(U256::ZERO);
    }
    let scaled = mul_div_floor_u256(
        U256::from_u128(reserve_1),
        Q192_U256,
        U256::from_u128(reserve_0),
    )?;
    Ok(isqrt_u256(scaled))
}

/// Converts Q64.64 `sqrt_price_x64` (`u128`) losslessly to Q64.96 (`U256`) by shifting left 32 bits.
#[inline]
pub fn sqrt_price_q64_64_to_q64_96(sqrt_price_x64: u128) -> Result<U256, MathError> {
    U256::from_u128(sqrt_price_x64)
        .checked_shl(Q96_SHIFT - Q64_SHIFT)
        .ok_or(MathError::Overflow)
}

/// Converts Q64.96 `sqrt_price_x96` (`U256`) to Q64.64 (`u128`) rounded down (`floor`).
#[inline]
pub fn sqrt_price_q64_96_to_q64_64_floor(sqrt_price_x96: U256) -> Result<u128, MathError> {
    sqrt_price_x96.shr(Q96_SHIFT - Q64_SHIFT).as_u128()
}

/// Converts Q64.96 `sqrt_price_x96` (`U256`) to Q64.64 (`u128`) rounded up (`ceil`).
#[inline]
pub fn sqrt_price_q64_96_to_q64_64_ceil(sqrt_price_x96: U256) -> Result<u128, MathError> {
    let divisor = U256::from_u64(1u64 << (Q96_SHIFT - Q64_SHIFT));
    sqrt_price_x96.try_div_ceil(divisor)?.as_u128()
}

/// Squares a Q64.64 `sqrt_price_x64` into a Q64.64 spot price `floor((sqrt_price_x64^2) / 2^64)`.
#[inline]
pub fn sqrt_price_q64_64_to_price_q64_64_floor(sqrt_price_x64: u128) -> Result<u128, MathError> {
    mul_div_floor(sqrt_price_x64, sqrt_price_x64, Q64)
}
