//! Internal tracked pool reserves, first-depositor minimum liquidity lock, and
//! pool-favoring LP deposit/withdrawal accounting.
//!
//! Enforces Blueprint Section 3.2 Invariants 2, 3, 4, and 5:
//! - `effective_reserves`: `vault_balance - protocol_fees - fund_fees - creator_fees`
//!   via checked subtraction (zero unchecked `saturating_sub`).
//! - First-depositor anti-inflation guard: `isqrt(amount_0 * amount_1) >= 100` AND
//!   `MINIMUM_LIQUIDITY = 1_000` permanently locked LP shares (reverting with
//!   [`MathError::InitLpAmountTooLess`] when geometric mean `<= MINIMUM_LIQUIDITY`).
//! - Deposits `ceil` required token inputs and `floor` minted LP shares.
//! - Withdrawals `floor` proportional token payouts.

use crate::error::MathError;
use crate::uint::{isqrt_u128, mul_div_ceil, mul_div_floor, U256};

/// Minimum geometric mean floor (`isqrt(amount_0 * amount_1) >= 100`) per Blueprint Section 3.2.
pub const MINIMUM_GEOMETRIC_MEAN: u64 = 100;

/// Permanently locked LP shares (`1_000`) minted to the protocol burn/lock authority
/// on initial deposit to neutralize first-depositor share-inflation attacks.
pub const MINIMUM_LIQUIDITY: u64 = 1_000;

/// Result of initial pool seeding (`Initialize` / first deposit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InitialLiquidityResult {
    /// Total initial LP supply (`locked_lp + user_lp == isqrt(amount_0 * amount_1)`).
    pub total_lp_supply: u64,
    /// Permanently locked LP shares (`MINIMUM_LIQUIDITY = 1_000`).
    pub locked_lp: u64,
    /// LP shares minted to the initial liquidity provider (`> 0`).
    pub user_lp: u64,
}

/// Result of quoting required token deposits for a target `lp_amount` (`ceil` inputs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DepositAmountsResult {
    /// Target LP shares to mint.
    pub lp_minted: u64,
    /// Required Token 0 deposit (`ceil(lp_minted * reserve_0 / lp_supply)`).
    pub token_0_amount: u64,
    /// Required Token 1 deposit (`ceil(lp_minted * reserve_1 / lp_supply)`).
    pub token_1_amount: u64,
    /// Updated effective reserve 0 (`reserve_0 + token_0_amount`).
    pub new_reserve_0: u64,
    /// Updated effective reserve 1 (`reserve_1 + token_1_amount`).
    pub new_reserve_1: u64,
    /// Updated tracked LP supply (`lp_supply + lp_minted`).
    pub new_lp_supply: u64,
}

/// Result of depositing bounded `(max_amount_0, max_amount_1)` (`floor` LP shares, `ceil` used inputs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DepositMintResult {
    /// Minted LP shares (`min(floor(max_0 * S / R_0), floor(max_1 * S / R_1))`).
    pub lp_minted: u64,
    /// Consumed Token 0 (`ceil(lp_minted * R_0 / S) <= max_amount_0`).
    pub token_0_used: u64,
    /// Consumed Token 1 (`ceil(lp_minted * R_1 / S) <= max_amount_1`).
    pub token_1_used: u64,
    /// Updated effective reserve 0.
    pub new_reserve_0: u64,
    /// Updated effective reserve 1.
    pub new_reserve_1: u64,
    /// Updated tracked LP supply.
    pub new_lp_supply: u64,
}

/// Result of burning `lp_burn` LP shares (`floor` proportional payouts).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WithdrawResult {
    /// Burned LP shares.
    pub lp_burned: u64,
    /// Floored Token 0 payout (`floor(lp_burn * reserve_0 / lp_supply)`).
    pub token_0_amount: u64,
    /// Floored Token 1 payout (`floor(lp_burn * reserve_1 / lp_supply)`).
    pub token_1_amount: u64,
    /// Remaining effective reserve 0.
    pub new_reserve_0: u64,
    /// Remaining effective reserve 1.
    pub new_reserve_1: u64,
    /// Remaining tracked LP supply (`>= MINIMUM_LIQUIDITY`).
    pub new_lp_supply: u64,
}

/// Computes tracked effective curve reserve `vault_balance - protocol_fees - fund_fees - creator_fees`
/// using strictly checked subtraction (Invariant 3 & Invariant 5).
#[inline]
pub fn effective_reserves(
    vault_balance: u64,
    protocol_fees: u64,
    fund_fees: u64,
    creator_fees: u64,
) -> Result<u64, MathError> {
    vault_balance
        .checked_sub(protocol_fees)
        .and_then(|v| v.checked_sub(fund_fees))
        .and_then(|v| v.checked_sub(creator_fees))
        .ok_or(MathError::ReserveUnderflow)
}

/// Wide `u128` variant of [`effective_reserves`] using strictly checked subtraction.
#[inline]
pub fn effective_reserves_u128(
    vault_balance: u128,
    protocol_fees: u128,
    fund_fees: u128,
    creator_fees: u128,
) -> Result<u128, MathError> {
    vault_balance
        .checked_sub(protocol_fees)
        .and_then(|v| v.checked_sub(fund_fees))
        .and_then(|v| v.checked_sub(creator_fees))
        .ok_or(MathError::ReserveUnderflow)
}

/// Asserts that `k_after / L_after^2 >= k_before / L_before^2`
/// (`r0_after * r1_after * L_before^2 >= r0_before * r1_before * L_after^2`) in exact `U512` math.
#[inline]
pub(crate) fn assert_lp_value_non_decreasing(
    r0_before: u64,
    r1_before: u64,
    l_before: u64,
    r0_after: u64,
    r1_after: u64,
    l_after: u64,
) -> Result<(), MathError> {
    let k_before = U256::from_u128((r0_before as u128) * (r1_before as u128));
    let k_after = U256::from_u128((r0_after as u128) * (r1_after as u128));
    let l_before_sq = U256::from_u128((l_before as u128) * (l_before as u128));
    let l_after_sq = U256::from_u128((l_after as u128) * (l_after as u128));

    let lhs = k_after.widening_mul(l_before_sq);
    let rhs = k_before.widening_mul(l_after_sq);
    if lhs < rhs {
        return Err(MathError::InvariantViolation);
    }
    Ok(())
}

/// Calculates initial pool LP supply and enforces first-depositor anti-inflation guards:
/// 1. `isqrt(amount_0 * amount_1) >= MINIMUM_GEOMETRIC_MEAN` (`100`)
/// 2. `isqrt(amount_0 * amount_1) > MINIMUM_LIQUIDITY` (`1_000`), locking `1_000` LP units permanently.
pub fn calculate_initial_liquidity(
    amount_0: u64,
    amount_1: u64,
) -> Result<InitialLiquidityResult, MathError> {
    if amount_0 == 0 || amount_1 == 0 {
        return Err(MathError::InitLpAmountTooLess);
    }
    let product = (amount_0 as u128) * (amount_1 as u128);
    let geometric_mean = u64::try_from(isqrt_u128(product)).map_err(|_| MathError::Overflow)?;

    if geometric_mean < MINIMUM_GEOMETRIC_MEAN || geometric_mean <= MINIMUM_LIQUIDITY {
        return Err(MathError::InitLpAmountTooLess);
    }

    let user_lp = geometric_mean
        .checked_sub(MINIMUM_LIQUIDITY)
        .ok_or(MathError::InitLpAmountTooLess)?;

    Ok(InitialLiquidityResult {
        total_lp_supply: geometric_mean,
        locked_lp: MINIMUM_LIQUIDITY,
        user_lp,
    })
}

/// Computes `ceil` required `(token_0_amount, token_1_amount)` deposits to mint an exact
/// `lp_amount` of LP shares against `(reserve_0, reserve_1, lp_supply)`.
pub fn deposit_tokens_for_lp_ceil(
    lp_amount: u64,
    reserve_0: u64,
    reserve_1: u64,
    lp_supply: u64,
) -> Result<DepositAmountsResult, MathError> {
    if lp_amount == 0 {
        return Err(MathError::ZeroLiquidityMinted);
    }
    if reserve_0 == 0 || reserve_1 == 0 || lp_supply == 0 {
        return Err(MathError::InsufficientLiquidity);
    }

    let token_0_u128 = mul_div_ceil(lp_amount as u128, reserve_0 as u128, lp_supply as u128)?;
    let token_1_u128 = mul_div_ceil(lp_amount as u128, reserve_1 as u128, lp_supply as u128)?;

    let token_0_amount = u64::try_from(token_0_u128).map_err(|_| MathError::Overflow)?;
    let token_1_amount = u64::try_from(token_1_u128).map_err(|_| MathError::Overflow)?;

    let new_reserve_0 = reserve_0
        .checked_add(token_0_amount)
        .ok_or(MathError::Overflow)?;
    let new_reserve_1 = reserve_1
        .checked_add(token_1_amount)
        .ok_or(MathError::Overflow)?;
    let new_lp_supply = lp_supply
        .checked_add(lp_amount)
        .ok_or(MathError::Overflow)?;

    assert_lp_value_non_decreasing(
        reserve_0,
        reserve_1,
        lp_supply,
        new_reserve_0,
        new_reserve_1,
        new_lp_supply,
    )?;

    Ok(DepositAmountsResult {
        lp_minted: lp_amount,
        token_0_amount,
        token_1_amount,
        new_reserve_0,
        new_reserve_1,
        new_lp_supply,
    })
}

/// Computes `floor` minted LP shares and `ceil` consumed token amounts when supplying up to
/// `(max_amount_0, max_amount_1)` into `(reserve_0, reserve_1, lp_supply)`.
pub fn deposit_exact_tokens_floor(
    max_amount_0: u64,
    max_amount_1: u64,
    reserve_0: u64,
    reserve_1: u64,
    lp_supply: u64,
) -> Result<DepositMintResult, MathError> {
    if reserve_0 == 0 || reserve_1 == 0 || lp_supply == 0 {
        return Err(MathError::InsufficientLiquidity);
    }
    if max_amount_0 == 0 || max_amount_1 == 0 {
        return Err(MathError::ZeroLiquidityMinted);
    }

    let lp_0 = mul_div_floor(max_amount_0 as u128, lp_supply as u128, reserve_0 as u128)?;
    let lp_1 = mul_div_floor(max_amount_1 as u128, lp_supply as u128, reserve_1 as u128)?;
    let lp_minted = u64::try_from(lp_0.min(lp_1)).map_err(|_| MathError::Overflow)?;

    if lp_minted == 0 {
        return Err(MathError::ZeroLiquidityMinted);
    }

    let used = deposit_tokens_for_lp_ceil(lp_minted, reserve_0, reserve_1, lp_supply)?;
    if used.token_0_amount > max_amount_0 || used.token_1_amount > max_amount_1 {
        return Err(MathError::InvariantViolation);
    }

    Ok(DepositMintResult {
        lp_minted,
        token_0_used: used.token_0_amount,
        token_1_used: used.token_1_amount,
        new_reserve_0: used.new_reserve_0,
        new_reserve_1: used.new_reserve_1,
        new_lp_supply: used.new_lp_supply,
    })
}

/// Computes `floor` proportional token payouts when burning `lp_burn` LP shares,
/// preserving the permanently locked [`MINIMUM_LIQUIDITY`] (`1_000`) floor.
pub fn withdraw_liquidity_floor(
    lp_burn: u64,
    reserve_0: u64,
    reserve_1: u64,
    lp_supply: u64,
) -> Result<WithdrawResult, MathError> {
    if lp_burn == 0 {
        return Err(MathError::ZeroWithdrawalOutput);
    }
    if reserve_0 == 0 || reserve_1 == 0 || lp_supply == 0 {
        return Err(MathError::InsufficientLiquidity);
    }

    let new_lp_supply = lp_supply
        .checked_sub(lp_burn)
        .ok_or(MathError::InsufficientLiquidity)?;
    if new_lp_supply < MINIMUM_LIQUIDITY {
        return Err(MathError::InsufficientLiquidity);
    }

    let out_0_u128 = mul_div_floor(lp_burn as u128, reserve_0 as u128, lp_supply as u128)?;
    let out_1_u128 = mul_div_floor(lp_burn as u128, reserve_1 as u128, lp_supply as u128)?;

    let token_0_amount = u64::try_from(out_0_u128).map_err(|_| MathError::Overflow)?;
    let token_1_amount = u64::try_from(out_1_u128).map_err(|_| MathError::Overflow)?;

    if token_0_amount == 0 && token_1_amount == 0 {
        return Err(MathError::ZeroWithdrawalOutput);
    }

    let new_reserve_0 = reserve_0
        .checked_sub(token_0_amount)
        .ok_or(MathError::Underflow)?;
    let new_reserve_1 = reserve_1
        .checked_sub(token_1_amount)
        .ok_or(MathError::Underflow)?;
    if new_reserve_0 == 0 || new_reserve_1 == 0 {
        return Err(MathError::InsufficientLiquidity);
    }

    assert_lp_value_non_decreasing(
        reserve_0,
        reserve_1,
        lp_supply,
        new_reserve_0,
        new_reserve_1,
        new_lp_supply,
    )?;

    Ok(WithdrawResult {
        lp_burned: lp_burn,
        token_0_amount,
        token_1_amount,
        new_reserve_0,
        new_reserve_1,
        new_lp_supply,
    })
}
