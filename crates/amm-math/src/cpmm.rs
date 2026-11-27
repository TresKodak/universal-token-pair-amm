//! Constant-product (`x * y = k`) swap curves with strict pool-favoring rounding
//! and optional end-to-end Token-2022 transfer-fee wrappers.
//!
//! Enforces Blueprint Section 3.2 Invariants 1, 2, 3, 5, and 6:
//! - `swap_base_input`: deterministic trade/protocol/fund/creator fee deductions
//!   (including 1-unit minimums on non-zero rates), `floor` output, and runtime
//!   assertion `k_after >= k_before`.
//! - `swap_base_output`: `ceil` required net curve input + minimal gross input
//!   covering separately-floored fees, asserting `k_after >= k_before`.

use crate::error::MathError;
use crate::fees::{calculate_swap_fees, solve_gross_for_net_after_fees, FeeConfig};
use crate::transfer_fee::{
    calculate_inverse_transfer_fee, calculate_net_received, calculate_transfer_fee,
    TransferFeeConfig,
};
use crate::uint::{mul_div_ceil, mul_div_floor};

/// Deterministic output of an exact-input (`SwapBaseIn`) constant-product swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SwapBaseInputResult {
    /// Gross token amount entering the pool input vault (post inbound Token-2022 tax).
    pub amount_in: u64,
    /// Net token amount entering the `x * y = k` curve (`amount_in - total_fee`).
    pub net_amount_in: u64,
    /// Floored token amount leaving the pool output vault (pre outbound Token-2022 tax).
    pub amount_out: u64,
    /// LP trade fee retained inside `new_reserve_in` (`k` grows).
    pub trade_fee: u64,
    /// Protocol fee routed to `protocol_fees` bucket.
    pub protocol_fee: u64,
    /// Fund fee routed to `fund_fees` bucket.
    pub fund_fee: u64,
    /// Creator fee routed to `creator_fees` bucket.
    pub creator_fee: u64,
    /// Total swap fee (`trade_fee + protocol_fee + fund_fee + creator_fee`).
    pub total_fee: u64,
    /// Post-swap effective input reserve (`reserve_in + net_amount_in + trade_fee`).
    pub new_reserve_in: u64,
    /// Post-swap effective output reserve (`reserve_out - amount_out`).
    pub new_reserve_out: u64,
    /// Pre-swap invariant `reserve_in * reserve_out`.
    pub k_before: u128,
    /// Post-swap invariant `new_reserve_in * new_reserve_out` (`>= k_before`).
    pub k_after: u128,
}

/// Deterministic output of an exact-output (`SwapBaseOut`) constant-product swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SwapBaseOutputResult {
    /// Ceiled/minimal gross token amount required into the pool input vault.
    pub amount_in: u64,
    /// Net curve input after deducting pool fees (`>= ceil(R_in * out / (R_out - out))`).
    pub net_amount_in: u64,
    /// Exact token amount leaving the pool output vault.
    pub amount_out: u64,
    /// LP trade fee retained inside `new_reserve_in`.
    pub trade_fee: u64,
    /// Protocol fee routed to `protocol_fees` bucket.
    pub protocol_fee: u64,
    /// Fund fee routed to `fund_fees` bucket.
    pub fund_fee: u64,
    /// Creator fee routed to `creator_fees` bucket.
    pub creator_fee: u64,
    /// Total swap fee.
    pub total_fee: u64,
    /// Post-swap effective input reserve.
    pub new_reserve_in: u64,
    /// Post-swap effective output reserve (`reserve_out - amount_out`).
    pub new_reserve_out: u64,
    /// Pre-swap invariant `reserve_in * reserve_out`.
    pub k_before: u128,
    /// Post-swap invariant `new_reserve_in * new_reserve_out` (`>= k_before`).
    pub k_after: u128,
}

/// End-to-end exact-input swap quote incorporating inbound and outbound Token-2022 transfer taxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuotedSwapInputResult {
    /// Pre-tax gross amount debited from user's source token account.
    pub gross_amount_in: u64,
    /// Inbound Token-2022 transfer fee withheld on transfer into pool vault.
    pub inbound_transfer_fee: u64,
    /// Core CPMM swap execution on vault-received `net_vault_in`.
    pub swap: SwapBaseInputResult,
    /// Outbound Token-2022 transfer fee withheld on transfer out of pool vault.
    pub outbound_transfer_fee: u64,
    /// Final post-tax net amount credited to user's destination token account.
    pub net_user_amount_out: u64,
}

/// End-to-end exact-output swap quote incorporating inbound and outbound Token-2022 transfer taxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuotedSwapOutputResult {
    /// Minimal pre-tax gross amount debited from user's source token account.
    pub gross_user_amount_in: u64,
    /// Inbound Token-2022 transfer fee withheld on `gross_user_amount_in`.
    pub inbound_transfer_fee: u64,
    /// Core CPMM exact-output execution.
    pub swap: SwapBaseOutputResult,
    /// Outbound Token-2022 transfer fee withheld on `swap.amount_out`.
    pub outbound_transfer_fee: u64,
    /// Post-tax net amount credited to user's destination account (`>= desired_net_out`).
    pub net_user_amount_out: u64,
}

/// Executes an exact-input (`SwapBaseIn`) constant-product swap against tracked
/// effective reserves `(reserve_in, reserve_out)`.
///
/// Rounds all fees deterministically (1-unit minimum on non-zero rates), rounds
/// `amount_out` strictly down (`floor`), checks `u64` vault capacity, and asserts
/// `k_after >= k_before`.
pub fn swap_base_input(
    amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
    fee_config: &FeeConfig,
) -> Result<SwapBaseInputResult, MathError> {
    if reserve_in == 0 || reserve_out == 0 {
        return Err(MathError::InsufficientLiquidity);
    }
    // Guard u64 raw vault capacity when amount_in arrives into vault.
    let _vault_headroom = reserve_in
        .checked_add(amount_in)
        .ok_or(MathError::Overflow)?;

    let fees = calculate_swap_fees(amount_in, fee_config)?;
    let denominator = (reserve_in as u128)
        .checked_add(fees.net_amount as u128)
        .ok_or(MathError::Overflow)?;

    let amount_out_u128 = mul_div_floor(reserve_out as u128, fees.net_amount as u128, denominator)?;
    let amount_out = u64::try_from(amount_out_u128).map_err(|_| MathError::Overflow)?;
    if amount_out == 0 {
        return Err(MathError::ZeroSwapOutput);
    }
    if amount_out >= reserve_out {
        return Err(MathError::InsufficientLiquidity);
    }

    // Effective reserve_in increases by (net_amount + trade_fee); protocol/fund/creator
    // fees are segregated into pool-local fee buckets.
    let new_reserve_in = reserve_in
        .checked_add(fees.net_amount)
        .and_then(|v| v.checked_add(fees.trade_fee))
        .ok_or(MathError::Overflow)?;
    let new_reserve_out = reserve_out
        .checked_sub(amount_out)
        .ok_or(MathError::Underflow)?;

    let k_before = (reserve_in as u128) * (reserve_out as u128);
    let k_after = (new_reserve_in as u128) * (new_reserve_out as u128);
    if k_after < k_before {
        return Err(MathError::InvariantViolation);
    }

    Ok(SwapBaseInputResult {
        amount_in,
        net_amount_in: fees.net_amount,
        amount_out,
        trade_fee: fees.trade_fee,
        protocol_fee: fees.protocol_fee,
        fund_fee: fees.fund_fee,
        creator_fee: fees.creator_fee,
        total_fee: fees.total_fee,
        new_reserve_in,
        new_reserve_out,
        k_before,
        k_after,
    })
}

/// Executes an exact-output (`SwapBaseOut`) constant-product swap solving for the
/// minimal `ceil` input amount required to extract `amount_out` from `(reserve_in, reserve_out)`.
pub fn swap_base_output(
    amount_out: u64,
    reserve_in: u64,
    reserve_out: u64,
    fee_config: &FeeConfig,
) -> Result<SwapBaseOutputResult, MathError> {
    if reserve_in == 0 || reserve_out == 0 {
        return Err(MathError::InsufficientLiquidity);
    }
    if amount_out == 0 || amount_out >= reserve_out {
        return Err(MathError::InsufficientOutputAmount);
    }

    let new_reserve_out = reserve_out
        .checked_sub(amount_out)
        .ok_or(MathError::InsufficientOutputAmount)?;

    // Minimal net curve input so floor(reserve_out * net_in / (reserve_in + net_in)) >= amount_out:
    // net_in = ceil((reserve_in * amount_out) / (reserve_out - amount_out)).
    let required_net_u128 = mul_div_ceil(
        reserve_in as u128,
        amount_out as u128,
        new_reserve_out as u128,
    )?;
    let required_net_in = u64::try_from(required_net_u128).map_err(|_| MathError::Overflow)?;

    let fees = solve_gross_for_net_after_fees(required_net_in, fee_config)?;
    let amount_in = fees.gross_amount;

    let _vault_headroom = reserve_in
        .checked_add(amount_in)
        .ok_or(MathError::Overflow)?;

    let new_reserve_in = reserve_in
        .checked_add(fees.net_amount)
        .and_then(|v| v.checked_add(fees.trade_fee))
        .ok_or(MathError::Overflow)?;

    let k_before = (reserve_in as u128) * (reserve_out as u128);
    let k_after = (new_reserve_in as u128) * (new_reserve_out as u128);
    if k_after < k_before {
        return Err(MathError::InvariantViolation);
    }

    Ok(SwapBaseOutputResult {
        amount_in,
        net_amount_in: fees.net_amount,
        amount_out,
        trade_fee: fees.trade_fee,
        protocol_fee: fees.protocol_fee,
        fund_fee: fees.fund_fee,
        creator_fee: fees.creator_fee,
        total_fee: fees.total_fee,
        new_reserve_in,
        new_reserve_out,
        k_before,
        k_after,
    })
}

/// End-to-end exact-input swap quote applying inbound Token-2022 `TransferFeeConfig`,
/// CPMM [`swap_base_input`], and outbound Token-2022 `TransferFeeConfig` with 1-unit parity.
pub fn swap_base_input_with_transfer_fees(
    gross_amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
    fee_config: &FeeConfig,
    inbound_tax: &TransferFeeConfig,
    outbound_tax: &TransferFeeConfig,
) -> Result<QuotedSwapInputResult, MathError> {
    let inbound_transfer_fee = calculate_transfer_fee(gross_amount_in, inbound_tax)?;
    let net_vault_in = gross_amount_in
        .checked_sub(inbound_transfer_fee)
        .ok_or(MathError::Underflow)?;

    let swap = swap_base_input(net_vault_in, reserve_in, reserve_out, fee_config)?;
    let outbound_transfer_fee = calculate_transfer_fee(swap.amount_out, outbound_tax)?;
    let net_user_amount_out = calculate_net_received(swap.amount_out, outbound_tax)?;
    if net_user_amount_out == 0 {
        return Err(MathError::ZeroSwapOutput);
    }

    Ok(QuotedSwapInputResult {
        gross_amount_in,
        inbound_transfer_fee,
        swap,
        outbound_transfer_fee,
        net_user_amount_out,
    })
}

/// End-to-end exact-output swap quote solving minimal user pre-tax `gross_user_amount_in`
/// so the user receives `>= desired_net_user_out` after both Token-2022 transfer taxes and pool fees.
pub fn swap_base_output_with_transfer_fees(
    desired_net_user_out: u64,
    reserve_in: u64,
    reserve_out: u64,
    fee_config: &FeeConfig,
    inbound_tax: &TransferFeeConfig,
    outbound_tax: &TransferFeeConfig,
) -> Result<QuotedSwapOutputResult, MathError> {
    if desired_net_user_out == 0 {
        return Err(MathError::InsufficientOutputAmount);
    }
    let inv_out = calculate_inverse_transfer_fee(desired_net_user_out, outbound_tax)?;
    let swap = swap_base_output(inv_out.gross_amount, reserve_in, reserve_out, fee_config)?;
    let inv_in = calculate_inverse_transfer_fee(swap.amount_in, inbound_tax)?;

    Ok(QuotedSwapOutputResult {
        gross_user_amount_in: inv_in.gross_amount,
        inbound_transfer_fee: inv_in.transfer_fee,
        swap,
        outbound_transfer_fee: inv_out.transfer_fee,
        net_user_amount_out: inv_out.net_received,
    })
}
