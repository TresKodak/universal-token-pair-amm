//! Single-Transfer Native Atomic Zap-In (`s*`) and Zap-Out solvers.
//!
//! Implements Blueprint Section 2.3's closed-form virtual swap + LP deposit/withdrawal
//! math in exact `U256` integer arithmetic:
//! ```text
//! A_net = calculate_net_received(A_total, t_a)
//! s* = (sqrt(R_a * (4 * (1 - f) * A_net + (2 - f)^2 * R_a)) - (2 - f) * R_a) / (2 * (1 - f))
//! ```
//! By executing the swap virtually inside pool accounting without transferring the
//! paired token out of and back into its vault, native Zap eliminates two external
//! Token-2022 transfer-tax legs (`~+2.06%` more LP shares on 2%/2% tax pairs).

use crate::cpmm::{swap_base_input, SwapBaseInputResult};
use crate::error::MathError;
use crate::fees::{FeeConfig, FEE_RATE_DENOMINATOR};
use crate::reserves::{
    assert_lp_value_non_decreasing, deposit_exact_tokens_floor, withdraw_liquidity_floor,
    MINIMUM_LIQUIDITY,
};
use crate::transfer_fee::{
    calculate_gross_amount_for_net, calculate_net_received, calculate_transfer_fee,
    TransferFeeConfig, MAX_TRANSFER_FEE_BASIS_POINTS,
};
use crate::uint::{isqrt_u256, mul_div_floor, U256};

/// Result of a single-transfer Native Atomic Zap-In (`solve_zap_in`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZapInResult {
    /// Pre-tax gross amount of Token A supplied by the user (1 transfer into Vault A).
    pub amount_in_total: u64,
    /// Inbound Token-2022 transfer fee withheld on `amount_in_total`.
    pub inbound_transfer_fee: u64,
    /// Net Token A arriving in Vault A (`amount_in_total - inbound_transfer_fee`).
    pub net_amount_in: u64,
    /// Optimal virtual swap slice `s*` of `net_amount_in` swapped into paired Token B.
    pub swap_amount: u64,
    /// Virtual Token B produced by the internal curve swap (never transferred out of Vault B).
    pub virtual_paired_out: u64,
    /// Remaining Token A (`net_amount_in - swap_amount`) paired with `virtual_paired_out`.
    pub remaining_deposit_in: u64,
    /// LP shares minted to the user (`floor`, strictly pool-favoring).
    pub lp_minted: u64,
    /// Virtual swap fee breakdown (`trade_fee`, `protocol_fee`, `fund_fee`, `creator_fee`).
    pub virtual_swap: SwapBaseInputResult,
    /// Final effective reserve of the supplied token (`reserve_in + net_amount_in - non_lp_fees`).
    pub new_reserve_in: u64,
    /// Final effective reserve of the paired token (`== reserve_out`; zero Vault B movement).
    pub new_reserve_out: u64,
    /// Final tracked LP supply (`lp_supply + lp_minted`).
    pub new_lp_supply: u64,
}

/// Result of a single-transfer Native Atomic Zap-Out (`solve_zap_out`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZapOutResult {
    /// LP shares burned by the user.
    pub lp_burned: u64,
    /// Proportional share of desired output token withdrawn (`floor`).
    pub withdrawn_desired: u64,
    /// Proportional share of paired token withdrawn (`floor`) and swapped virtually.
    pub withdrawn_paired: u64,
    /// Additional desired output token obtained from virtually swapping `withdrawn_paired`.
    pub swapped_desired: u64,
    /// Total gross desired token transferred out of the pool vault (1 outbound transfer).
    pub gross_amount_out: u64,
    /// Outbound Token-2022 transfer fee withheld on `gross_amount_out`.
    pub outbound_transfer_fee: u64,
    /// Final post-tax net token amount received by the user.
    pub net_amount_out: u64,
    /// LP trade fee retained in the paired token reserve during the virtual swap.
    pub trade_fee_paired: u64,
    /// Protocol fee accrued in the paired token bucket.
    pub protocol_fee_paired: u64,
    /// Fund fee accrued in the paired token bucket.
    pub fund_fee_paired: u64,
    /// Creator fee accrued in the paired token bucket.
    pub creator_fee_paired: u64,
    /// Final effective reserve of the desired output token.
    pub new_reserve_desired: u64,
    /// Final effective reserve of the paired token (`reserve_paired - non_lp_fees_paired`).
    pub new_reserve_paired: u64,
    /// Final tracked LP supply (`lp_supply - lp_burned >= MINIMUM_LIQUIDITY`).
    pub new_lp_supply: u64,
}

/// Result of simulating an external two-transfer router Zap-In (swap leg + dual-sided deposit leg)
/// for benchmarking against [`solve_zap_in`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExternalRouterZapInResult {
    /// Total user Token A budget.
    pub amount_in_total: u64,
    /// Gross Token A sent on the external swap leg.
    pub swap_gross_in: u64,
    /// Gross Token A sent on the external deposit leg (`amount_in_total - swap_gross_in`).
    pub deposit_gross_in: u64,
    /// Net Token B received in helper wallet after 1st Token B transfer tax.
    pub helper_paired_received: u64,
    /// Net Token B arriving back in Vault B after 2nd Token B transfer tax.
    pub vault_paired_re_deposited: u64,
    /// Minted LP shares from the external two-transfer Zap.
    pub lp_minted: u64,
    /// Updated effective reserve A.
    pub new_reserve_in: u64,
    /// Updated effective reserve B.
    pub new_reserve_out: u64,
    /// Updated tracked LP supply.
    pub new_lp_supply: u64,
}

/// Closed-form `U256` solver for the optimal virtual swap slice `s*` from Blueprint Section 2.3:
///
/// ```text
/// s* = (sqrt(R_a * (4 * (1 - f) * A_net + (2 - f)^2 * R_a)) - (2 - f) * R_a) / (2 * (1 - f))
/// ```
///
/// Rewritten in exact fee-denominator integers (`f = fee_numerator / fee_denominator`):
/// ```text
/// radicand = R_a * (4 * D * (D - n) * A_net + (2D - n)^2 * R_a)
/// s* = floor((isqrt_u256(radicand) - (2D - n) * R_a) / (2 * (D - n)))
/// ```
pub fn solve_zap_in_swap_amount(
    reserve_in: u128,
    net_amount_in: u128,
    fee_numerator: u64,
    fee_denominator: u64,
) -> Result<u128, MathError> {
    if fee_denominator == 0 || fee_numerator >= fee_denominator {
        return Err(MathError::InvalidFeeRate);
    }
    if reserve_in == 0 {
        return Err(MathError::InsufficientLiquidity);
    }
    if net_amount_in == 0 {
        return Ok(0);
    }

    let r = U256::from_u128(reserve_in);
    let a = U256::from_u128(net_amount_in);
    let d = U256::from_u64(fee_denominator);
    let n = U256::from_u64(fee_numerator);

    let one_minus_f = d.try_sub(n)?;
    let two_d = d.try_mul(U256::from_u64(2))?;
    let two_minus_f = two_d.try_sub(n)?;

    // 4 * D * (D - n) * A_net
    let term_a = U256::from_u64(4)
        .try_mul(d)?
        .try_mul(one_minus_f)?
        .try_mul(a)?;

    // (2D - n)^2 * R_a
    let term_r = two_minus_f.try_mul(two_minus_f)?.try_mul(r)?;

    let inner = term_a.try_add(term_r)?;
    let radicand = r.try_mul(inner)?;
    let root = isqrt_u256(radicand);

    let subtrahend = two_minus_f.try_mul(r)?;
    let numerator = root.try_sub(subtrahend)?;
    let denominator = U256::from_u64(2).try_mul(one_minus_f)?;

    numerator.try_div(denominator)?.as_u128()
}

/// Generalized `U256` virtual swap solver accounting for non-LP fee buckets
/// (`protocol + fund + creator`) leaving effective reserves during the virtual swap.
///
/// Reduces identically to [`solve_zap_in_swap_amount`] when `non_lp_fee_rate == 0`.
fn solve_zap_in_swap_amount_with_buckets(
    reserve_in: u64,
    net_amount_in: u64,
    fee_config: &FeeConfig,
) -> Result<u64, MathError> {
    fee_config.validate()?;
    let total_rate = fee_config.total_fee_rate()?;
    let non_lp_rate = fee_config.non_lp_fee_rate()?;

    if non_lp_rate == 0 {
        let s = solve_zap_in_swap_amount(
            reserve_in as u128,
            net_amount_in as u128,
            total_rate,
            FEE_RATE_DENOMINATOR,
        )?;
        return u64::try_from(s).map_err(|_| MathError::Overflow);
    }

    // Generalized quadratic when curve input is (1 - f_total)*s and pool retains (1 - f_out)*s:
    // (c_total * c_out) * s^2 + (D * (2D - n_total) * R_a) * s - (D^2 * R_a * A_net) = 0
    let r = U256::from_u64(reserve_in);
    let a = U256::from_u64(net_amount_in);
    let d = U256::from_u64(FEE_RATE_DENOMINATOR);
    let c_total = U256::from_u64(FEE_RATE_DENOMINATOR - total_rate);
    let c_out = U256::from_u64(FEE_RATE_DENOMINATOR - non_lp_rate);
    let b_coeff = U256::from_u64(2 * FEE_RATE_DENOMINATOR - total_rate);

    let d_sq = d.try_mul(d)?;
    let term_a = U256::from_u64(4)
        .try_mul(d_sq)?
        .try_mul(c_total)?
        .try_mul(c_out)?
        .try_mul(a)?;
    let term_r = d_sq.try_mul(b_coeff)?.try_mul(b_coeff)?.try_mul(r)?;

    let radicand = r.try_mul(term_a.try_add(term_r)?)?;
    let root = isqrt_u256(radicand);
    let subtrahend = d.try_mul(b_coeff)?.try_mul(r)?;
    let denom = U256::from_u64(2).try_mul(c_total)?.try_mul(c_out)?;

    root.try_sub(subtrahend)?.try_div(denom)?.as_u64()
}

enum SplitEval {
    SwapDust(MathError),
    Evaluated {
        lp_from_in: u128,
        lp_from_paired: u128,
    },
}

#[allow(clippy::too_many_arguments)]
fn evaluate_zap_in_split(
    swap_amount: u64,
    amount_in_total: u64,
    inbound_transfer_fee: u64,
    net_amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
    lp_supply: u64,
    fee_config: &FeeConfig,
    best: &mut Option<ZapInResult>,
) -> Result<SplitEval, MathError> {
    let virtual_swap = match swap_base_input(swap_amount, reserve_in, reserve_out, fee_config) {
        Ok(swap) => swap,
        Err(e @ (MathError::InsufficientInputAmount | MathError::ZeroSwapOutput)) => {
            return Ok(SplitEval::SwapDust(e));
        }
        Err(e) => return Err(e),
    };

    let virtual_paired_out = virtual_swap.amount_out;
    let remaining_deposit_in = net_amount_in
        .checked_sub(swap_amount)
        .ok_or(MathError::Underflow)?;

    let lp_from_in = mul_div_floor(
        remaining_deposit_in as u128,
        lp_supply as u128,
        virtual_swap.new_reserve_in as u128,
    )?;
    let lp_from_paired = mul_div_floor(
        virtual_paired_out as u128,
        lp_supply as u128,
        virtual_swap.new_reserve_out as u128,
    )?;

    let lp_minted =
        u64::try_from(lp_from_in.min(lp_from_paired)).map_err(|_| MathError::Overflow)?;
    if lp_minted == 0 {
        return Ok(SplitEval::Evaluated {
            lp_from_in,
            lp_from_paired,
        });
    }

    // All of remaining_deposit_in stays in Vault A / effective reserve_in, and all of
    // virtual_paired_out stays in Vault B (virtual_swap.new_reserve_out + virtual_paired_out == reserve_out).
    let new_reserve_in = virtual_swap
        .new_reserve_in
        .checked_add(remaining_deposit_in)
        .ok_or(MathError::Overflow)?;
    let new_reserve_out = reserve_out;
    let new_lp_supply = lp_supply
        .checked_add(lp_minted)
        .ok_or(MathError::Overflow)?;

    if assert_lp_value_non_decreasing(
        reserve_in,
        reserve_out,
        lp_supply,
        new_reserve_in,
        new_reserve_out,
        new_lp_supply,
    )
    .is_ok()
    {
        let replace = match best {
            None => true,
            Some(prev) => {
                lp_minted > prev.lp_minted
                    || (lp_minted == prev.lp_minted && swap_amount < prev.swap_amount)
            }
        };
        if replace {
            *best = Some(ZapInResult {
                amount_in_total,
                inbound_transfer_fee,
                net_amount_in,
                swap_amount,
                virtual_paired_out,
                remaining_deposit_in,
                lp_minted,
                virtual_swap,
                new_reserve_in,
                new_reserve_out,
                new_lp_supply,
            });
        }
    }

    Ok(SplitEval::Evaluated {
        lp_from_in,
        lp_from_paired,
    })
}

/// Executes a single-transfer Native Atomic Zap-In for supplying `amount_in_total` of one
/// token into `(reserve_in, reserve_out, lp_supply)` with pool `fee_config` and `inbound_tax`.
///
/// Uses the closed-form `U256` continuous solution `s*` as the initial seed and refines it
/// over exact integer `swap_base_input` + `mul_div_floor` LP settlement to return the
/// integer-optimal split maximizing `lp_minted` (ties broken in favor of smaller `swap_amount`).
///
/// Guarantee: Vault B is never touched (`new_reserve_out == reserve_out`), all rounding favors
/// the pool (`floor` virtual swap output, `floor` minted LP shares, all residual dust retained
/// inside `new_reserve_in`), and existing LPs are never diluted.
pub fn solve_zap_in(
    amount_in_total: u64,
    reserve_in: u64,
    reserve_out: u64,
    lp_supply: u64,
    fee_config: &FeeConfig,
    inbound_tax: &TransferFeeConfig,
) -> Result<ZapInResult, MathError> {
    if reserve_in == 0 || reserve_out == 0 || lp_supply == 0 {
        return Err(MathError::InsufficientLiquidity);
    }
    if amount_in_total == 0 {
        return Err(MathError::InsufficientInputAmount);
    }

    let inbound_transfer_fee = calculate_transfer_fee(amount_in_total, inbound_tax)?;
    let net_amount_in = calculate_net_received(amount_in_total, inbound_tax)?;
    if net_amount_in < 2 {
        return Err(MathError::InsufficientInputAmount);
    }

    // Ensure raw Vault A cannot overflow u64 when net_amount_in arrives.
    let _vault_headroom = reserve_in
        .checked_add(net_amount_in)
        .ok_or(MathError::Overflow)?;

    let max_swap = net_amount_in - 1;
    let seed = solve_zap_in_swap_amount_with_buckets(reserve_in, net_amount_in, fee_config)?
        .clamp(1, max_swap);

    let mut best: Option<ZapInResult> = None;
    let mut any_swap_succeeded = false;
    let mut last_dust_err = MathError::ZeroLiquidityMinted;

    let mut eval_and_record = |s: u64| -> Result<(bool, bool), MathError> {
        let eval = evaluate_zap_in_split(
            s,
            amount_in_total,
            inbound_transfer_fee,
            net_amount_in,
            reserve_in,
            reserve_out,
            lp_supply,
            fee_config,
            &mut best,
        )?;
        match eval {
            SplitEval::SwapDust(e) => {
                last_dust_err = e;
                Ok((false, false))
            }
            SplitEval::Evaluated {
                lp_from_in,
                lp_from_paired,
            } => {
                any_swap_succeeded = true;
                Ok((true, lp_from_paired >= lp_from_in))
            }
        }
    };

    // Bracket the unimodal discrete crossing point (smallest `s` with `lp_from_paired >= lp_from_in`)
    // exponentially from the continuous `U256` seed, then binary search.
    let (_, seed_crossed) = eval_and_record(seed)?;
    let (mut lo, mut hi) = if seed_crossed {
        let mut cur_hi = seed;
        let mut cur_lo = 1u64;
        let mut step = 1u64;
        while cur_hi > 1 {
            let probe = cur_hi.saturating_sub(step).max(1);
            let (_, crossed) = eval_and_record(probe)?;
            if !crossed {
                cur_lo = probe.saturating_add(1).min(cur_hi);
                break;
            }
            cur_hi = probe;
            if probe == 1 {
                cur_lo = 1;
                break;
            }
            step = step.saturating_mul(2);
        }
        (cur_lo, cur_hi)
    } else {
        let mut cur_lo = seed.saturating_add(1).min(max_swap);
        let mut cur_hi = max_swap;
        let mut step = 1u64;
        let mut cur = seed;
        while cur < max_swap {
            let probe = cur.saturating_add(step).min(max_swap);
            let (_, crossed) = eval_and_record(probe)?;
            if crossed {
                cur_hi = probe;
                break;
            }
            cur = probe;
            cur_lo = cur.saturating_add(1).min(max_swap);
            if probe == max_swap {
                break;
            }
            step = step.saturating_mul(2);
        }
        (cur_lo, cur_hi)
    };

    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (_, crossed) = eval_and_record(mid)?;
        if crossed {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    let s_cross = lo;

    // Inspect local integer neighborhoods around `s_cross` and `seed` to guarantee exact
    // global integer optimality even across 1-unit fee-step boundaries.
    for center in [s_cross, seed] {
        let win_lo = center.saturating_sub(4).max(1);
        let win_hi = center.saturating_add(4).min(max_swap);
        for cand in win_lo..=win_hi {
            let _ = eval_and_record(cand)?;
        }
    }

    best.ok_or(if any_swap_succeeded {
        MathError::ZeroLiquidityMinted
    } else {
        last_dust_err
    })
}

/// Executes a symmetric single-transfer Native Atomic Zap-Out: burns `lp_burn` LP shares,
/// withdraws proportional `(desired, paired)` shares (`floor`), virtually swaps the `paired`
/// share into `desired` inside pool state without touching the paired vault, and applies
/// the single outbound Token-2022 transfer tax `outbound_tax`.
pub fn solve_zap_out(
    lp_burn: u64,
    reserve_desired: u64,
    reserve_paired: u64,
    lp_supply: u64,
    fee_config: &FeeConfig,
    outbound_tax: &TransferFeeConfig,
) -> Result<ZapOutResult, MathError> {
    fee_config.validate()?;
    let withdrawal = withdraw_liquidity_floor(lp_burn, reserve_desired, reserve_paired, lp_supply)?;

    let withdrawn_desired = withdrawal.token_0_amount;
    let withdrawn_paired = withdrawal.token_1_amount;
    let rem_desired = withdrawal.new_reserve_0;
    let rem_paired = withdrawal.new_reserve_1;
    let new_lp_supply = withdrawal.new_lp_supply;

    let (
        swapped_desired,
        trade_fee_paired,
        protocol_fee_paired,
        fund_fee_paired,
        creator_fee_paired,
        new_reserve_desired,
        new_reserve_paired,
    ) = if withdrawn_paired == 0 {
        (0u64, 0u64, 0u64, 0u64, 0u64, rem_desired, rem_paired)
    } else {
        match swap_base_input(withdrawn_paired, rem_paired, rem_desired, fee_config) {
            Ok(swap) => (
                swap.amount_out,
                swap.trade_fee,
                swap.protocol_fee,
                swap.fund_fee,
                swap.creator_fee,
                swap.new_reserve_out,
                swap.new_reserve_in,
            ),
            // On extreme decimal-mismatch micro-withdrawals where withdrawn_paired is dust
            // wholly absorbed by minimum fees or rounds to 0 output, retain withdrawn_paired
            // inside the pool reserve so the pool is strictly favored without reverting valid exits.
            Err(MathError::InsufficientInputAmount | MathError::ZeroSwapOutput) => {
                let retained_paired = rem_paired
                    .checked_add(withdrawn_paired)
                    .ok_or(MathError::Overflow)?;
                (0u64, 0u64, 0u64, 0u64, 0u64, rem_desired, retained_paired)
            }
            Err(e) => return Err(e),
        }
    };

    let gross_amount_out = withdrawn_desired
        .checked_add(swapped_desired)
        .ok_or(MathError::Overflow)?;
    if gross_amount_out == 0 {
        return Err(MathError::ZeroSwapOutput);
    }

    let outbound_transfer_fee = calculate_transfer_fee(gross_amount_out, outbound_tax)?;
    let net_amount_out = calculate_net_received(gross_amount_out, outbound_tax)?;
    if net_amount_out == 0 {
        return Err(MathError::ZeroSwapOutput);
    }

    assert_lp_value_non_decreasing(
        reserve_desired,
        reserve_paired,
        lp_supply,
        new_reserve_desired,
        new_reserve_paired,
        new_lp_supply,
    )?;

    Ok(ZapOutResult {
        lp_burned: lp_burn,
        withdrawn_desired,
        withdrawn_paired,
        swapped_desired,
        gross_amount_out,
        outbound_transfer_fee,
        net_amount_out,
        trade_fee_paired,
        protocol_fee_paired,
        fund_fee_paired,
        creator_fee_paired,
        new_reserve_desired,
        new_reserve_paired,
        new_lp_supply,
    })
}

/// Solves for the minimal `lp_burn` (`1..=lp_supply - MINIMUM_LIQUIDITY`) whose single-transfer
/// [`solve_zap_out`] delivers `net_amount_out >= target_net_out`.
pub fn solve_zap_out_exact_out(
    target_net_out: u64,
    reserve_desired: u64,
    reserve_paired: u64,
    lp_supply: u64,
    fee_config: &FeeConfig,
    outbound_tax: &TransferFeeConfig,
) -> Result<ZapOutResult, MathError> {
    if target_net_out == 0 {
        return Err(MathError::InsufficientOutputAmount);
    }
    if lp_supply <= MINIMUM_LIQUIDITY {
        return Err(MathError::InsufficientLiquidity);
    }
    let max_burn = lp_supply - MINIMUM_LIQUIDITY;

    let max_res = solve_zap_out(
        max_burn,
        reserve_desired,
        reserve_paired,
        lp_supply,
        fee_config,
        outbound_tax,
    )?;
    if max_res.net_amount_out < target_net_out {
        return Err(MathError::InsufficientLiquidity);
    }

    let mut lo = 1u64;
    let mut hi = max_burn;
    let mut best = max_res;

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        match solve_zap_out(
            mid,
            reserve_desired,
            reserve_paired,
            lp_supply,
            fee_config,
            outbound_tax,
        ) {
            Ok(res) if res.net_amount_out >= target_net_out => {
                best = res;
                if mid == 1 {
                    break;
                }
                hi = mid - 1;
            }
            _ => {
                lo = match mid.checked_add(1) {
                    Some(next) => next,
                    None => break,
                };
            }
        }
    }

    Ok(best)
}

/// Simulates an optimal two-transfer external router Zap-In (swap surplus A -> receive B out of
/// Vault B paying `paired_tax` -> deposit remaining A + received B back into vaults paying
/// `inbound_tax` and `paired_tax` a second time).
///
/// Used to verify Blueprint Section 2.3's `+2.06%` LP advantage of native single-transfer Zap.
pub fn simulate_external_router_zap_in(
    amount_in_total: u64,
    reserve_in: u64,
    reserve_out: u64,
    lp_supply: u64,
    fee_config: &FeeConfig,
    inbound_tax: &TransferFeeConfig,
    paired_tax: &TransferFeeConfig,
) -> Result<ExternalRouterZapInResult, MathError> {
    fee_config.validate()?;
    inbound_tax.validate()?;
    paired_tax.validate()?;

    if reserve_in == 0 || reserve_out == 0 || lp_supply == 0 {
        return Err(MathError::InsufficientLiquidity);
    }
    if amount_in_total < 2 {
        return Err(MathError::InsufficientInputAmount);
    }
    if paired_tax.transfer_fee_basis_points == MAX_TRANSFER_FEE_BASIS_POINTS
        && paired_tax.maximum_fee == u64::MAX
    {
        return Err(MathError::ZeroLiquidityMinted);
    }

    let total_rate = fee_config.total_fee_rate()?;
    let non_lp_rate = fee_config.non_lp_fee_rate()?;
    let a_net_approx = calculate_net_received(amount_in_total, inbound_tax)?;
    if a_net_approx < 2 {
        return Err(MathError::InsufficientInputAmount);
    }

    // Solve continuous optimal external router vault-input swap slice s_in where B suffers
    // double transfer taxation (1 - t_b)^2:
    // ((1 - t_b)^2 * (1 - f_total) * (1 - f_out)) * s_in^2
    //   + ((1 - f_out)? no: [1 + (1 - t_b)^2 * (1 - f_total)] * R_a) * s_in
    //   - R_a * A_net = 0
    let bps_denom = U256::from_u64(10_000);
    let one_minus_tb =
        U256::from_u64((10_000u64).saturating_sub(paired_tax.transfer_fee_basis_points as u64));
    let tb_sq = one_minus_tb.try_mul(one_minus_tb)?; // out of 10^8
    let tb_denom_sq = bps_denom.try_mul(bps_denom)?; // 10^8

    let fee_denom = U256::from_u64(FEE_RATE_DENOMINATOR);
    let c_total = U256::from_u64(FEE_RATE_DENOMINATOR - total_rate);
    let c_out = U256::from_u64(FEE_RATE_DENOMINATOR - non_lp_rate);

    // Let M = 10^8 * FEE_RATE_DENOMINATOR, g_num = tb_sq * c_total (out of M).
    // Quadratic: (g_num * c_out) * s^2 + fee_denom * (M + g_num) * R_a * s - M * fee_denom * R_a * A_net = 0
    let m = tb_denom_sq.try_mul(fee_denom)?;
    let g_num = tb_sq.try_mul(c_total)?;
    let r = U256::from_u64(reserve_in);
    let a = U256::from_u64(a_net_approx);

    let quad_a = g_num.try_mul(c_out)?;
    let swap_net_target = if quad_a.is_zero() {
        1u64
    } else {
        let b_factor = m.try_add(g_num)?;
        let fee_d_sq = fee_denom.try_mul(fee_denom)?;
        let term1 = U256::from_u64(4)
            .try_mul(quad_a)?
            .try_mul(m)?
            .try_mul(fee_denom)?
            .try_mul(a)?;
        let term2 = fee_d_sq.try_mul(b_factor)?.try_mul(b_factor)?.try_mul(r)?;
        let radicand = r.try_mul(term1.try_add(term2)?)?;
        let root = isqrt_u256(radicand);
        let subtrahend = fee_denom.try_mul(b_factor)?.try_mul(r)?;
        let denom = U256::from_u64(2).try_mul(quad_a)?;
        root.try_sub(subtrahend)?.try_div(denom)?.as_u64()?
    };

    let swap_gross_in = calculate_gross_amount_for_net(swap_net_target.max(1), inbound_tax)?
        .min(amount_in_total - 1);
    let deposit_gross_in = amount_in_total
        .checked_sub(swap_gross_in)
        .ok_or(MathError::Underflow)?;

    // Leg 1: External swap A -> B (inbound tax on A, pool swap, 1st outbound tax on B).
    let swap_net_in = calculate_net_received(swap_gross_in, inbound_tax)?;
    let swap_res = swap_base_input(swap_net_in, reserve_in, reserve_out, fee_config)?;
    let helper_paired_received = calculate_net_received(swap_res.amount_out, paired_tax)?;

    // Leg 2: External dual-sided deposit (inbound tax on remaining A, 2nd inbound tax on B).
    let vault_a_deposited = calculate_net_received(deposit_gross_in, inbound_tax)?;
    let vault_paired_re_deposited = calculate_net_received(helper_paired_received, paired_tax)?;

    let dep = deposit_exact_tokens_floor(
        vault_a_deposited,
        vault_paired_re_deposited,
        swap_res.new_reserve_in,
        swap_res.new_reserve_out,
        lp_supply,
    )?;

    Ok(ExternalRouterZapInResult {
        amount_in_total,
        swap_gross_in,
        deposit_gross_in,
        helper_paired_received,
        vault_paired_re_deposited,
        lp_minted: dep.lp_minted,
        new_reserve_in: dep.new_reserve_0,
        new_reserve_out: dep.new_reserve_1,
        new_lp_supply: dep.new_lp_supply,
    })
}
