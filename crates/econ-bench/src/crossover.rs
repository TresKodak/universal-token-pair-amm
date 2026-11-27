//! Liquidity Fragmentation Crossover Curve (Strategic Caveat 1 — Blueprint Page 6).
//!
//! Solves and tabulates the exact minimum bilateral `A / B` pool TVL required for direct
//! constant-product routing to beat a two-hop `A -> SOL -> B` route through deep `$1M`,
//! `$5M`, and `$10M` intermediate `SOL` pools across `$100`, `$500`, `$1,000`, and `$2,500`
//! trade sizes, providing both:
//! 1. Exact closed-form routing-readiness threshold formulas for the Pair Creation Wizard (`TRE-33`).
//! 2. Exact discrete `u64` integer binary-search verification via `amm-math`.

use amm_math::{swap_base_input_with_transfer_fees, MathError};

use crate::execution_cost::{PairArchetype, USD_DECIMALS_SCALE};

/// Deep intermediate `SOL` pool TVLs evaluated in the crossover matrix (`$1M`, `$5M`, `$10M`).
pub const CROSSOVER_SOL_POOL_TVLS_USD: [u64; 3] = [1_000_000, 5_000_000, 10_000_000];

/// Benchmark retail and mid-sized trade sizes (`$100`, `$500`, `$1,000`, `$2,500`).
pub const CROSSOVER_TRADE_SIZES_USD: [u64; 4] = [100, 500, 1_000, 2_500];

/// Result of solving the minimum bilateral `A / B` pool liquidity needed to beat `A -> SOL -> B`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CrossoverPoint {
    pub archetype: PairArchetype,
    pub sol_pool_tvl_usd: u64,
    pub trade_size_usd: u64,
    /// Closed-form continuous minimum single-side reserve `R_AB*` (in USD).
    pub closed_form_min_side_reserve_usd: f64,
    /// Closed-form continuous minimum symmetric bilateral TVL `TVL_AB* = 2 * R_AB*` (in USD).
    pub closed_form_min_tvl_usd: f64,
    /// Exact minimal integer single-side reserve (in raw 6-decimal USD base units) where
    /// `amm-math` direct `net_user_amount_out > two_hop.net_user_amount_out`.
    pub integer_min_side_reserve_units: u64,
    /// Exact integer-verified minimum symmetric bilateral TVL in USD (`2 * min_side_units / scale`).
    pub integer_min_tvl_usd: f64,
    /// Required bilateral `A / B` TVL expressed as a percentage of one intermediate `SOL` pool's TVL.
    pub pct_of_sol_pool_tvl: f64,
    /// Two-hop execution cost in bps at `(sol_pool_tvl_usd, trade_size_usd)` (the break-even ceiling).
    pub break_even_cost_bps: f64,
}

/// Closed-form routing-readiness threshold solver for arbitrary (possibly asymmetric) intermediate
/// pools `(hop1_side_reserve_usd, hop1_fee_rate)` and `(hop2_side_reserve_usd, hop2_fee_rate)`.
///
/// ### Exact Pair Creation Wizard (`TRE-33`) Formula
/// Given pre-tax trade size `\Delta x` (in USD), Token A inbound transfer tax `t_a`,
/// Hop 1 (`A / SOL`) quote-equivalent reserve `R_1` & swap fee `f_1`,
/// Hop 2 (`SOL / B`) quote-equivalent reserve `R_2` & swap fee `f_2`,
/// and candidate direct `A / B` pool swap fee `f_d`:
///
/// ```text
/// a       = (1 - t_a) * \Delta x
/// y_sol   = (R_1 * (1 - f_1) * a) / (R_1 + (1 - f_1) * a)
/// y_2hop  = (R_2 * (1 - f_2) * y_sol) / (R_2 + (1 - f_2) * y_sol)
/// a_d     = (1 - f_d) * a
/// ```
///
/// Direct `A / B` beats Two-Hop `A -> SOL -> B` at trade size `\Delta x` iff `a_d > y_2hop` and
/// single-side reserve `R_AB >= R_AB*(\Delta x)`:
///
/// ```text
/// R_AB*(\Delta x)   = (a_d * y_2hop) / (a_d - y_2hop)
/// TVL_AB*(\Delta x) = 2 * R_AB*(\Delta x)
/// ```
///
/// When both intermediate SOL pools have equal symmetric `TVL_SOL = 2 * R_SOL` and fee `f_h`,
/// this reduces to the closed-form harmonic threshold:
///
/// ```text
/// \Delta\phi        = 1 / (1 - f_h)^2 - 1 / (1 - f_d)
/// TVL_AB*(\Delta x) = (2 * a) / (\Delta\phi + (2 * (2 - f_h) * a) / ((1 - f_h) * TVL_SOL))
/// ```
///
/// Returns `Some(min_side_reserve_usd)` when finite, or `None` if `a_d <= y_2hop` (meaning the
/// direct pool's fee tier is too high to beat the two-hop route at `\Delta x` at any finite TVL).
pub fn closed_form_min_bilateral_side_reserve_usd(
    trade_size_usd: f64,
    inbound_tax_rate: f64,
    direct_fee_rate: f64,
    hop1_side_reserve_usd: f64,
    hop1_fee_rate: f64,
    hop2_side_reserve_usd: f64,
    hop2_fee_rate: f64,
) -> Option<f64> {
    if trade_size_usd <= 0.0
        || hop1_side_reserve_usd <= 0.0
        || hop2_side_reserve_usd <= 0.0
        || !(0.0..1.0).contains(&inbound_tax_rate)
        || !(0.0..1.0).contains(&direct_fee_rate)
        || !(0.0..1.0).contains(&hop1_fee_rate)
        || !(0.0..1.0).contains(&hop2_fee_rate)
    {
        return None;
    }

    let a = (1.0 - inbound_tax_rate) * trade_size_usd;
    let c1_a = (1.0 - hop1_fee_rate) * a;
    let y_sol = (hop1_side_reserve_usd * c1_a) / (hop1_side_reserve_usd + c1_a);

    let c2_ysol = (1.0 - hop2_fee_rate) * y_sol;
    let y_2hop = (hop2_side_reserve_usd * c2_ysol) / (hop2_side_reserve_usd + c2_ysol);

    let a_d = (1.0 - direct_fee_rate) * a;
    if a_d <= y_2hop {
        return None;
    }

    Some((a_d * y_2hop) / (a_d - y_2hop))
}

/// Symmetric SOL-pool closed-form convenience wrapper returning `TVL_AB* = 2 * R_AB*` in USD.
pub fn closed_form_symmetric_crossover_tvl_usd(
    trade_size_usd: f64,
    inbound_tax_rate: f64,
    direct_fee_rate: f64,
    sol_pool_tvl_usd: f64,
    sol_hop_fee_rate: f64,
) -> Option<f64> {
    let r_sol = 0.5 * sol_pool_tvl_usd;
    closed_form_min_bilateral_side_reserve_usd(
        trade_size_usd,
        inbound_tax_rate,
        direct_fee_rate,
        r_sol,
        sol_hop_fee_rate,
        r_sol,
        sol_hop_fee_rate,
    )
    .map(|r_ab| 2.0 * r_ab)
}

/// Solves the exact discrete `u64` minimum single-side reserve (in raw `decimals_scale` units)
/// at which `amm-math`'s `swap_base_input_with_transfer_fees` on the direct `A / B` pool strictly
/// exceeds (`>= two_hop_net_out + 1` or ties-and-beats `>= two_hop_net_out`) the two-hop `A -> SOL -> B`
/// net user output.
///
/// Uses strict superiority (`direct.net_user_amount_out > two_hop.net_user_amount_out`) so
/// aggregators strictly prefer the direct bilateral pool by at least 1 base unit.
pub fn solve_crossover_point(
    archetype: PairArchetype,
    sol_pool_tvl_usd: u64,
    trade_size_usd: u64,
    decimals_scale: u64,
) -> Result<CrossoverPoint, MathError> {
    let sol_side_reserve = (sol_pool_tvl_usd / 2)
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;
    let gross_in = trade_size_usd
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;

    let direct_fee = archetype.direct_fee_config()?;
    let hop_fee = archetype.two_hop_leg_fee_config()?;
    let tax_a = archetype.token_a_tax();
    let tax_b = archetype.token_b_tax();
    let tax_sol = archetype.hub_sol_tax();

    // Evaluate fixed 2-hop output through the deep SOL pools:
    let hop1 = swap_base_input_with_transfer_fees(
        gross_in,
        sol_side_reserve,
        sol_side_reserve,
        &hop_fee,
        &tax_a,
        &tax_sol,
    )?;
    let hop2 = swap_base_input_with_transfer_fees(
        hop1.net_user_amount_out,
        sol_side_reserve,
        sol_side_reserve,
        &hop_fee,
        &tax_sol,
        &tax_b,
    )?;
    let target_two_hop_out = hop2.net_user_amount_out;

    // Monotone binary search for minimal `r_ab` where `direct.net_user_amount_out > target_two_hop_out`.
    let mut lo: u64 = 1;
    let mut hi: u64 = sol_side_reserve
        .saturating_mul(20)
        .max(1_000_000 * decimals_scale);

    // Ensure upper bound beats 2-hop:
    loop {
        let probe =
            swap_base_input_with_transfer_fees(gross_in, hi, hi, &direct_fee, &tax_a, &tax_b)?;
        if probe.net_user_amount_out > target_two_hop_out {
            break;
        }
        hi = hi.checked_mul(2).ok_or(MathError::Overflow)?;
    }

    let mut min_side_units = hi;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let ok = match swap_base_input_with_transfer_fees(
            gross_in,
            mid,
            mid,
            &direct_fee,
            &tax_a,
            &tax_b,
        ) {
            Ok(q) => q.net_user_amount_out > target_two_hop_out,
            Err(_) => false,
        };
        if ok {
            min_side_units = mid;
            if mid == 1 {
                break;
            }
            hi = mid - 1;
        } else {
            lo = match mid.checked_add(1) {
                Some(v) => v,
                None => break,
            };
        }
    }

    let direct_fee_rate = (direct_fee.total_fee_rate()? as f64) / 1_000_000.0;
    let hop_fee_rate = (hop_fee.total_fee_rate()? as f64) / 1_000_000.0;
    let inbound_tax_rate = (tax_a.transfer_fee_basis_points as f64) / 10_000.0;

    let closed_form_min_tvl_usd = closed_form_symmetric_crossover_tvl_usd(
        trade_size_usd as f64,
        inbound_tax_rate,
        direct_fee_rate,
        sol_pool_tvl_usd as f64,
        hop_fee_rate,
    )
    .ok_or(MathError::InvalidFeeRate)?;
    let closed_form_min_side_reserve_usd = 0.5 * closed_form_min_tvl_usd;

    let integer_min_tvl_usd = 2.0 * (min_side_units as f64) / (decimals_scale as f64);
    let pct_of_sol_pool_tvl = (integer_min_tvl_usd / (sol_pool_tvl_usd as f64)) * 100.0;
    let break_even_cost_bps =
        ((gross_in - target_two_hop_out) as f64) * 10_000.0 / (gross_in as f64);

    Ok(CrossoverPoint {
        archetype,
        sol_pool_tvl_usd,
        trade_size_usd,
        closed_form_min_side_reserve_usd,
        closed_form_min_tvl_usd,
        integer_min_side_reserve_units: min_side_units,
        integer_min_tvl_usd,
        pct_of_sol_pool_tvl,
        break_even_cost_bps,
    })
}

/// Runs the full `4 archetypes x 3 SOL pool depths ($1M, $5M, $10M) x 4 trade sizes ($100..$2,500)`
/// Liquidity Fragmentation Crossover suite (`48` deterministic cells).
pub fn run_crossover_suite() -> Result<Vec<CrossoverPoint>, MathError> {
    let mut points = Vec::with_capacity(
        PairArchetype::ALL.len()
            * CROSSOVER_SOL_POOL_TVLS_USD.len()
            * CROSSOVER_TRADE_SIZES_USD.len(),
    );
    for archetype in PairArchetype::ALL {
        for sol_tvl in CROSSOVER_SOL_POOL_TVLS_USD {
            for trade_usd in CROSSOVER_TRADE_SIZES_USD {
                points.push(solve_crossover_point(
                    archetype,
                    sol_tvl,
                    trade_usd,
                    USD_DECIMALS_SCALE,
                )?);
            }
        }
    }
    Ok(points)
}
