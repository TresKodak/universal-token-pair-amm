//! Native Single-Transfer Atomic Zap-In & Jupiter Metis 30-Minute Survival Gauge
//! (Blueprint Section 2.3 Page 11 & Section 4.1 Item 6 Page 17).
//!
//! 1. **Native Atomic Zap Benchmark:** Verifies `$10,000` single-sided Zap-In into a `$200,000`
//!    TVL pool (`$100,000` per side, `0.25%` swap fee, `2% / 2%` Token-2022 transfer taxes) via
//!    `amm_math::solve_zap_in` vs `amm_math::simulate_external_router_zap_in`:
//!    `4.7795%` vs `4.6828%` minted LP share of initial LP supply (`+2.06%` more LP tokens),
//!    with Vault B completely untouched (`new_reserve_out == reserve_out`).
//! 2. **Jupiter Metis 30-Minute Survival Gauge:** Solves exact closed-form and discrete `amm-math`
//!    minimum pool reserve depths required to clear Metis's two 30-minute routing rules:
//!    - **Rule 1:** `< 30%` loss on a `$500` buy-and-sell round-trip against resting pool state.
//!    - **Rule 2:** `< 20%` price-impact delta comparing a `$1,000` buy vs a `$500` buy.

use amm_math::{
    calculate_initial_liquidity, deposit_exact_tokens_floor, mul_div_floor,
    simulate_external_router_zap_in, solve_zap_in, swap_base_input,
    swap_base_input_with_transfer_fees, FeeConfig, MathError, TransferFeeConfig,
};

use crate::execution_cost::USD_DECIMALS_SCALE;

/// Canonical Blueprint Section 2.3 Zap-In benchmark result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ZapBenchmarkRow {
    pub pool_tvl_usd: u64,
    pub zap_in_usd: u64,
    pub swap_fee_bps: u16,
    pub token_a_tax_bps: u16,
    pub token_b_tax_bps: u16,
    pub initial_lp_supply: u64,
    pub native_lp_minted: u64,
    pub external_lp_minted: u64,
    /// Native minted LP tokens as `%` of initial LP supply (`4.7795%` in headline scenario).
    pub native_share_of_initial_pct: f64,
    /// External router minted LP tokens as `%` of initial LP supply (`4.6828%` in headline scenario).
    pub external_share_of_initial_pct: f64,
    /// Integer parts-per-million (`100% = 1_000_000`) of initial LP supply (`47_795` vs `46_828`).
    pub native_share_of_initial_ppm: u64,
    pub external_share_of_initial_ppm: u64,
    /// Post-issuance diluted pool ownership `%` (`lp_minted / (initial_lp_supply + lp_minted)`).
    pub native_post_deposit_ownership_pct: f64,
    pub external_post_deposit_ownership_pct: f64,
    /// Percentage gain in minted LP tokens (`(native - external) / external * 100`, `+2.06%`).
    pub lp_gain_pct: f64,
    /// Floored basis-point gain (`206 bps`).
    pub lp_gain_bps: u64,
    /// Confirms Vault B saw zero outbound/inbound token transfers (`new_reserve_out == reserve_out`).
    pub vault_b_untouched: bool,
}

/// Executes a single Native Single-Transfer Atomic Zap vs External Two-Transfer Router Zap benchmark.
pub fn simulate_zap_benchmark_row(
    pool_tvl_usd: u64,
    zap_in_usd: u64,
    swap_fee_bps: u16,
    token_a_tax_bps: u16,
    token_b_tax_bps: u16,
) -> Result<ZapBenchmarkRow, MathError> {
    let side_reserve = (pool_tvl_usd / 2)
        .checked_mul(USD_DECIMALS_SCALE)
        .ok_or(MathError::Overflow)?;
    let zap_in_units = zap_in_usd
        .checked_mul(USD_DECIMALS_SCALE)
        .ok_or(MathError::Overflow)?;

    let init = calculate_initial_liquidity(side_reserve, side_reserve)?;
    let lp_supply = init.total_lp_supply;
    let fee_cfg = FeeConfig::from_bps(swap_fee_bps, 0, 0, 0)?;
    let tax_a = TransferFeeConfig::new(token_a_tax_bps, u64::MAX)?;
    let tax_b = TransferFeeConfig::new(token_b_tax_bps, u64::MAX)?;

    let native = solve_zap_in(
        zap_in_units,
        side_reserve,
        side_reserve,
        lp_supply,
        &fee_cfg,
        &tax_a,
    )?;
    let external = simulate_external_router_zap_in(
        zap_in_units,
        side_reserve,
        side_reserve,
        lp_supply,
        &fee_cfg,
        &tax_a,
        &tax_b,
    )?;

    // Neighborhood sweep around `external.swap_gross_in` to confirm optimal discrete external split:
    let mut best_external_lp = external.lp_minted;
    for delta in -250i64..=250i64 {
        let cand_i128 = (external.swap_gross_in as i128) + (delta as i128);
        if cand_i128 <= 0 || cand_i128 >= (zap_in_units as i128) {
            continue;
        }
        let cand_swap = cand_i128 as u64;
        let cand_dep = zap_in_units - cand_swap;
        let Ok(net_swap_a) = amm_math::calculate_net_received(cand_swap, &tax_a) else {
            continue;
        };
        let Ok(sw) = swap_base_input(net_swap_a, side_reserve, side_reserve, &fee_cfg) else {
            continue;
        };
        let Ok(b_wallet) = amm_math::calculate_net_received(sw.amount_out, &tax_b) else {
            continue;
        };
        let Ok(a_vault) = amm_math::calculate_net_received(cand_dep, &tax_a) else {
            continue;
        };
        let Ok(b_vault) = amm_math::calculate_net_received(b_wallet, &tax_b) else {
            continue;
        };
        if let Ok(dep) = deposit_exact_tokens_floor(
            a_vault,
            b_vault,
            sw.new_reserve_in,
            sw.new_reserve_out,
            lp_supply,
        ) {
            best_external_lp = best_external_lp.max(dep.lp_minted);
        }
    }

    let native_share_ppm =
        mul_div_floor(native.lp_minted as u128, 1_000_000, lp_supply as u128)? as u64;
    let external_share_ppm =
        mul_div_floor(best_external_lp as u128, 1_000_000, lp_supply as u128)? as u64;

    let lp_gain_bps = if native.lp_minted >= best_external_lp {
        mul_div_floor(
            (native.lp_minted - best_external_lp) as u128,
            10_000,
            best_external_lp as u128,
        )? as u64
    } else {
        0
    };

    let native_share_of_initial_pct = (native.lp_minted as f64) * 100.0 / (lp_supply as f64);
    let external_share_of_initial_pct = (best_external_lp as f64) * 100.0 / (lp_supply as f64);
    let native_post_deposit_ownership_pct =
        (native.lp_minted as f64) * 100.0 / ((lp_supply + native.lp_minted) as f64);
    let external_post_deposit_ownership_pct =
        (best_external_lp as f64) * 100.0 / ((lp_supply + best_external_lp) as f64);
    let lp_gain_pct =
        ((native.lp_minted as f64) - (best_external_lp as f64)) * 100.0 / (best_external_lp as f64);

    Ok(ZapBenchmarkRow {
        pool_tvl_usd,
        zap_in_usd,
        swap_fee_bps,
        token_a_tax_bps,
        token_b_tax_bps,
        initial_lp_supply: lp_supply,
        native_lp_minted: native.lp_minted,
        external_lp_minted: best_external_lp,
        native_share_of_initial_pct,
        external_share_of_initial_pct,
        native_share_of_initial_ppm: native_share_ppm,
        external_share_of_initial_ppm: external_share_ppm,
        native_post_deposit_ownership_pct,
        external_post_deposit_ownership_pct,
        lp_gain_pct,
        lp_gain_bps,
        vault_b_untouched: native.new_reserve_out == side_reserve,
    })
}

/// Runs the headline Blueprint Section 2.3 Zap benchmark (`2%/2%` tax -> `+2.06%` LP tokens)
/// alongside tax-rate sensitivity (`0%`, `1%`, `2%`, `5%`).
pub fn run_zap_benchmark_suite() -> Result<Vec<ZapBenchmarkRow>, MathError> {
    let tax_tiers_bps = [0u16, 100, 200, 500];
    let mut rows = Vec::with_capacity(tax_tiers_bps.len());
    for tax_bps in tax_tiers_bps {
        rows.push(simulate_zap_benchmark_row(
            200_000, 10_000, 25, tax_bps, tax_bps,
        )?);
    }
    Ok(rows)
}

/// Evaluation of Jupiter Metis's 30-minute market-retention checks at a specific pool reserve depth.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MetisEvaluation {
    /// Resting `$500` buy -> sell round-trip fractional loss `($500 - sell_out) / $500`.
    pub round_trip_500_loss: f64,
    /// Unit-price markup delta `(p_1000 - p_500) / p_500 = (2 * out_500 / out_1000) - 1`.
    pub unit_price_delta_1000_vs_500: f64,
    /// Rate-degradation delta `1 - out_1000 / (2 * out_500) = 1 - p_500 / p_1000`.
    pub rate_degradation_1000_vs_500: f64,
    /// Rule 1 passes (`round_trip_500_loss < 0.30`).
    pub passes_rule1_round_trip: bool,
    /// Rule 2 passes under unit-price impact `(p_1000 - p_500) / p_500 < 0.20`.
    pub passes_rule2_unit_price_delta: bool,
    /// Rule 2 passes under rate degradation `1 - out_1000 / (2 * out_500) < 0.20`.
    pub passes_rule2_rate_degradation: bool,
    /// Metis permissive retention (`passes_rule1_round_trip || passes_rule2_unit_price_delta`).
    pub passes_metis_or: bool,
    /// Wizard recommended safe retention (`passes_rule1_round_trip && passes_rule2_unit_price_delta`).
    pub passes_both_and: bool,
}

/// Solved minimum reserve depths for a fee/tax configuration under Jupiter Metis's 30-minute filter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MetisSurvivalThresholdRow {
    pub label: &'static str,
    pub pool_fee_bps: u16,
    pub quote_tax_bps: u16,
    pub base_tax_bps: u16,
    /// Closed-form single-side quote reserve (USD) for Rule 1 (`< 30%` `$500` round-trip loss),
    /// or `None` when four-leg transfer taxes + two-leg pool fees alone exceed `30%`.
    pub rule1_closed_form_side_usd: Option<f64>,
    /// Exact `amm-math` integer-solved single-side quote reserve (USD) for Rule 1 (`None` if impossible).
    pub rule1_integer_side_usd: Option<f64>,
    /// Exact `amm-math` symmetric TVL (`2 * side_usd`) for Rule 1 (`None` if impossible).
    pub rule1_integer_tvl_usd: Option<f64>,
    /// Closed-form single-side quote reserve (USD) for Rule 2 (`(p_1000 - p_500)/p_500 < 20%`).
    pub rule2_unit_price_side_usd: f64,
    /// Exact `amm-math` integer-solved single-side quote reserve (USD) for Rule 2 (`(p_1000 - p_500)/p_500 < 20%`).
    pub rule2_integer_side_usd: f64,
    /// Exact `amm-math` symmetric TVL (`2 * side_usd`) for Rule 2 (`(p_1000 - p_500)/p_500 < 20%`).
    pub rule2_integer_tvl_usd: f64,
    /// Exact `amm-math` symmetric TVL (`2 * side_usd`) for Rule 2 rate degradation (`1 - out_1000/(2*out_500) < 20%`).
    pub rule2_rate_deg_integer_tvl_usd: f64,
    /// Minimum symmetric TVL (USD) to survive Metis (`Rule 1 OR Rule 2` under unit-price delta).
    pub metis_or_survival_tvl_usd: f64,
    /// Recommended Wizard Safe Floor TVL (`Rule 1 AND Rule 2`, falling back to `Rule 2` when Rule 1 is tax-impossible).
    pub wizard_recommended_tvl_usd: f64,
}

/// Evaluates Jupiter Metis's two 30-minute routing checks against a resting pool snapshot
/// `(side_reserve_units, side_reserve_units)` using `amm-math` exact integer swaps.
pub fn evaluate_metis_at_reserve(
    side_reserve_units: u64,
    fee_cfg: &FeeConfig,
    quote_tax: &TransferFeeConfig,
    base_tax: &TransferFeeConfig,
    decimals_scale: u64,
) -> Result<MetisEvaluation, MathError> {
    let buy_500_in = 500u64
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;
    let buy_1000_in = 1_000u64
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;

    // Rule 1: Resting-snapshot $500 Quote -> Base quote followed by resting-snapshot Base -> Quote quote.
    let buy_500 = swap_base_input_with_transfer_fees(
        buy_500_in,
        side_reserve_units,
        side_reserve_units,
        fee_cfg,
        quote_tax,
        base_tax,
    )?;
    let sell_back = swap_base_input_with_transfer_fees(
        buy_500.net_user_amount_out,
        side_reserve_units,
        side_reserve_units,
        fee_cfg,
        base_tax,
        quote_tax,
    )?;

    // Rule 2: Resting-snapshot $1,000 Quote -> Base quote compared against $500 Quote -> Base quote.
    let buy_1000 = swap_base_input_with_transfer_fees(
        buy_1000_in,
        side_reserve_units,
        side_reserve_units,
        fee_cfg,
        quote_tax,
        base_tax,
    )?;

    let out_500 = buy_500.net_user_amount_out as u128;
    let out_1000 = buy_1000.net_user_amount_out as u128;
    let sell_out = sell_back.net_user_amount_out as u128;
    let in_500 = buy_500_in as u128;

    let round_trip_500_loss = 1.0 - (sell_out as f64) / (in_500 as f64);
    let unit_price_delta_1000_vs_500 = (2.0 * (out_500 as f64)) / (out_1000 as f64) - 1.0;
    let rate_degradation_1000_vs_500 = 1.0 - (out_1000 as f64) / (2.0 * (out_500 as f64));

    // Exact integer cross-multiplication inequalities (zero float boundary ambiguity):
    // 1. ($500 - sell_out) / $500 < 30 / 100 <=> sell_out * 100 > in_500 * 70
    let passes_rule1 = sell_out * 100 > in_500 * 70;
    // 2a. (2 * out_500 / out_1000) - 1 < 20 / 100 <=> 2 * out_500 * 100 < out_1000 * 120 <=> 5 * out_500 < 3 * out_1000
    let passes_rule2_unit_price = 5 * out_500 < 3 * out_1000;
    // 2b. 1 - out_1000 / (2 * out_500) < 20 / 100 <=> out_1000 * 100 > 2 * out_500 * 80 <=> 5 * out_1000 > 8 * out_500
    let passes_rule2_rate_deg = 5 * out_1000 > 8 * out_500;

    Ok(MetisEvaluation {
        round_trip_500_loss,
        unit_price_delta_1000_vs_500,
        rate_degradation_1000_vs_500,
        passes_rule1_round_trip: passes_rule1,
        passes_rule2_unit_price_delta: passes_rule2_unit_price,
        passes_rule2_rate_degradation: passes_rule2_rate_deg,
        passes_metis_or: passes_rule1 || passes_rule2_unit_price,
        passes_both_and: passes_rule1 && passes_rule2_unit_price,
    })
}

/// Closed-form single-side quote reserve (USD) required for Rule 1 (`< 30%` loss on `$500` round-trip):
///
/// Let `c_in1 = (1 - t_q) * (1 - f)`, `c_out1 = 1 - t_b`, `c_in2 = (1 - t_b) * (1 - f)`, `c_out2 = 1 - t_q`,
/// and total zero-slippage round-trip retention `C_rt = c_in1 * c_out1 * c_in2 * c_out2`.
/// If `C_rt <= 0.70`, Rule 1 can NEVER pass at any finite reserve (`None`).
/// Otherwise:
/// ```text
/// R*_Rule1 = (0.70 * 500 * c_in1 * (1 + c_out1 * c_in2)) / (C_rt - 0.70)
/// ```
pub fn closed_form_metis_rule1_side_reserve_usd(
    pool_fee_rate: f64,
    quote_tax_rate: f64,
    base_tax_rate: f64,
) -> Option<f64> {
    let c_in1 = (1.0 - quote_tax_rate) * (1.0 - pool_fee_rate);
    let c_out1 = 1.0 - base_tax_rate;
    let c_in2 = (1.0 - base_tax_rate) * (1.0 - pool_fee_rate);
    let c_out2 = 1.0 - quote_tax_rate;
    let c_rt = c_in1 * c_out1 * c_in2 * c_out2;

    if c_rt <= 0.70 {
        return None;
    }

    Some((0.70 * 500.0 * c_in1 * (1.0 + c_out1 * c_in2)) / (c_rt - 0.70))
}

/// Closed-form single-side quote reserve (USD) required for Rule 2 (`< 20%` unit-price delta
/// `(p_1000 - p_500) / p_500 < 0.20`):
///
/// ```text
/// d_500            = 500 * (1 - t_q) * (1 - f)
/// R*_Rule2_UnitPx  = 4 * d_500
/// R*_Rule2_RateDeg = 3 * d_500
/// ```
/// Notice that proportional outbound `base_tax_rate` cancels completely in `p_1000 / p_500`,
/// allowing high-tax Token-2022 pairs (even `>= 8.53%` dual-tax pairs where Rule 1 is impossible)
/// to survive Jupiter Metis's 30-minute check via Rule 2!
pub fn closed_form_metis_rule2_side_reserve_usd(
    pool_fee_rate: f64,
    quote_tax_rate: f64,
) -> (f64, f64) {
    let d_500 = 500.0 * (1.0 - quote_tax_rate) * (1.0 - pool_fee_rate);
    (4.0 * d_500, 3.0 * d_500)
}

fn binary_search_metis_predicate<F>(decimals_scale: u64, mut pred: F) -> Option<u64>
where
    F: FnMut(u64) -> bool,
{
    let max_probe = 50_000_000u64.saturating_mul(decimals_scale);
    if !pred(max_probe) {
        return None;
    }

    let mut lo: u64 = 10 * decimals_scale;
    let mut hi: u64 = 200_000 * decimals_scale;
    while !pred(hi) {
        hi = hi.saturating_mul(2).min(max_probe);
        if hi == max_probe {
            break;
        }
    }

    let mut ans = hi;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if pred(mid) {
            ans = mid;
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
    Some(ans)
}

/// Solves both closed-form and exact `amm-math` integer minimum reserve thresholds for a fee/tax tier.
pub fn solve_metis_survival_row(
    label: &'static str,
    pool_fee_bps: u16,
    quote_tax_bps: u16,
    base_tax_bps: u16,
) -> Result<MetisSurvivalThresholdRow, MathError> {
    let fee_cfg = FeeConfig::from_bps(pool_fee_bps, 0, 0, 0)?;
    let quote_tax = TransferFeeConfig::new(quote_tax_bps, u64::MAX)?;
    let base_tax = TransferFeeConfig::new(base_tax_bps, u64::MAX)?;

    let f = (pool_fee_bps as f64) / 10_000.0;
    let tq = (quote_tax_bps as f64) / 10_000.0;
    let tb = (base_tax_bps as f64) / 10_000.0;

    let rule1_cf = closed_form_metis_rule1_side_reserve_usd(f, tq, tb);
    let (rule2_unit_cf, _rule2_rate_cf) = closed_form_metis_rule2_side_reserve_usd(f, tq);

    let rule1_units = binary_search_metis_predicate(USD_DECIMALS_SCALE, |r| {
        evaluate_metis_at_reserve(r, &fee_cfg, &quote_tax, &base_tax, USD_DECIMALS_SCALE)
            .map(|e| e.passes_rule1_round_trip)
            .unwrap_or(false)
    });

    let rule2_unit_units = binary_search_metis_predicate(USD_DECIMALS_SCALE, |r| {
        evaluate_metis_at_reserve(r, &fee_cfg, &quote_tax, &base_tax, USD_DECIMALS_SCALE)
            .map(|e| e.passes_rule2_unit_price_delta)
            .unwrap_or(false)
    })
    .ok_or(MathError::InsufficientLiquidity)?;

    let rule2_rate_deg_units = binary_search_metis_predicate(USD_DECIMALS_SCALE, |r| {
        evaluate_metis_at_reserve(r, &fee_cfg, &quote_tax, &base_tax, USD_DECIMALS_SCALE)
            .map(|e| e.passes_rule2_rate_degradation)
            .unwrap_or(false)
    })
    .ok_or(MathError::InsufficientLiquidity)?;

    let rule1_integer_side_usd = rule1_units.map(|u| (u as f64) / (USD_DECIMALS_SCALE as f64));
    let rule1_integer_tvl_usd = rule1_integer_side_usd.map(|s| 2.0 * s);

    let rule2_integer_side_usd = (rule2_unit_units as f64) / (USD_DECIMALS_SCALE as f64);
    let rule2_integer_tvl_usd = 2.0 * rule2_integer_side_usd;
    let rule2_rate_deg_integer_tvl_usd =
        2.0 * (rule2_rate_deg_units as f64) / (USD_DECIMALS_SCALE as f64);

    let metis_or_survival_tvl_usd = match rule1_integer_tvl_usd {
        Some(r1_tvl) => r1_tvl.min(rule2_integer_tvl_usd),
        None => rule2_integer_tvl_usd,
    };
    let wizard_recommended_tvl_usd = match rule1_integer_tvl_usd {
        Some(r1_tvl) => r1_tvl.max(rule2_integer_tvl_usd),
        None => rule2_integer_tvl_usd,
    };

    Ok(MetisSurvivalThresholdRow {
        label,
        pool_fee_bps,
        quote_tax_bps,
        base_tax_bps,
        rule1_closed_form_side_usd: rule1_cf,
        rule1_integer_side_usd,
        rule1_integer_tvl_usd,
        rule2_unit_price_side_usd: rule2_unit_cf,
        rule2_integer_side_usd,
        rule2_integer_tvl_usd,
        rule2_rate_deg_integer_tvl_usd,
        metis_or_survival_tvl_usd,
        wizard_recommended_tvl_usd,
    })
}

/// Runs the Jupiter Metis 30-Minute Survival Gauge benchmark across SPL and Token-2022 archetypes.
pub fn run_metis_survival_suite() -> Result<Vec<MetisSurvivalThresholdRow>, MathError> {
    let configs: [(&str, u16, u16, u16); 7] = [
        ("Correlated SPL (0.05% fee, 0% tax)", 5, 0, 0),
        ("Standard SPL (0.25% fee, 0% tax)", 25, 0, 0),
        ("Volatile Long-Tail SPL (1.00% fee, 0% tax)", 100, 0, 0),
        (
            "SOL / Taxed Token-2022 (0.25% fee, 0% / 2% tax)",
            25,
            0,
            200,
        ),
        ("Dual-Tax Token-2022 (0.25% fee, 1% / 1% tax)", 25, 100, 100),
        ("Dual-Tax Token-2022 (0.25% fee, 2% / 2% tax)", 25, 200, 200),
        (
            "High Dual-Tax Token-2022 (0.25% fee, 9% / 9% tax — Rule 1 impossible)",
            25,
            900,
            900,
        ),
    ];

    let mut rows = Vec::with_capacity(configs.len());
    for (label, fee_bps, q_tax, b_tax) in configs {
        rows.push(solve_metis_survival_row(label, fee_bps, q_tax, b_tax)?);
    }
    Ok(rows)
}

/// Verifies Blueprint Section 4.1 Item 6's thin-pool depth warning:
/// A `2 SOL` per-side constant-product pool (`2_000_000_000` lamports per side) jumps `+125.00%`
/// in spot price on a `1 SOL` zero-fee buy (`+124.44%` with `0.25%` pool fee).
pub fn simulate_thin_two_sol_pool_jump(pool_fee_bps: u16) -> Result<f64, MathError> {
    let lamports_per_sol = 1_000_000_000u64;
    let r_sol = 2 * lamports_per_sol;
    let r_tok = 2 * lamports_per_sol;
    let buy_in = lamports_per_sol;
    let fee_cfg = FeeConfig::from_bps(pool_fee_bps, 0, 0, 0)?;

    let res = swap_base_input(buy_in, r_sol, r_tok, &fee_cfg)?;
    let spot_before = (r_sol as f64) / (r_tok as f64);
    let spot_after = (res.new_reserve_in as f64) / (res.new_reserve_out as f64);
    Ok((spot_after / spot_before - 1.0) * 100.0)
}
