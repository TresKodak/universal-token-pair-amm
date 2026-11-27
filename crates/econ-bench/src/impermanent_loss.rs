//! Multi-Curve & Correlated Impermanent Loss Suite (Blueprint Pages 1, 5 Panel 2, & 9–10).
//!
//! Reproduces closed-form Impermanent Loss (IL) across `1.0x` to `5.0x` relative price
//! divergence (`P_1 / P_0`) for:
//! - `50/50 CPMM` (`x * y = k` -> `-25.46%` at `5.0x`, `-5.72%` at `2.0x`)
//! - `80/20 Weighted` (`x^0.8 * y^0.2 = k` -> `-13.72%` at `5.0x`, `46.13%` less IL than CPMM)
//! - `CLMM ±50%` (symmetric 50/50 `[P_0 / 1.50, P_0 * 1.50]` -> `-62.92%` at `5.0x`)
//! - `CLMM ±25%` (symmetric 50/50 `[P_0 / 1.25, P_0 * 1.25]` -> `-64.70%` at `5.0x`)
//!
//! Plus the **Correlated Direct Pairing Collapse** scenario (`Token A +100%`, `Token B +80%`
//! vs USD -> `1.111x` relative ratio -> `-0.14%` direct IL vs `-5.72%` `A/USDC` and `-4.17%`
//! `B/USDC` — a `96.68%–97.58%` reduction) and discrete `amm-math` reserve cross-checks.

use amm_math::{isqrt_u256, swap_base_input, FeeConfig, MathError, U256};

/// Canonical relative price divergence ratios `P_1 / P_0` from `1.00x` to `5.00x` (Panel 2).
pub const BENCHMARK_PRICE_RATIOS: [f64; 7] = [1.00, 1.25, 1.50, 2.00, 3.00, 4.00, 5.00];

/// Row of multi-curve Impermanent Loss values (in fractional form, e.g. `-0.254644` = `-25.46%`)
/// at a single relative price ratio `r = P_1 / P_0`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MultiCurveIlRow {
    pub price_ratio: f64,
    /// `50/50` full-range constant-product IL (`2 * sqrt(r) / (1 + r) - 1`).
    pub cpmm_50_50_il: f64,
    /// `80/20` asymmetric weighted pool IL (`r^0.8 / (0.8 * r + 0.2) - 1`).
    pub weighted_80_20_il: f64,
    /// Symmetric `±50%` concentrated range `[1/1.5, 1.5]` IL.
    pub clmm_plus_minus_50_il: f64,
    /// Symmetric `±25%` concentrated range `[1/1.25, 1.25]` IL.
    pub clmm_plus_minus_25_il: f64,
    /// Percentage reduction in IL magnitude achieved by `80/20 Weighted` vs `50/50 CPMM`
    /// (`0.0` at `r == 1.0`, `~46.13%` at `r == 5.0`).
    pub weighted_vs_cpmm_reduction_pct: f64,
}

/// Summary of the Blueprint's Correlated Direct Pairing Collapse benchmark.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CorrelatedIlComparison {
    pub label: &'static str,
    /// Token A price multiplier vs USD (`2.00` for `+100%`).
    pub token_a_usd_mult: f64,
    /// Token B price multiplier vs USD (`1.80` for `+80%`).
    pub token_b_usd_mult: f64,
    /// Bilateral relative ratio `r_AB = token_a_usd_mult / token_b_usd_mult` (`1.1111x`).
    pub bilateral_ratio: f64,
    /// `A / USDC` `50/50 CPMM` IL (`-0.057191` = `-5.72%`).
    pub a_usdc_il: f64,
    /// `B / USDC` `50/50 CPMM` IL (`-0.041685` = `-4.17%`).
    pub b_usdc_il: f64,
    /// Direct `A / B` `50/50 CPMM` IL (`-0.001386` = `-0.14%`).
    pub direct_ab_cpmm_il: f64,
    /// Direct `A / B` `80/20 Weighted` IL.
    pub direct_ab_weighted_80_20_il: f64,
    /// Percentage reduction in IL vs `A / USDC` (`97.58%`).
    pub reduction_vs_a_usdc_pct: f64,
    /// Percentage reduction in IL vs `B / USDC` (`96.68%`).
    pub reduction_vs_b_usdc_pct: f64,
    /// Final USD portfolio multiplier of a direct `A / B` LP (`sqrt(mult_a * mult_b)` = `1.8974x`)
    /// vs splitting capital 50/50 into `A/USDC` + `B/USDC` (`0.5 * sqrt(mult_a) + 0.5 * sqrt(mult_b)` = `1.3779x`)!
    pub direct_lp_usd_value_mult: f64,
    pub split_usdc_lp_usd_value_mult: f64,
    pub hodl_ab_usd_value_mult: f64,
}

/// Closed-form `50/50` Constant-Product (`x * y = k`) Impermanent Loss for `r = P_1 / P_0 > 0`:
///
/// ```text
/// IL_CPMM(r) = (2 * sqrt(r)) / (1 + r) - 1
/// ```
pub fn il_cpmm_50_50(price_ratio: f64) -> f64 {
    assert!(price_ratio > 0.0, "price_ratio must be strictly positive");
    (2.0 * price_ratio.sqrt()) / (1.0 + price_ratio) - 1.0
}

/// Closed-form Generalized Weighted Pool (`x^{w_a} * y^{1 - w_a} = k`) Impermanent Loss
/// when Asset A moves by relative price ratio `r = P_1 / P_0 > 0` against Asset B:
///
/// ```text
/// IL_{w_a}(r) = r^{w_a} / (w_a * r + (1 - w_a)) - 1
/// ```
pub fn il_weighted(price_ratio: f64, weight_a: f64) -> f64 {
    assert!(price_ratio > 0.0, "price_ratio must be strictly positive");
    assert!(
        weight_a > 0.0 && weight_a < 1.0,
        "weight_a must lie in (0, 1)"
    );
    let weight_b = 1.0 - weight_a;
    price_ratio.powf(weight_a) / (weight_a * price_ratio + weight_b) - 1.0
}

/// Closed-form Concentrated Liquidity (`CLMM`) Impermanent Loss on an arbitrary range
/// `[p_lower, p_upper]` initialized at normalized spot price `P_0 = 1.0` (`p_lower < 1.0 < p_upper`),
/// evaluated at `r = P_1 / P_0 > 0`:
///
/// - Initial real reserves per unit `L = 1`: `x_0 = 1 - 1 / sqrt(p_upper)`, `y_0 = 1 - sqrt(p_lower)`
/// - HODL value at `r`: `V_hodl(r) = x_0 * r + y_0`
/// - CLMM value at `r`:
///   - `r < p_lower`: `r * (1 / sqrt(p_lower) - 1 / sqrt(p_upper))`
///   - `p_lower <= r <= p_upper`: `2 * sqrt(r) - r / sqrt(p_upper) - sqrt(p_lower)`
///   - `r > p_upper`: `sqrt(p_upper) - sqrt(p_lower)`
pub fn il_clmm_range(price_ratio: f64, p_lower: f64, p_upper: f64) -> f64 {
    assert!(price_ratio > 0.0, "price_ratio must be strictly positive");
    assert!(
        p_lower > 0.0 && p_lower < 1.0 && p_upper > 1.0,
        "CLMM range must straddle P_0 = 1.0 (0 < p_lower < 1 < p_upper)"
    );

    let sqrt_pa = p_lower.sqrt();
    let inv_sqrt_pb = 1.0 / p_upper.sqrt();

    let x0 = 1.0 - inv_sqrt_pb;
    let y0 = 1.0 - sqrt_pa;
    let v_hodl = x0 * price_ratio + y0;

    let v_clmm = if price_ratio <= p_lower {
        price_ratio * (1.0 / sqrt_pa - inv_sqrt_pb)
    } else if price_ratio >= p_upper {
        p_upper.sqrt() - sqrt_pa
    } else {
        2.0 * price_ratio.sqrt() - price_ratio * inv_sqrt_pb - sqrt_pa
    };

    v_clmm / v_hodl - 1.0
}

/// Closed-form 50/50 USD-balanced symmetric Concentrated Liquidity (`CLMM ±range_pct`) IL
/// around `P_0 = 1.0`, using the geometric range `[1 / (1 + range_pct), 1 + range_pct]`
/// (where `x_0 = y_0 = 1 - 1 / sqrt(1 + range_pct)`), matching Blueprint Page 5 Panel 2:
/// - `range_pct = 0.50` (`±50%` -> `[0.6667, 1.50]`): `-62.92%` at `5.0x`
/// - `range_pct = 0.25` (`±25%` -> `[0.8000, 1.25]`): `-64.70%` at `5.0x`
pub fn il_clmm_symmetric(price_ratio: f64, range_pct: f64) -> f64 {
    assert!(range_pct > 0.0, "range_pct must be strictly positive");
    let upper = 1.0 + range_pct;
    let lower = 1.0 / upper;
    il_clmm_range(price_ratio, lower, upper)
}

/// Evaluates all four curves at a single `price_ratio = P_1 / P_0`.
pub fn evaluate_multi_curve_il_row(price_ratio: f64) -> MultiCurveIlRow {
    let cpmm = il_cpmm_50_50(price_ratio);
    let weighted = il_weighted(price_ratio, 0.80);
    let clmm_50 = il_clmm_symmetric(price_ratio, 0.50);
    let clmm_25 = il_clmm_symmetric(price_ratio, 0.25);

    let reduction_pct = if cpmm.abs() > 1e-12 {
        (1.0 - weighted.abs() / cpmm.abs()) * 100.0
    } else {
        0.0
    };

    MultiCurveIlRow {
        price_ratio,
        cpmm_50_50_il: cpmm,
        weighted_80_20_il: weighted,
        clmm_plus_minus_50_il: clmm_50,
        clmm_plus_minus_25_il: clmm_25,
        weighted_vs_cpmm_reduction_pct: reduction_pct,
    }
}

/// Runs the canonical Blueprint Panel 2 divergence table (`1.00x` through `5.00x`).
pub fn run_multi_curve_il_suite() -> Vec<MultiCurveIlRow> {
    BENCHMARK_PRICE_RATIOS
        .into_iter()
        .map(evaluate_multi_curve_il_row)
        .collect()
}

/// Evaluates a correlated two-asset USD move `(token_a_usd_mult, token_b_usd_mult)`, comparing
/// Direct `A / B` pairing against isolated `A / USDC` and `B / USDC` pools.
pub fn evaluate_correlated_pairing(
    label: &'static str,
    token_a_usd_mult: f64,
    token_b_usd_mult: f64,
) -> CorrelatedIlComparison {
    let bilateral_ratio = token_a_usd_mult / token_b_usd_mult;
    let a_usdc_il = il_cpmm_50_50(token_a_usd_mult);
    let b_usdc_il = il_cpmm_50_50(token_b_usd_mult);
    let direct_ab_cpmm_il = il_cpmm_50_50(bilateral_ratio);
    let direct_ab_weighted_80_20_il = il_weighted(bilateral_ratio, 0.80);

    let reduction_vs_a_usdc_pct = if a_usdc_il.abs() > 1e-12 {
        (1.0 - direct_ab_cpmm_il.abs() / a_usdc_il.abs()) * 100.0
    } else {
        0.0
    };
    let reduction_vs_b_usdc_pct = if b_usdc_il.abs() > 1e-12 {
        (1.0 - direct_ab_cpmm_il.abs() / b_usdc_il.abs()) * 100.0
    } else {
        0.0
    };

    let hodl_ab_usd_value_mult = 0.5 * token_a_usd_mult + 0.5 * token_b_usd_mult;
    let direct_lp_usd_value_mult = (token_a_usd_mult * token_b_usd_mult).sqrt();
    let split_usdc_lp_usd_value_mult =
        0.5 * token_a_usd_mult.sqrt() + 0.5 * token_b_usd_mult.sqrt();

    CorrelatedIlComparison {
        label,
        token_a_usd_mult,
        token_b_usd_mult,
        bilateral_ratio,
        a_usdc_il,
        b_usdc_il,
        direct_ab_cpmm_il,
        direct_ab_weighted_80_20_il,
        reduction_vs_a_usdc_pct,
        reduction_vs_b_usdc_pct,
        direct_lp_usd_value_mult,
        split_usdc_lp_usd_value_mult,
        hodl_ab_usd_value_mult,
    }
}

/// Runs the headline Blueprint Correlated Direct Pairing scenario (`Token A +100%`, `Token B +80%`)
/// alongside representative LST/LST, Ecosystem/Sub-DAO, and Sector Drawdown correlated moves.
pub fn run_correlated_il_suite() -> Vec<CorrelatedIlComparison> {
    vec![
        evaluate_correlated_pairing(
            "Blueprint Headline: Ecosystem Rally (A +100%, B +80%)",
            2.00,
            1.80,
        ),
        evaluate_correlated_pairing(
            "LST Yield Accrual Divergence (JitoSOL +8.5%, mSOL +7.8%)",
            1.085,
            1.078,
        ),
        evaluate_correlated_pairing("High-Beta Breakout (A +300%, B +220%)", 4.00, 3.20),
        evaluate_correlated_pairing("Correlated Market Drawdown (A -50%, B -55%)", 0.50, 0.45),
    ]
}

/// Cross-verifies `il_cpmm_50_50(r)` against discrete `amm-math` integer arbitrage swap execution:
/// starts from balanced reserves `(R_0, R_0)` (`R_0 = 100_000_000_000`), solves the exact integer
/// zero-fee arbitrage swap into Token B that rebalances spot price `R_B' / R_A'` to `price_ratio_num / price_ratio_den`,
/// and computes the resulting integer LP portfolio value vs HODL value.
pub fn simulate_discrete_cpmm_il_via_amm_math(
    initial_reserve: u64,
    price_ratio_num: u64,
    price_ratio_den: u64,
) -> Result<f64, MathError> {
    if initial_reserve == 0 || price_ratio_num == 0 || price_ratio_den == 0 {
        return Err(MathError::InsufficientLiquidity);
    }
    if price_ratio_num == price_ratio_den {
        return Ok(0.0);
    }

    // Target post-arb reserve of Token B when Token A appreciates to `r = num / den` in Token B terms:
    // R_A' * R_B' = R_0^2 and R_B' / R_A' = num / den => R_B' = R_0 * sqrt(num / den),
    // R_A' = R_0 * sqrt(den / num).
    if price_ratio_num > price_ratio_den {
        // Arbitrageur injects Token B (`delta_b = R_0 * sqrt(num / den) - R_0`) and extracts Token A.
        let r0_sq = U256::from_u128((initial_reserve as u128) * (initial_reserve as u128));
        let target_b_sq = r0_sq
            .try_mul(U256::from_u64(price_ratio_num))?
            .try_div(U256::from_u64(price_ratio_den))?;
        let target_b = isqrt_u256(target_b_sq).as_u64()?;
        let arb_b_in = target_b
            .checked_sub(initial_reserve)
            .ok_or(MathError::Underflow)?;
        let swap = swap_base_input(arb_b_in, initial_reserve, initial_reserve, &FeeConfig::ZERO)?;
        let r_a_final = swap.new_reserve_out as f64;
        let r_b_final = swap.new_reserve_in as f64;
        let r = (price_ratio_num as f64) / (price_ratio_den as f64);
        let lp_val = r_a_final * r + r_b_final;
        let hodl_val = (initial_reserve as f64) * r + (initial_reserve as f64);
        Ok(lp_val / hodl_val - 1.0)
    } else {
        // Token A depreciates (`num < den`): arbitrageur injects Token A and extracts Token B.
        let r0_sq = U256::from_u128((initial_reserve as u128) * (initial_reserve as u128));
        let target_a_sq = r0_sq
            .try_mul(U256::from_u64(price_ratio_den))?
            .try_div(U256::from_u64(price_ratio_num))?;
        let target_a = isqrt_u256(target_a_sq).as_u64()?;
        let arb_a_in = target_a
            .checked_sub(initial_reserve)
            .ok_or(MathError::Underflow)?;
        let swap = swap_base_input(arb_a_in, initial_reserve, initial_reserve, &FeeConfig::ZERO)?;
        let r_a_final = swap.new_reserve_in as f64;
        let r_b_final = swap.new_reserve_out as f64;
        let r = (price_ratio_num as f64) / (price_ratio_den as f64);
        let lp_val = r_a_final * r + r_b_final;
        let hodl_val = (initial_reserve as f64) * r + (initial_reserve as f64);
        Ok(lp_val / hodl_val - 1.0)
    }
}
