//! `econ-bench` — Reproducible direct-pair economic benchmark suite for the Universal
//! Solana Token-Pairing AMM (`TRE-51`).
//!
//! Quantifies and verifies every economic claim in `Solana Universal Token Pairing Blueprint.pdf`
//! directly on top of [`amm_math`]'s checked integer curve, fee, Token-2022 `TransferFeeConfig`,
//! and virtual Atomic Zap primitives:
//!
//! 1. [`execution_cost`] — Direct Bilateral `A / B` vs Two-Hop `A -> SOL -> B` execution cost
//!    (`34.0` to `191.3+ bps` saved across `$500,000` TVL pools at `$250` and `$2,500` trades).
//! 2. [`crossover`] — Liquidity Fragmentation Crossover Curve (`Strategic Caveat 1`), solving
//!    both closed-form and discrete `amm-math` minimum bilateral TVL thresholds against `$1M`,
//!    `$5M`, and `$10M` `SOL` pools for the Pair Creation Wizard (`TRE-33`).
//! 3. [`impermanent_loss`] — Multi-Curve (`50/50 CPMM`, `80/20 Weighted`, `CLMM ±50%`, `CLMM ±25%`)
//!    and Correlated Direct Pairing (`-0.14%` vs `-5.72%` / `-4.17%`) Impermanent Loss suite.
//! 4. [`zap_and_metis`] — Native Single-Transfer Atomic Zap (`4.7795%` vs `4.6828%` -> `+2.06%`
//!    more LP tokens on `2%/2%` Token-2022 pairs) and Jupiter Metis 30-Minute Survival Gauge.
//! 5. [`report`] — Deterministic Markdown generator producing `docs/ECONOMIC_BENCHMARKS.md`.

#![forbid(unsafe_code)]

pub mod crossover;
pub mod execution_cost;
pub mod impermanent_loss;
pub mod report;
pub mod zap_and_metis;

pub use crossover::{
    closed_form_min_bilateral_side_reserve_usd, closed_form_symmetric_crossover_tvl_usd,
    run_crossover_suite, solve_crossover_point, CrossoverPoint, CROSSOVER_SOL_POOL_TVLS_USD,
    CROSSOVER_TRADE_SIZES_USD,
};
pub use execution_cost::{
    run_canonical_execution_cost_suite, simulate_execution_cost_row,
    simulate_taxed_bridge_execution_cost, ExecutionCostRow, PairArchetype, BENCHMARK_POOL_TVL_USD,
    BENCHMARK_SIDE_RESERVE_USD, BENCHMARK_TRADE_SIZES_USD, USD_DECIMALS_SCALE,
};
pub use impermanent_loss::{
    evaluate_correlated_pairing, evaluate_multi_curve_il_row, il_clmm_range, il_clmm_symmetric,
    il_cpmm_50_50, il_weighted, run_correlated_il_suite, run_multi_curve_il_suite,
    simulate_discrete_cpmm_il_via_amm_math, CorrelatedIlComparison, MultiCurveIlRow,
    BENCHMARK_PRICE_RATIOS,
};
pub use report::render_markdown_report;
pub use zap_and_metis::{
    closed_form_metis_rule1_side_reserve_usd, closed_form_metis_rule2_side_reserve_usd,
    evaluate_metis_at_reserve, run_metis_survival_suite, run_zap_benchmark_suite,
    simulate_thin_two_sol_pool_jump, simulate_zap_benchmark_row, solve_metis_survival_row,
    MetisEvaluation, MetisSurvivalThresholdRow, ZapBenchmarkRow,
};
