use std::fs;
use std::path::PathBuf;

use amm_math::{swap_base_input_with_transfer_fees, FeeConfig, TransferFeeConfig};
use econ_bench::{
    closed_form_min_bilateral_side_reserve_usd, evaluate_correlated_pairing,
    evaluate_metis_at_reserve, il_clmm_symmetric, il_cpmm_50_50, il_weighted,
    render_markdown_report, run_canonical_execution_cost_suite, run_correlated_il_suite,
    run_crossover_suite, run_metis_survival_suite, run_multi_curve_il_suite,
    run_zap_benchmark_suite, simulate_discrete_cpmm_il_via_amm_math, simulate_execution_cost_row,
    simulate_taxed_bridge_execution_cost, simulate_thin_two_sol_pool_jump,
    simulate_zap_benchmark_row, PairArchetype, BENCHMARK_POOL_TVL_USD, USD_DECIMALS_SCALE,
};

fn assert_approx(actual: f64, expected: f64, tol: f64, label: &str) {
    let diff = (actual - expected).abs();
    assert!(
        diff <= tol,
        "{label}: expected {expected:.6}, got {actual:.6} (diff={diff:.6} > tol={tol:.6})"
    );
}

#[test]
fn test_deliverable_1_blueprint_execution_cost_panel_1_and_page_1() {
    let rows = run_canonical_execution_cost_suite().expect("execution cost suite should succeed");
    assert_eq!(rows.len(), 8);

    let find_row = |arch: PairArchetype, trade_usd: u64| {
        rows.iter()
            .copied()
            .find(|r| r.archetype == arch && r.trade_size_usd == trade_usd)
            .expect("row must exist")
    };

    // --- Blueprint Page 5 Panel 1 ($2,500 trade across $500K TVL pools, $250K/side) ---
    let std_2500 = find_row(PairArchetype::StandardSpl, 2_500);
    assert_approx(
        std_2500.direct_cost_bps,
        123.52,
        0.02,
        "Standard SPL $2,500 direct",
    );
    assert_approx(
        std_2500.two_hop_cost_bps,
        244.32,
        0.02,
        "Standard SPL $2,500 2-hop",
    );
    assert_approx(
        std_2500.bps_saved,
        120.80,
        0.02,
        "Standard SPL $2,500 saved",
    );
    assert_eq!(std_2500.direct_cost_bps_x100, 12_352);
    assert_eq!(std_2500.two_hop_cost_bps_x100, 24_432);
    assert_eq!(std_2500.bps_saved_x100, 12_080);

    let vol_2500 = find_row(PairArchetype::VolatileLongTailSpl, 2_500);
    assert_approx(
        vol_2500.direct_cost_bps,
        197.05,
        0.02,
        "Volatile SPL $2,500 direct",
    );
    assert_approx(
        vol_2500.two_hop_cost_bps,
        388.36,
        0.02,
        "Volatile SPL $2,500 2-hop",
    );
    assert_approx(
        vol_2500.bps_saved,
        191.31,
        0.02,
        "Volatile SPL $2,500 saved",
    );
    assert_eq!(vol_2500.bps_saved_x100, 19_131);

    let tax_2500 = find_row(PairArchetype::Token2022TaxPair, 2_500);
    assert_approx(
        tax_2500.direct_cost_bps,
        319.10,
        0.02,
        "Token-2022 Tax $2,500 direct",
    );
    assert_approx(
        tax_2500.two_hop_cost_bps,
        436.59,
        0.02,
        "Token-2022 Tax $2,500 2-hop",
    );
    assert_approx(
        tax_2500.bps_saved,
        117.49,
        0.02,
        "Token-2022 Tax $2,500 saved",
    );

    let corr_2500 = find_row(PairArchetype::CorrelatedPair, 2_500);
    assert_approx(
        corr_2500.direct_cost_bps,
        103.91,
        0.02,
        "Correlated $2,500 direct",
    );
    assert_approx(
        corr_2500.two_hop_cost_bps,
        244.32,
        0.02,
        "Correlated $2,500 2-hop",
    );
    assert_approx(corr_2500.bps_saved, 140.41, 0.02, "Correlated $2,500 saved");

    // --- Blueprint Page 1 ($250 trade size & exact 34.0 to 191.3 bps range) ---
    let tax_250 = find_row(PairArchetype::Token2022TaxPair, 250);
    assert_approx(
        tax_250.bps_saved,
        34.00,
        0.02,
        "Token-2022 Tax $250 saved (34.0 bps)",
    );
    assert_eq!(tax_250.bps_saved_x100, 3_400);

    let std_250 = find_row(PairArchetype::StandardSpl, 250);
    assert_approx(std_250.bps_saved, 34.78, 0.02, "Standard SPL $250 saved");

    let corr_250 = find_row(PairArchetype::CorrelatedPair, 250);
    assert_approx(corr_250.bps_saved, 54.74, 0.02, "Correlated $250 saved");

    let vol_250 = find_row(PairArchetype::VolatileLongTailSpl, 250);
    assert_approx(vol_250.bps_saved, 108.48, 0.02, "Volatile SPL $250 saved");

    let min_saved = rows
        .iter()
        .map(|r| r.bps_saved)
        .fold(f64::INFINITY, f64::min);
    let max_saved = rows.iter().map(|r| r.bps_saved).fold(0.0f64, f64::max);
    assert_approx(min_saved, 34.00, 0.02, "Canonical min bps saved");
    assert_approx(max_saved, 191.31, 0.02, "Canonical max bps saved");

    // --- 9-decimal scale invariance check ---
    for arch in PairArchetype::ALL {
        let r6 =
            simulate_execution_cost_row(arch, BENCHMARK_POOL_TVL_USD, 2_500, 1_000_000).unwrap();
        let r9 = simulate_execution_cost_row(arch, BENCHMARK_POOL_TVL_USD, 2_500, 1_000_000_000)
            .unwrap();
        assert_approx(
            r6.bps_saved,
            r9.bps_saved,
            0.001,
            "6-decimal vs 9-decimal scale invariance",
        );
    }

    // --- Taxed-bridge compounding check (>191.3+ bps saved) ---
    let (_d_out, _h_out, d_bps, h_bps, saved_bps) =
        simulate_taxed_bridge_execution_cost(500_000, 2_500, 25, 100, 100, 100, USD_DECIMALS_SCALE)
            .unwrap();
    assert!(d_bps < h_bps);
    assert!(
        saved_bps > 300.0,
        "Avoiding a 1%-taxed intermediate bridge should save >300 bps, got {saved_bps:.2}"
    );
}

#[test]
fn test_deliverable_2_liquidity_fragmentation_crossover_minimality_and_formula() {
    let points = run_crossover_suite().expect("crossover suite should succeed");
    assert_eq!(points.len(), 48);

    for pt in &points {
        // Closed-form formula vs discrete integer solver agreement (< 1.5 bps relative drift):
        let rel_err_bps = ((pt.integer_min_tvl_usd - pt.closed_form_min_tvl_usd).abs()
            / pt.closed_form_min_tvl_usd)
            * 10_000.0;
        assert!(
            rel_err_bps < 1.5,
            "Crossover formula drift too high for {:?} SOL=${} trade=${}: {:.4} bps",
            pt.archetype,
            pt.sol_pool_tvl_usd,
            pt.trade_size_usd,
            rel_err_bps
        );

        // Verify exact 1-base-unit integer minimality via `amm-math`:
        let sol_side = (pt.sol_pool_tvl_usd / 2) * USD_DECIMALS_SCALE;
        let gross_in = pt.trade_size_usd * USD_DECIMALS_SCALE;
        let d_fee = pt.archetype.direct_fee_config().unwrap();
        let h_fee = pt.archetype.two_hop_leg_fee_config().unwrap();
        let tax_a = pt.archetype.token_a_tax();
        let tax_b = pt.archetype.token_b_tax();
        let tax_sol = pt.archetype.hub_sol_tax();

        let hop1 = swap_base_input_with_transfer_fees(
            gross_in, sol_side, sol_side, &h_fee, &tax_a, &tax_sol,
        )
        .unwrap();
        let hop2 = swap_base_input_with_transfer_fees(
            hop1.net_user_amount_out,
            sol_side,
            sol_side,
            &h_fee,
            &tax_sol,
            &tax_b,
        )
        .unwrap();

        let r_star = pt.integer_min_side_reserve_units;
        let at_star =
            swap_base_input_with_transfer_fees(gross_in, r_star, r_star, &d_fee, &tax_a, &tax_b)
                .unwrap();
        assert!(
            at_star.net_user_amount_out > hop2.net_user_amount_out,
            "Direct must strictly beat 2-hop at r_star"
        );

        let below_star = swap_base_input_with_transfer_fees(
            gross_in,
            r_star - 1,
            r_star - 1,
            &d_fee,
            &tax_a,
            &tax_b,
        )
        .unwrap();
        assert!(
            below_star.net_user_amount_out <= hop2.net_user_amount_out,
            "r_star - 1 must NOT beat 2-hop (exact minimality)"
        );
    }

    // Verify asymmetric intermediate pools (`A/SOL = $500K/side`, `SOL/B = $2.5M/side`) for TRE-33:
    let asym_r_star = closed_form_min_bilateral_side_reserve_usd(
        1_000.0, // $1,000 trade
        0.0,
        0.0025,    // 0.25% direct
        500_000.0, // $1M TVL A/SOL
        0.0025,
        2_500_000.0, // $5M TVL SOL/B
        0.0025,
    )
    .expect("asymmetric crossover should exist");
    assert!(asym_r_star > 150_000.0 && asym_r_star < 310_000.0);

    // Impossible crossover when direct fee >= 2-hop fee + slippage (`1.00%` direct vs `0.05%` 2-hop at $100):
    assert!(closed_form_min_bilateral_side_reserve_usd(
        100.0,
        0.0,
        0.0100,
        5_000_000.0,
        0.0005,
        5_000_000.0,
        0.0005,
    )
    .is_none());
}

#[test]
fn test_deliverable_3_multi_curve_and_correlated_impermanent_loss() {
    let rows = run_multi_curve_il_suite();
    assert_eq!(rows.len(), 7);

    // Zero divergence at 1.00x across all four curves:
    assert_approx(rows[0].cpmm_50_50_il, 0.0, 1e-12, "1.0x CPMM IL");
    assert_approx(rows[0].weighted_80_20_il, 0.0, 1e-12, "1.0x 80/20 IL");
    assert_approx(
        rows[0].clmm_plus_minus_50_il,
        0.0,
        1e-12,
        "1.0x CLMM ±50% IL",
    );
    assert_approx(
        rows[0].clmm_plus_minus_25_il,
        0.0,
        1e-12,
        "1.0x CLMM ±25% IL",
    );

    // 2.00x divergence (Blueprint Section 2.2 Page 9–10):
    let r2 = rows
        .iter()
        .find(|r| (r.price_ratio - 2.0).abs() < 1e-9)
        .unwrap();
    assert_approx(r2.cpmm_50_50_il * 100.0, -5.7191, 0.005, "2.0x CPMM -5.72%");
    assert_approx(
        r2.weighted_80_20_il * 100.0,
        -3.2722,
        0.005,
        "2.0x 80/20 -3.27%",
    );
    assert_approx(
        r2.weighted_vs_cpmm_reduction_pct,
        42.79,
        0.05,
        "2.0x 80/20 ~43% reduction",
    );

    // 5.00x divergence (Blueprint Page 5 Panel 2 & Page 10):
    let r5 = rows
        .iter()
        .find(|r| (r.price_ratio - 5.0).abs() < 1e-9)
        .unwrap();
    assert_approx(
        r5.cpmm_50_50_il * 100.0,
        -25.4644,
        0.005,
        "5.0x CPMM -25.46%",
    );
    assert_approx(
        r5.weighted_80_20_il * 100.0,
        -13.7167,
        0.005,
        "5.0x 80/20 -13.72%",
    );
    assert_approx(
        r5.clmm_plus_minus_50_il * 100.0,
        -62.9209,
        0.005,
        "5.0x CLMM ±50% -62.92%",
    );
    assert_approx(
        r5.clmm_plus_minus_25_il * 100.0,
        -64.6994,
        0.005,
        "5.0x CLMM ±25% -64.70%",
    );
    assert_approx(
        r5.weighted_vs_cpmm_reduction_pct,
        46.13,
        0.05,
        "5.0x 80/20 ~46% reduction",
    );

    // Verify downward symmetry of symmetric CLMM (`r = 0.20 == 1/5` matches `r = 5.0`):
    assert_approx(
        il_clmm_symmetric(0.20, 0.50),
        il_clmm_symmetric(5.00, 0.50),
        1e-12,
        "Symmetric CLMM ±50% upside/downside symmetry",
    );
    assert_approx(
        il_clmm_symmetric(0.20, 0.25),
        il_clmm_symmetric(5.00, 0.25),
        1e-12,
        "Symmetric CLMM ±25% upside/downside symmetry",
    );
    assert_approx(
        il_cpmm_50_50(0.20),
        il_cpmm_50_50(5.00),
        1e-12,
        "CPMM upside/downside symmetry",
    );
    assert!(il_weighted(5.0, 0.90).abs() < il_weighted(5.0, 0.80).abs());

    // Discrete `amm-math` integer arbitrage simulation cross-check:
    for &(num, den) in &[(5u64, 4u64), (3, 2), (2, 1), (3, 1), (4, 1), (5, 1), (1, 2)] {
        let r = (num as f64) / (den as f64);
        let discrete_il =
            simulate_discrete_cpmm_il_via_amm_math(100_000_000_000, num, den).unwrap();
        assert_approx(
            discrete_il,
            il_cpmm_50_50(r),
            1e-8,
            "Discrete amm-math arbitrage IL parity",
        );
    }

    // Correlated Direct Pairing Collapse (Blueprint Page 1 & Page 5 Panel 2):
    let corr_suite = run_correlated_il_suite();
    let headline = evaluate_correlated_pairing("Headline", 2.00, 1.80);
    assert_eq!(corr_suite[0].bilateral_ratio, headline.bilateral_ratio);
    assert_approx(headline.bilateral_ratio, 10.0 / 9.0, 1e-12, "1.111x ratio");
    assert_approx(
        headline.a_usdc_il * 100.0,
        -5.7191,
        0.005,
        "A/USDC -5.72% IL",
    );
    assert_approx(
        headline.b_usdc_il * 100.0,
        -4.1685,
        0.005,
        "B/USDC -4.17% IL",
    );
    assert_approx(
        headline.direct_ab_cpmm_il * 100.0,
        -0.1386,
        0.005,
        "Direct A/B -0.14% IL",
    );
    assert_approx(
        headline.reduction_vs_a_usdc_pct,
        97.58,
        0.05,
        "97.58% reduction vs A/USDC",
    );
    assert_approx(
        headline.reduction_vs_b_usdc_pct,
        96.68,
        0.05,
        "96.68% reduction vs B/USDC",
    );
}

#[test]
fn test_deliverable_4_native_atomic_zap_and_metis_survival_gauge() {
    // --- Part A: Blueprint Section 2.3 Zap Benchmark ---
    let zap_rows = run_zap_benchmark_suite().expect("zap benchmark suite should succeed");
    let headline_zap = simulate_zap_benchmark_row(200_000, 10_000, 25, 200, 200).unwrap();
    assert_eq!(zap_rows[2], headline_zap);

    assert!(headline_zap.vault_b_untouched);
    assert_eq!(headline_zap.native_share_of_initial_ppm, 47_795); // 4.7795%
    assert_eq!(headline_zap.external_share_of_initial_ppm, 46_828); // 4.6828%
    assert_eq!(headline_zap.lp_gain_bps, 206); // +2.06%
    assert_approx(
        headline_zap.lp_gain_pct,
        2.0637,
        0.01,
        "Native Zap +2.06% LP gain",
    );

    // Monotonicity of LP advantage with Token-2022 transfer tax rate:
    for win in zap_rows.windows(2) {
        assert!(win[1].lp_gain_bps > win[0].lp_gain_bps);
    }

    // --- Part B: Blueprint Section 4.1 Item 6 Jupiter Metis 30-Minute Survival Gauge ---
    let jump_0 = simulate_thin_two_sol_pool_jump(0).unwrap();
    let jump_25 = simulate_thin_two_sol_pool_jump(25).unwrap();
    assert_approx(
        jump_0,
        125.00,
        0.01,
        "2 SOL pool +125% jump on 1 SOL buy (0 fee)",
    );
    assert_approx(
        jump_25,
        124.8125,
        0.005,
        "2 SOL pool jump on 1 SOL buy (0.25% LP-compounding fee)",
    );

    let metis_rows = run_metis_survival_suite().expect("metis survival suite should succeed");
    assert_eq!(metis_rows.len(), 7);

    // Standard SPL (0.25% fee, 0% tax):
    let std_metis = &metis_rows[1];
    assert_approx(
        std_metis.rule1_integer_tvl_usd.unwrap(),
        4_727.88,
        0.10,
        "Standard SPL Rule 1 TVL",
    );
    assert_approx(
        std_metis.rule2_integer_tvl_usd,
        3_990.00,
        0.10,
        "Standard SPL Rule 2 Unit-Price TVL",
    );
    assert_approx(
        std_metis.rule2_rate_deg_integer_tvl_usd,
        2_992.50,
        0.10,
        "Standard SPL Rule 2 Rate-Deg TVL",
    );

    // Dual-Tax Token-2022 (0.25% fee, 2%/2% tax):
    let tax2_metis = &metis_rows[5];
    assert_approx(
        tax2_metis.rule1_integer_tvl_usd.unwrap(),
        2.0 * tax2_metis.rule1_closed_form_side_usd.unwrap(),
        0.05,
        "2%/2% Tax Rule 1 integer vs closed-form TVL ($6,152.72)",
    );
    assert_approx(
        tax2_metis.rule1_integer_tvl_usd.unwrap(),
        6_152.72,
        0.05,
        "2%/2% Tax Rule 1 TVL",
    );
    assert_approx(
        tax2_metis.rule2_integer_tvl_usd,
        3_910.20,
        0.10,
        "2%/2% Tax Rule 2 TVL",
    );

    // High Dual-Tax Token-2022 (0.25% fee, 9%/9% tax): Rule 1 impossible, Rule 2 survives!
    let tax9_metis = &metis_rows[6];
    assert!(tax9_metis.rule1_closed_form_side_usd.is_none());
    assert!(tax9_metis.rule1_integer_tvl_usd.is_none());
    assert_approx(
        tax9_metis.metis_or_survival_tvl_usd,
        3_630.90,
        0.10,
        "9%/9% Tax survives Metis via Rule 2",
    );

    // Verify exact 1-base-unit integer threshold minimality across every Metis row:
    for row in &metis_rows {
        let fee = FeeConfig::from_bps(row.pool_fee_bps, 0, 0, 0).unwrap();
        let qt = TransferFeeConfig::new(row.quote_tax_bps, u64::MAX).unwrap();
        let bt = TransferFeeConfig::new(row.base_tax_bps, u64::MAX).unwrap();

        if let Some(side_usd) = row.rule1_integer_side_usd {
            let units = (side_usd * (USD_DECIMALS_SCALE as f64)).round() as u64;
            assert!(
                evaluate_metis_at_reserve(units, &fee, &qt, &bt, USD_DECIMALS_SCALE)
                    .unwrap()
                    .passes_rule1_round_trip
            );
            assert!(
                !evaluate_metis_at_reserve(units - 1, &fee, &qt, &bt, USD_DECIMALS_SCALE)
                    .unwrap()
                    .passes_rule1_round_trip
            );
        }

        let r2_units = (row.rule2_integer_side_usd * (USD_DECIMALS_SCALE as f64)).round() as u64;
        assert!(
            evaluate_metis_at_reserve(r2_units, &fee, &qt, &bt, USD_DECIMALS_SCALE)
                .unwrap()
                .passes_rule2_unit_price_delta
        );
        assert!(
            !evaluate_metis_at_reserve(r2_units - 1, &fee, &qt, &bt, USD_DECIMALS_SCALE)
                .unwrap()
                .passes_rule2_unit_price_delta
        );
    }
}

#[test]
fn test_markdown_report_matches_docs_economic_benchmarks_md() {
    let rendered = render_markdown_report().expect("report rendering must succeed");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let doc_path = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .join("docs")
        .join("ECONOMIC_BENCHMARKS.md");

    if std::env::var("ECON_BENCH_UPDATE_DOC").as_deref() == Ok("1") {
        if let Some(parent) = doc_path.parent() {
            fs::create_dir_all(parent).expect("create docs directory");
        }
        fs::write(&doc_path, &rendered).expect("write docs/ECONOMIC_BENCHMARKS.md");
    }

    if !doc_path.exists() {
        let second = render_markdown_report().expect("deterministic re-render must succeed");
        assert!(!rendered.is_empty(), "rendered report must be non-empty");
        assert_eq!(
            rendered, second,
            "econ_bench::render_markdown_report() must be deterministic"
        );
        return;
    }

    let on_disk = fs::read_to_string(&doc_path)
        .expect("docs/ECONOMIC_BENCHMARKS.md must exist and be readable")
        .replace("\r\n", "\n");

    assert_eq!(
        on_disk, rendered,
        "docs/ECONOMIC_BENCHMARKS.md drifted from econ_bench::render_markdown_report()"
    );
}
