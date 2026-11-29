use amm_math::{
    calculate_initial_liquidity, deposit_exact_tokens_floor, mul_div_floor,
    simulate_external_router_zap_in, solve_zap_in, solve_zap_in_swap_amount, solve_zap_out,
    solve_zap_out_exact_out, swap_base_input, FeeConfig, TransferFeeConfig, FEE_RATE_DENOMINATOR,
    MINIMUM_LIQUIDITY, U256,
};
use proptest::prelude::*;

/// Reproduces Blueprint Section 2.3's headline Native Atomic Zap benchmark:
/// - Pool TVL: `$200,000` (`$100,000` Token A + `$100,000` Token B, 6 decimals)
/// - Single-sided Zap-In: `$10,000` Token A
/// - Pool swap fee: `0.25%` (`2_500 / 1_000_000`)
/// - Token-2022 transfer taxes: `2%` (`200 bps`) on Token A AND `2%` (`200 bps`) on Token B
///
/// Verifies:
/// 1. Native single-transfer Zap mints `~4.7795%` of initial LP supply (`4_779_530_xxx`).
/// 2. External two-transfer router Zap mints `~4.6828%` of initial LP supply (`4_682_890_xxx`).
/// 3. Native Zap delivers `>= +2.0%` (`~+2.06%`) more LP tokens than external router Zap!
/// 4. Vault B balance is completely untouched (`new_reserve_out == reserve_out`).
#[test]
fn test_blueprint_section_2_3_zap_benchmark() {
    let decimals_scale = 1_000_000u64; // 6 decimals (USDC-scale)
    let reserve_a = 100_000 * decimals_scale; // $100,000
    let reserve_b = 100_000 * decimals_scale; // $100,000 ($200,000 TVL)
    let init = calculate_initial_liquidity(reserve_a, reserve_b).unwrap();
    let lp_supply = init.total_lp_supply; // 100_000_000_000

    let zap_in_a = 10_000 * decimals_scale; // $10,000 single-sided Token A
    let fee_cfg = FeeConfig::new(2_500, 0, 0, 0).unwrap(); // 0.25% swap fee
    let tax_a = TransferFeeConfig::new(200, u64::MAX).unwrap(); // 2.00% Token-2022 tax
    let tax_b = TransferFeeConfig::new(200, u64::MAX).unwrap(); // 2.00% Token-2022 tax

    let native = solve_zap_in(zap_in_a, reserve_a, reserve_b, lp_supply, &fee_cfg, &tax_a).unwrap();
    let external = simulate_external_router_zap_in(
        zap_in_a, reserve_a, reserve_b, lp_supply, &fee_cfg, &tax_a, &tax_b,
    )
    .unwrap();

    // Verify Vault B untouched on native single-transfer Zap:
    assert_eq!(native.new_reserve_out, reserve_b);
    assert_eq!(native.net_amount_in, 9_800 * decimals_scale);

    // Verify native share in basis-points*100 (1_000_000 = 100.0000%):
    // Blueprint reports 4.7795% -> 47_795 in parts-per-million.
    let native_share_ppm =
        mul_div_floor(native.lp_minted as u128, 1_000_000, lp_supply as u128).unwrap();
    assert_eq!(native_share_ppm, 47_795);

    // Blueprint reports 4.6828% for external two-transfer router Zap -> 46_828 in ppm.
    let external_share_ppm =
        mul_div_floor(external.lp_minted as u128, 1_000_000, lp_supply as u128).unwrap();
    assert_eq!(external_share_ppm, 46_828);

    // Also verify no alternative external swap split around external.swap_gross_in beats native:
    let mut best_external_lp = external.lp_minted;
    for delta in -500i64..=500i64 {
        let candidate_swap = (external.swap_gross_in as i128 + delta as i128) as u64;
        let candidate_dep = zap_in_a - candidate_swap;
        let net_swap_a = amm_math::calculate_net_received(candidate_swap, &tax_a).unwrap();
        let sw = swap_base_input(net_swap_a, reserve_a, reserve_b, &fee_cfg).unwrap();
        let b_wallet = amm_math::calculate_net_received(sw.amount_out, &tax_b).unwrap();
        let a_vault = amm_math::calculate_net_received(candidate_dep, &tax_a).unwrap();
        let b_vault = amm_math::calculate_net_received(b_wallet, &tax_b).unwrap();
        let dep = deposit_exact_tokens_floor(
            a_vault,
            b_vault,
            sw.new_reserve_in,
            sw.new_reserve_out,
            lp_supply,
        )
        .unwrap();
        best_external_lp = best_external_lp.max(dep.lp_minted);
    }

    // Assert native Zap mints >= +2.0% more LP tokens (specifically ~+2.06%, i.e., 206 bps):
    assert!(
        (native.lp_minted as u128) * 10_000 >= (best_external_lp as u128) * 10_200,
        "expected >= +2.0% LP gain, got native={} vs best_external={}",
        native.lp_minted,
        best_external_lp
    );

    let gain_bps = mul_div_floor(
        (native.lp_minted - best_external_lp) as u128,
        10_000,
        best_external_lp as u128,
    )
    .unwrap();
    assert_eq!(gain_bps, 206); // +2.06% exact!
}

#[test]
fn test_zap_in_and_zap_out_decimal_mismatch_0_and_9() {
    // Token 0 has 0 decimals (reserve = 10_000), Token 1 has 9 decimals (reserve = 10_000 * 10^9).
    let r0 = 10_000u64;
    let r1 = 10_000_000_000_000u64;
    let init = calculate_initial_liquidity(r0, r1).unwrap();
    let fee_cfg = FeeConfig::new(2_500, 500, 0, 500).unwrap();
    let tax = TransferFeeConfig::new(100, u64::MAX).unwrap();

    // Zap-In 500 units of 0-decimal token:
    let zi_0 = solve_zap_in(500, r0, r1, init.total_lp_supply, &fee_cfg, &tax).unwrap();
    assert!(zi_0.lp_minted > 0);
    assert_eq!(zi_0.new_reserve_out, r1);

    // Zap-In 500 * 10^9 units of 9-decimal token:
    let zi_1 = solve_zap_in(
        500_000_000_000,
        r1,
        r0,
        init.total_lp_supply,
        &fee_cfg,
        &tax,
    )
    .unwrap();
    assert!(zi_1.lp_minted > 0);
    assert_eq!(zi_1.new_reserve_out, r0);

    // Zap-Out burning LP shares back into 9-decimal token:
    let zo = solve_zap_out(
        zi_0.lp_minted,
        zi_0.new_reserve_out,
        zi_0.new_reserve_in,
        zi_0.new_lp_supply,
        &fee_cfg,
        &tax,
    )
    .unwrap();
    assert!(zo.net_amount_out > 0);
}

/// Computes the exact LP minted for an explicit virtual swap split `s` (`0 < s < net_amount_in`),
/// returning `None` if the split yields dust, 0 LP, or violates non-dilution.
fn eval_explicit_zap_in_lp(
    swap_amount: u64,
    net_amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
    lp_supply: u64,
    fee_config: &FeeConfig,
) -> Option<u64> {
    if swap_amount == 0 || swap_amount >= net_amount_in {
        return None;
    }
    let sw = swap_base_input(swap_amount, reserve_in, reserve_out, fee_config).ok()?;
    let rem = net_amount_in.checked_sub(swap_amount)?;
    let lp_from_in =
        mul_div_floor(rem as u128, lp_supply as u128, sw.new_reserve_in as u128).ok()?;
    let lp_from_paired = mul_div_floor(
        sw.amount_out as u128,
        lp_supply as u128,
        sw.new_reserve_out as u128,
    )
    .ok()?;
    let lp = u64::try_from(lp_from_in.min(lp_from_paired)).ok()?;
    if lp == 0 {
        return None;
    }
    let k_before = U256::from_u128((reserve_in as u128) * (reserve_out as u128));
    let k_after = U256::from_u128(((sw.new_reserve_in + rem) as u128) * (reserve_out as u128));
    let l_before_sq = U256::from_u128((lp_supply as u128) * (lp_supply as u128));
    let l_after = lp_supply.checked_add(lp)?;
    let l_after_sq = U256::from_u128((l_after as u128) * (l_after as u128));
    if k_after.widening_mul(l_before_sq) < k_before.widening_mul(l_after_sq) {
        return None;
    }
    Some(lp)
}

#[test]
fn test_solve_zap_in_small_input_counterexample_optimal() {
    // TRE-23 review counterexample: continuous s* ~ 4.99875 floors to 4, which yields only 3 LP,
    // whereas discrete split s = 5 yields 4 LP (33% more LP on small discrete inputs).
    let fee_cfg = FeeConfig::ZERO;
    let tax = TransferFeeConfig::default();
    let net_in = 10u64;
    let r_in = 10_000u64;
    let r_out = 10_000u64;
    let lp_supply = 10_000u64;

    assert_eq!(
        eval_explicit_zap_in_lp(4, net_in, r_in, r_out, lp_supply, &fee_cfg),
        Some(3)
    );
    assert_eq!(
        eval_explicit_zap_in_lp(5, net_in, r_in, r_out, lp_supply, &fee_cfg),
        Some(4)
    );

    let res = solve_zap_in(net_in, r_in, r_out, lp_supply, &fee_cfg, &tax).unwrap();
    assert_eq!(res.swap_amount, 5);
    assert_eq!(res.lp_minted, 4);
}

#[test]
fn test_solve_zap_in_exhaustive_small_domain_optimality() {
    // Exhaustively brute-force all candidate integer splits `1..net_amount_in` across varied
    // reserves (symmetric, skewed, 0-vs-6 decimal mismatch), fee configs (zero + 1-unit minimums),
    // and transfer taxes, verifying `solve_zap_in` always achieves the global discrete maximum.
    let reserve_cases: &[(u64, u64, u64)] = &[
        (10_000, 10_000, 10_000),
        (5_000, 20_000, 10_000),
        (2_500, 100_000, 15_000),
        (10_000, 10_000_000_000, 316_227_766),
        (100, 100_000, 3_162),
    ];
    let fee_cases = [
        FeeConfig::ZERO,
        FeeConfig::new(2_500, 0, 0, 0).unwrap(),
        FeeConfig::new(2_000, 400, 100, 500).unwrap(),
        FeeConfig::new(50_000, 10_000, 5_000, 10_000).unwrap(),
    ];
    let tax_cases = [
        TransferFeeConfig::default(),
        TransferFeeConfig::new(200, u64::MAX).unwrap(),
    ];
    let input_amounts: &[u64] = &[2, 3, 4, 5, 7, 9, 10, 11, 15, 23, 37, 64, 99, 120];

    for &(r_in, r_out, lp_supply) in reserve_cases {
        for fee_cfg in &fee_cases {
            for tax in &tax_cases {
                for &amount_in_total in input_amounts {
                    let net_in = amm_math::calculate_net_received(amount_in_total, tax).unwrap();
                    if net_in < 2 {
                        assert!(solve_zap_in(
                            amount_in_total,
                            r_in,
                            r_out,
                            lp_supply,
                            fee_cfg,
                            tax
                        )
                        .is_err());
                        continue;
                    }

                    let mut brute_best: Option<(u64, u64)> = None; // (lp_minted, swap_amount)
                    for s in 1..net_in {
                        if let Some(lp) =
                            eval_explicit_zap_in_lp(s, net_in, r_in, r_out, lp_supply, fee_cfg)
                        {
                            let replace = match brute_best {
                                None => true,
                                Some((best_lp, _)) => lp > best_lp,
                            };
                            if replace {
                                brute_best = Some((lp, s));
                            }
                        }
                    }

                    let actual =
                        solve_zap_in(amount_in_total, r_in, r_out, lp_supply, fee_cfg, tax);
                    match brute_best {
                        None => assert!(
                            actual.is_err(),
                            "expected Err when no valid split exists for r=({r_in},{r_out}) in={amount_in_total}"
                        ),
                        Some((best_lp, best_s)) => {
                            let res = actual.unwrap_or_else(|e| {
                                panic!(
                                    "solve_zap_in failed unexpectedly ({e:?}) when brute force found lp={best_lp} at s={best_s}"
                                )
                            });
                            assert_eq!(
                                res.lp_minted, best_lp,
                                "sub-optimal lp_minted for r=({r_in},{r_out}) in={amount_in_total} fee={fee_cfg:?} tax={tax:?}: got lp={} (s={}) vs optimal lp={best_lp} (s={best_s})",
                                res.lp_minted, res.swap_amount
                            );
                        }
                    }
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(500)
    })]

    #[test]
    fn prop_solve_zap_in_closed_form_matches_ratio_and_never_dilutes(
        r_a in 10_000u64..=100_000_000_000u64,
        r_b in 10_000u64..=100_000_000_000u64,
        zap_in in 1_000u64..=10_000_000_000u64,
        trade_rate in 0u64..=50_000u64,
        proto_rate in 0u64..=10_000u64,
        creator_rate in 0u64..=10_000u64,
        tax_bps in 0u16..=1_000u16,
    ) {
        let init = calculate_initial_liquidity(r_a, r_b).unwrap();
        let lp_supply = init.total_lp_supply;
        let fee_cfg = FeeConfig::new(trade_rate, proto_rate, 0, creator_rate).unwrap();
        let tax = TransferFeeConfig::new(tax_bps, u64::MAX).unwrap();

        if let Ok(res) = solve_zap_in(zap_in, r_a, r_b, lp_supply, &fee_cfg, &tax) {
            prop_assert_eq!(res.new_reserve_out, r_b);
            prop_assert!(res.lp_minted > 0);

            if proto_rate == 0 && creator_rate == 0 && res.net_amount_in >= 2 {
                let raw_s = solve_zap_in_swap_amount(
                    r_a as u128,
                    res.net_amount_in as u128,
                    trade_rate,
                    FEE_RATE_DENOMINATOR,
                ).unwrap() as u64;
                if let Some(raw_lp) = eval_explicit_zap_in_lp(
                    raw_s, res.net_amount_in, r_a, r_b, lp_supply, &fee_cfg
                ) {
                    prop_assert!(res.lp_minted >= raw_lp);
                }
            }

            // Local integer optimality check around chosen split:
            for cand_s in [res.swap_amount.saturating_sub(1), res.swap_amount.saturating_add(1)] {
                if let Some(neigh_lp) = eval_explicit_zap_in_lp(
                    cand_s, res.net_amount_in, r_a, r_b, lp_supply, &fee_cfg
                ) {
                    prop_assert!(res.lp_minted >= neigh_lp);
                }
            }

            // Non-dilution invariant: k_after * L_before^2 >= k_before * L_after^2
            let k_before = U256::from_u128((r_a as u128) * (r_b as u128));
            let k_after = U256::from_u128((res.new_reserve_in as u128) * (res.new_reserve_out as u128));
            let l_before_sq = U256::from_u128((lp_supply as u128) * (lp_supply as u128));
            let l_after_sq = U256::from_u128((res.new_lp_supply as u128) * (res.new_lp_supply as u128));
            prop_assert!(k_after.widening_mul(l_before_sq) >= k_before.widening_mul(l_after_sq));
        }
    }

    #[test]
    fn prop_solve_zap_out_exact_out_minimality(
        r_desired in 50_000u64..=10_000_000_000u64,
        r_paired in 50_000u64..=10_000_000_000u64,
        target_bps in 1u64..=3_000u64,
        trade_rate in 0u64..=30_000u64,
        out_tax_bps in 0u16..=500u16,
    ) {
        let init = calculate_initial_liquidity(r_desired, r_paired).unwrap();
        let lp_supply = init.total_lp_supply;
        prop_assume!(lp_supply > MINIMUM_LIQUIDITY + 100);

        let fee_cfg = FeeConfig::new(trade_rate, 500, 0, 0).unwrap();
        let out_tax = TransferFeeConfig::new(out_tax_bps, u64::MAX).unwrap();
        let target_net = ((r_desired as u128) * (target_bps as u128) / 10_000).max(1) as u64;

        if let Ok(res) = solve_zap_out_exact_out(
            target_net, r_desired, r_paired, lp_supply, &fee_cfg, &out_tax
        ) {
            prop_assert!(res.net_amount_out >= target_net);
            if res.lp_burned > 1 {
                if let Ok(prev) = solve_zap_out(
                    res.lp_burned - 1, r_desired, r_paired, lp_supply, &fee_cfg, &out_tax
                ) {
                    prop_assert!(prev.net_amount_out < target_net);
                }
            }
        }
    }
}
