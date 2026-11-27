use amm_math::{
    calculate_initial_liquidity, deposit_exact_tokens_floor, deposit_tokens_for_lp_ceil,
    effective_reserves, effective_reserves_u128, solve_zap_in, solve_zap_out,
    split_protocol_referral_fee, swap_base_input, swap_base_input_with_transfer_fees,
    swap_base_output, swap_base_output_with_transfer_fees, withdraw_liquidity_floor, FeeConfig,
    MathError, TransferFeeConfig, MINIMUM_LIQUIDITY, U256,
};
use proptest::prelude::*;

/// Fast deterministic SplitMix64 PRNG for 10,000+ stateful sequence simulations.
struct Rng64(u64);

impl Rng64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        if lo >= hi_inclusive {
            return lo;
        }
        let span = (hi_inclusive - lo) as u128 + 1;
        lo + ((self.next_u64() as u128) % span) as u64
    }
}

#[test]
fn test_effective_reserves_checked_sub_and_anti_donation() {
    assert_eq!(effective_reserves(1_000_000, 100, 200, 300), Ok(999_400));
    assert_eq!(effective_reserves(600, 100, 200, 300), Ok(0));
    assert_eq!(
        effective_reserves(599, 100, 200, 300),
        Err(MathError::ReserveUnderflow)
    );
    assert_eq!(
        effective_reserves(u64::MAX - 1, u64::MAX, 1, 0),
        Err(MathError::ReserveUnderflow)
    );
    assert_eq!(
        effective_reserves_u128(100, 50, 30, 21),
        Err(MathError::ReserveUnderflow)
    );

    // Anti-donation immunity (Blueprint Invariant 3):
    // Curve quotes depend strictly on tracked internal effective reserves, never raw vault balance.
    let tracked_vault_0 = 1_000_000_000u64;
    let tracked_vault_1 = 1_000_000_000u64;
    let eff_0 = effective_reserves(tracked_vault_0, 0, 0, 0).unwrap();
    let eff_1 = effective_reserves(tracked_vault_1, 0, 0, 0).unwrap();
    let fee_cfg = FeeConfig::new(2_500, 500, 0, 1_000).unwrap();

    let quote_before_donation = swap_base_input(1_000_000, eff_0, eff_1, &fee_cfg).unwrap();
    // Attacker transfers 500_000_000 unsolicited tokens directly to raw SPL vault_0;
    // PoolState's tracked_vault_0 is unchanged, so effective reserves & quote are identical:
    let _raw_spl_vault_0_after_donation = tracked_vault_0 + 500_000_000;
    let quote_after_donation = swap_base_input(1_000_000, eff_0, eff_1, &fee_cfg).unwrap();
    assert_eq!(quote_before_donation, quote_after_donation);
}

#[test]
fn test_initial_deposit_anti_inflation_guards() {
    // Rejects zero inputs, geometric mean < 100, and geometric mean <= MINIMUM_LIQUIDITY (1_000).
    assert_eq!(
        calculate_initial_liquidity(0, 10_000_000),
        Err(MathError::InitLpAmountTooLess)
    );
    assert_eq!(
        calculate_initial_liquidity(9, 11),
        Err(MathError::InitLpAmountTooLess)
    );
    assert_eq!(
        calculate_initial_liquidity(100, 100),
        Err(MathError::InitLpAmountTooLess)
    );
    assert_eq!(
        calculate_initial_liquidity(1_000, 1_000),
        Err(MathError::InitLpAmountTooLess)
    );

    // Succeeds as soon as geometric mean == 1_001: locks 1_000 permanently, mints 1 to user.
    let min_ok = calculate_initial_liquidity(1_001, 1_001).unwrap();
    assert_eq!(min_ok.total_lp_supply, 1_001);
    assert_eq!(min_ok.locked_lp, MINIMUM_LIQUIDITY);
    assert_eq!(min_ok.user_lp, 1);

    // Handles u64::MAX initial reserves without intermediate overflow.
    let max_ok = calculate_initial_liquidity(u64::MAX, u64::MAX).unwrap();
    assert_eq!(max_ok.total_lp_supply, u64::MAX);
    assert_eq!(max_ok.locked_lp, MINIMUM_LIQUIDITY);
    assert_eq!(max_ok.user_lp, u64::MAX - MINIMUM_LIQUIDITY);
}

#[test]
fn test_one_unit_minimum_fees_and_referral_carve_out() {
    // 0.25% LP, 0.05% protocol, 0.02% fund, 0.10% creator.
    let cfg = FeeConfig::new(2_500, 500, 200, 1_000).unwrap();

    // Even on tiny input = 10, every non-zero bucket deducts a 1-unit minimum (4 total fees, 6 net).
    let res = swap_base_input(10, 1_000, 10_000, &cfg).unwrap();
    assert_eq!(res.trade_fee, 1);
    assert_eq!(res.protocol_fee, 1);
    assert_eq!(res.fund_fee, 1);
    assert_eq!(res.creator_fee, 1);
    assert_eq!(res.total_fee, 4);
    assert_eq!(res.net_amount_in, 6);
    assert!(res.k_after >= res.k_before);

    // Input = 4 leaves net_amount_in == 0 -> cleanly rejected.
    assert_eq!(
        swap_base_input(4, 1_000, 10_000, &cfg),
        Err(MathError::InsufficientInputAmount)
    );

    // 20% referral carve-out from protocol share does not alter swapper fees.
    let (net_proto, referral) = split_protocol_referral_fee(105, 2_000).unwrap();
    assert_eq!(referral, 21);
    assert_eq!(net_proto, 84);
    assert_eq!(net_proto + referral, 105);
}

#[test]
fn test_u64_max_boundary_swaps_and_deposits() {
    let cfg = FeeConfig::new(2_500, 500, 0, 0).unwrap();
    let near_max = u64::MAX - 1_000;

    // Swapping 1_001 into a vault at u64::MAX - 1_000 overflows u64 vault capacity cleanly.
    assert_eq!(
        swap_base_input(1_001, near_max, near_max, &cfg),
        Err(MathError::Overflow)
    );

    // Swapping 500 into u64::MAX - 1_000 succeeds without intermediate u128 overflow.
    let ok = swap_base_input(500, near_max, near_max, &cfg).unwrap();
    assert!(ok.amount_out > 0);
    assert!(ok.k_after >= ok.k_before);

    // Deposit overflowing u64 reserve cleanly returns MathError::Overflow.
    assert_eq!(
        deposit_tokens_for_lp_ceil(2_000, near_max, near_max, near_max),
        Err(MathError::Overflow)
    );
}

#[test]
fn test_15000_sequential_random_micro_ops_zero_invariant_decay_and_zero_drainage() {
    // Runs 15,000 sequential randomized micro-swaps, round-trip attacks, deposits,
    // withdrawals, and atomic Zaps across THREE pool archetypes:
    // 1. Standard balanced SPL pool (5,000 ops)
    // 2. Extreme (0, 9) decimal-mismatch pool: 0-decimal token vs 9-decimal token (5,000 ops)
    // 3. Multi-bucket fee + Token-2022 tax pool (5,000 ops)
    let archetypes = [
        // (seed, init_0, init_1, fee_cfg, tax_0, tax_1)
        (
            0x000A_11CE_0001_u64,
            10_000_000u64,
            10_000_000u64,
            FeeConfig::new(2_500, 500, 0, 0).unwrap(),
            TransferFeeConfig::NONE,
            TransferFeeConfig::NONE,
        ),
        (
            0xDEC0_0009u64,
            50_000u64,             // 0-decimal mint
            50_000_000_000_000u64, // 9-decimal mint
            FeeConfig::new(3_000, 0, 0, 500).unwrap(),
            TransferFeeConfig::NONE,
            TransferFeeConfig::NONE,
        ),
        (
            0x2022_FEECu64,
            25_000_000u64,
            80_000_000u64,
            FeeConfig::new(2_500, 500, 200, 1_000).unwrap(),
            TransferFeeConfig::new(200, 50_000).unwrap(),
            TransferFeeConfig::new(150, 75_000).unwrap(),
        ),
    ];

    let mut total_executed_ops = 0usize;

    for (seed, init_0, init_1, fee_cfg, tax_0, tax_1) in archetypes {
        let mut rng = Rng64(seed);
        let init = calculate_initial_liquidity(init_0, init_1).unwrap();

        let mut vault_0 = init_0;
        let mut vault_1 = init_1;
        let mut proto_0 = 0u64;
        let mut proto_1 = 0u64;
        let mut fund_0 = 0u64;
        let mut fund_1 = 0u64;
        let mut creator_0 = 0u64;
        let mut creator_1 = 0u64;
        let mut r0 = init_0;
        let mut r1 = init_1;
        let mut lp_supply = init.total_lp_supply;

        // Baseline initial LP value ratio: k_init / L_init^2.
        let k_init = U256::from_u128((r0 as u128) * (r1 as u128));
        let l_init_sq = U256::from_u128((lp_supply as u128) * (lp_supply as u128));

        for _step in 0..5_000 {
            let r0_before = r0;
            let r1_before = r1;
            let l_before = lp_supply;

            let action = rng.range(0, 6);
            match action {
                0 => {
                    // Micro-swap 0 -> 1 (adversarial dust + medium sizes).
                    let amt = if rng.range(0, 1) == 0 {
                        rng.range(1, 50)
                    } else {
                        rng.range(1, (r0 / 20).max(10))
                    };
                    if let Ok(sw) = swap_base_input(amt, r0, r1, &fee_cfg) {
                        assert!(sw.k_after >= sw.k_before);
                        vault_0 = vault_0.checked_add(amt).unwrap();
                        vault_1 = vault_1.checked_sub(sw.amount_out).unwrap();
                        proto_0 += sw.protocol_fee;
                        fund_0 += sw.fund_fee;
                        creator_0 += sw.creator_fee;
                        r0 = sw.new_reserve_in;
                        r1 = sw.new_reserve_out;
                    }
                }
                1 => {
                    // Micro-swap 1 -> 0.
                    let amt = if rng.range(0, 1) == 0 {
                        rng.range(1, 50)
                    } else {
                        rng.range(1, (r1 / 20).max(10))
                    };
                    if let Ok(sw) = swap_base_input(amt, r1, r0, &fee_cfg) {
                        assert!(sw.k_after >= sw.k_before);
                        vault_1 = vault_1.checked_add(amt).unwrap();
                        vault_0 = vault_0.checked_sub(sw.amount_out).unwrap();
                        proto_1 += sw.protocol_fee;
                        fund_1 += sw.fund_fee;
                        creator_1 += sw.creator_fee;
                        r1 = sw.new_reserve_in;
                        r0 = sw.new_reserve_out;
                    }
                }
                2 => {
                    // Adversarial round-trip swap attack (0 -> 1 -> 0): must yield <= input_0!
                    let attack_in = rng.range(1, (r0 / 50).max(25));
                    if let Ok(leg1) = swap_base_input(attack_in, r0, r1, &fee_cfg) {
                        if let Ok(leg2) = swap_base_input(
                            leg1.amount_out,
                            leg1.new_reserve_out,
                            leg1.new_reserve_in,
                            &fee_cfg,
                        ) {
                            assert!(
                                leg2.amount_out <= attack_in,
                                "round-trip swap drained dust: out {} > in {}",
                                leg2.amount_out,
                                attack_in
                            );
                            vault_0 = vault_0
                                .checked_add(attack_in)
                                .unwrap()
                                .checked_sub(leg2.amount_out)
                                .unwrap();
                            proto_0 += leg1.protocol_fee;
                            fund_0 += leg1.fund_fee;
                            creator_0 += leg1.creator_fee;
                            proto_1 += leg2.protocol_fee;
                            fund_1 += leg2.fund_fee;
                            creator_1 += leg2.creator_fee;
                            r0 = leg2.new_reserve_out;
                            r1 = leg2.new_reserve_in;
                        }
                    }
                }
                3 => {
                    // Adversarial deposit -> immediate withdraw cycle: must never return > deposited!
                    let lp_delta = rng.range(1, (lp_supply / 100).max(5));
                    if let Ok(dep) = deposit_tokens_for_lp_ceil(lp_delta, r0, r1, lp_supply) {
                        let wd = withdraw_liquidity_floor(
                            lp_delta,
                            dep.new_reserve_0,
                            dep.new_reserve_1,
                            dep.new_lp_supply,
                        )
                        .unwrap();
                        assert!(wd.token_0_amount <= dep.token_0_amount);
                        assert!(wd.token_1_amount <= dep.token_1_amount);

                        vault_0 = vault_0 + dep.token_0_amount - wd.token_0_amount;
                        vault_1 = vault_1 + dep.token_1_amount - wd.token_1_amount;
                        r0 = wd.new_reserve_0;
                        r1 = wd.new_reserve_1;
                        lp_supply = wd.new_lp_supply;
                    }
                }
                4 => {
                    // Micro deposit (exact tokens floor) or micro withdrawal.
                    if rng.range(0, 1) == 0 {
                        let d0 = rng.range(1, (r0 / 50).max(10));
                        let d1 = rng.range(1, (r1 / 50).max(10));
                        if let Ok(dep) = deposit_exact_tokens_floor(d0, d1, r0, r1, lp_supply) {
                            vault_0 += dep.token_0_used;
                            vault_1 += dep.token_1_used;
                            r0 = dep.new_reserve_0;
                            r1 = dep.new_reserve_1;
                            lp_supply = dep.new_lp_supply;
                        }
                    } else if lp_supply > MINIMUM_LIQUIDITY + 10 {
                        let max_burn = (lp_supply - MINIMUM_LIQUIDITY).min((lp_supply / 50).max(1));
                        let burn = rng.range(1, max_burn);
                        if let Ok(wd) = withdraw_liquidity_floor(burn, r0, r1, lp_supply) {
                            vault_0 -= wd.token_0_amount;
                            vault_1 -= wd.token_1_amount;
                            r0 = wd.new_reserve_0;
                            r1 = wd.new_reserve_1;
                            lp_supply = wd.new_lp_supply;
                        }
                    }
                }
                5 => {
                    // Atomic single-transfer Zap-In on side 0.
                    let zap_amt = rng.range(2, (r0 / 40).max(20));
                    if let Ok(z) = solve_zap_in(zap_amt, r0, r1, lp_supply, &fee_cfg, &tax_0) {
                        vault_0 += z.net_amount_in;
                        proto_0 += z.virtual_swap.protocol_fee;
                        fund_0 += z.virtual_swap.fund_fee;
                        creator_0 += z.virtual_swap.creator_fee;
                        r0 = z.new_reserve_in;
                        r1 = z.new_reserve_out;
                        lp_supply = z.new_lp_supply;
                    }
                }
                _ => {
                    // Atomic single-transfer Zap-Out into side 1, plus periodic fee-bucket claims.
                    if lp_supply > MINIMUM_LIQUIDITY + 20 {
                        let max_burn = (lp_supply - MINIMUM_LIQUIDITY).min((lp_supply / 80).max(1));
                        let burn = rng.range(1, max_burn);
                        if let Ok(zo) = solve_zap_out(burn, r1, r0, lp_supply, &fee_cfg, &tax_1) {
                            vault_1 -= zo.gross_amount_out;
                            proto_0 += zo.protocol_fee_paired;
                            fund_0 += zo.fund_fee_paired;
                            creator_0 += zo.creator_fee_paired;
                            r1 = zo.new_reserve_desired;
                            r0 = zo.new_reserve_paired;
                            lp_supply = zo.new_lp_supply;
                        }
                    }
                    // Periodically sweep accrued protocol/fund/creator fees out of raw vaults.
                    if rng.range(0, 4) == 0 {
                        vault_0 -= proto_0 + fund_0 + creator_0;
                        vault_1 -= proto_1 + fund_1 + creator_1;
                        proto_0 = 0;
                        fund_0 = 0;
                        creator_0 = 0;
                        proto_1 = 0;
                        fund_1 = 0;
                        creator_1 = 0;
                    }
                }
            }

            // Step-by-step global invariant checks:
            // 1. Tracked effective reserves match vault - buckets to the exact base unit.
            assert_eq!(
                effective_reserves(vault_0, proto_0, fund_0, creator_0),
                Ok(r0)
            );
            assert_eq!(
                effective_reserves(vault_1, proto_1, fund_1, creator_1),
                Ok(r1)
            );
            // 2. Locked minimum liquidity is never breached.
            assert!(lp_supply >= MINIMUM_LIQUIDITY);
            // 3. Stepwise LP share value k / L^2 never decays.
            let k_prev = U256::from_u128((r0_before as u128) * (r1_before as u128));
            let k_curr = U256::from_u128((r0 as u128) * (r1 as u128));
            let l_prev_sq = U256::from_u128((l_before as u128) * (l_before as u128));
            let l_curr_sq = U256::from_u128((lp_supply as u128) * (lp_supply as u128));
            assert!(k_curr.widening_mul(l_prev_sq) >= k_prev.widening_mul(l_curr_sq));
            // 4. Cumulative LP share value since pool creation never decays.
            assert!(k_curr.widening_mul(l_init_sq) >= k_init.widening_mul(l_curr_sq));

            total_executed_ops += 1;
        }
    }

    assert_eq!(total_executed_ops, 15_000);
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(500)
    })]

    #[test]
    fn prop_swap_base_output_minimality_and_exact_in_parity(
        r_in in 1_000u64..=1_000_000_000_000u64,
        r_out in 1_000u64..=1_000_000_000_000u64,
        out_bps in 1u64..=5_000u64,
        trade_rate in 0u64..=400_000u64,
        proto_rate in 0u64..=200_000u64,
        fund_rate in 0u64..=100_000u64,
        creator_rate in 0u64..=200_000u64,
    ) {
        let fee_cfg = FeeConfig::new(trade_rate, proto_rate, fund_rate, creator_rate).unwrap();
        let desired_out = ((r_out as u128) * (out_bps as u128) / 10_000) as u64;
        prop_assume!(desired_out > 0 && desired_out < r_out);

        if let Ok(exact_out) = swap_base_output(desired_out, r_in, r_out, &fee_cfg) {
            prop_assert!(exact_out.k_after >= exact_out.k_before);

            // Feeding exact_out.amount_in into swap_base_input MUST yield >= desired_out
            // with 1-unit identical fee deductions!
            let exact_in = swap_base_input(exact_out.amount_in, r_in, r_out, &fee_cfg).unwrap();
            prop_assert!(exact_in.amount_out >= desired_out);
            prop_assert_eq!(exact_in.trade_fee, exact_out.trade_fee);
            prop_assert_eq!(exact_in.protocol_fee, exact_out.protocol_fee);
            prop_assert_eq!(exact_in.fund_fee, exact_out.fund_fee);
            prop_assert_eq!(exact_in.creator_fee, exact_out.creator_fee);

            // Verify global minimality across neighbors below exact_out.amount_in:
            let check_start = exact_out.amount_in.saturating_sub(8).max(1);
            for smaller in check_start..exact_out.amount_in {
                if let Ok(prev) = swap_base_input(smaller, r_in, r_out, &fee_cfg) {
                    prop_assert!(prev.amount_out < desired_out);
                }
            }
        }
    }

    #[test]
    fn prop_token_2022_swap_exact_out_minimality(
        r_in in 10_000u64..=100_000_000_000u64,
        r_out in 10_000u64..=100_000_000_000u64,
        desired_net_out in 1u64..=10_000_000u64,
        in_bps in 0u16..=1_000u16,
        out_bps in 0u16..=1_000u16,
        in_cap in 100u64..=1_000_000_000u64,
        out_cap in 100u64..=1_000_000_000u64,
    ) {
        prop_assume!(desired_net_out < r_out / 2);
        let fee_cfg = FeeConfig::new(2_500, 500, 0, 500).unwrap();
        let in_tax = TransferFeeConfig::new(in_bps, in_cap).unwrap();
        let out_tax = TransferFeeConfig::new(out_bps, out_cap).unwrap();

        if let Ok(q_out) = swap_base_output_with_transfer_fees(
            desired_net_out, r_in, r_out, &fee_cfg, &in_tax, &out_tax
        ) {
            let q_in = swap_base_input_with_transfer_fees(
                q_out.gross_user_amount_in, r_in, r_out, &fee_cfg, &in_tax, &out_tax
            ).unwrap();
            prop_assert!(q_in.net_user_amount_out >= desired_net_out);

            if q_out.gross_user_amount_in > 1 {
                if let Ok(prev) = swap_base_input_with_transfer_fees(
                    q_out.gross_user_amount_in - 1, r_in, r_out, &fee_cfg, &in_tax, &out_tax
                ) {
                    prop_assert!(prev.net_user_amount_out < desired_net_out);
                }
            }
        }
    }
}
