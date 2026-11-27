use amm_math::{
    isqrt_u128, isqrt_u256, mul_div_ceil, mul_div_ceil_u256, mul_div_floor, mul_div_floor_u256,
    mul_q64_64_ceil, mul_q64_64_floor, mul_q64_96_ceil, mul_q64_96_floor, ratio_to_q64_64_ceil,
    ratio_to_q64_64_floor, ratio_to_q64_96_floor, reserves_to_sqrt_price_q64_64_floor,
    reserves_to_sqrt_price_q64_96_floor, sqrt_price_q64_64_to_price_q64_64_floor,
    sqrt_price_q64_64_to_q64_96, sqrt_price_q64_96_to_q64_64_ceil,
    sqrt_price_q64_96_to_q64_64_floor, MathError, Q64, Q64_U256, Q96_U256, U256, U512,
};
use proptest::prelude::*;

#[test]
fn test_u256_ord_and_limb_boundaries() {
    let low_max = U256::from_le_limbs([u64::MAX, 0, 0, 0]);
    let limb1_one = U256::from_le_limbs([0, 1, 0, 0]);
    let limb2_one = U256::from_le_limbs([0, 0, 1, 0]);
    let limb3_one = U256::from_le_limbs([0, 0, 0, 1]);

    assert!(U256::ZERO < U256::ONE);
    assert!(low_max < limb1_one);
    assert!(limb1_one < limb2_one);
    assert!(limb2_one < limb3_one);
    assert!(limb3_one < U256::MAX);

    assert_eq!(low_max.checked_add(U256::ONE), Some(limb1_one));
    assert_eq!(limb1_one.checked_sub(U256::ONE), Some(low_max));
    assert_eq!(U256::MAX.checked_add(U256::ONE), None);
    assert_eq!(U256::ZERO.checked_sub(U256::ONE), None);
}

#[test]
fn test_mul_div_u128_and_u256_extremes() {
    assert_eq!(mul_div_floor(100, 200, 0), Err(MathError::DivisionByZero));
    assert_eq!(mul_div_ceil(100, 200, 0), Err(MathError::DivisionByZero));

    // Intermediate product exceeds u128::MAX while quotient fits in u128::MAX.
    let f = mul_div_floor(u128::MAX, u128::MAX - 1, u128::MAX).unwrap();
    assert_eq!(f, u128::MAX - 1);

    // (u128::MAX * u128::MAX) / u128::MAX == u128::MAX exactly.
    assert_eq!(
        mul_div_floor(u128::MAX, u128::MAX, u128::MAX),
        Ok(u128::MAX)
    );
    assert_eq!(mul_div_ceil(u128::MAX, u128::MAX, u128::MAX), Ok(u128::MAX));

    // Quotient overflows u128::MAX when denominator is 1 and a * b > u128::MAX.
    assert_eq!(mul_div_floor(u128::MAX, 2, 1), Err(MathError::Overflow));
    assert_eq!(mul_div_ceil(u128::MAX, 2, 1), Err(MathError::Overflow));

    // U256 * U256 / U256 via U512 intermediate:
    assert_eq!(
        mul_div_floor_u256(U256::MAX, U256::MAX, U256::MAX),
        Ok(U256::MAX)
    );
    assert_eq!(
        mul_div_ceil_u256(U256::MAX, U256::MAX, U256::MAX),
        Ok(U256::MAX)
    );
    assert_eq!(
        mul_div_floor_u256(U256::MAX, U256::from_u64(2), U256::ONE),
        Err(MathError::Overflow)
    );
}

#[test]
fn test_isqrt_exact_boundaries() {
    for n in 0u128..=10_000 {
        let r = isqrt_u128(n);
        assert!(r * r <= n);
        assert!((r + 1) * (r + 1) > n);
        assert_eq!(isqrt_u256(U256::from_u128(n)), U256::from_u128(r));
    }

    assert_eq!(isqrt_u128(u128::MAX), u64::MAX as u128);
    assert_eq!(isqrt_u256(U256::MAX), U256::from_u128(u128::MAX));

    // Test k^2 - 1, k^2, k^2 + 1 around large 128-bit roots.
    for &k in &[
        1u128 << 64,
        (1u128 << 96) + 123_456_789,
        u128::MAX - 1,
        u128::MAX,
    ] {
        let ku = U256::from_u128(k);
        let sq = ku.checked_mul(ku).unwrap();
        assert_eq!(isqrt_u256(sq), ku);
        assert_eq!(
            isqrt_u256(sq.checked_sub(U256::ONE).unwrap()),
            U256::from_u128(k - 1)
        );
        if let Some(sq_plus_1) = sq.checked_add(U256::ONE) {
            assert_eq!(isqrt_u256(sq_plus_1), ku);
        }
    }
}

#[test]
fn test_q64_exact_denominator_vs_frac_mask_regression() {
    // Blueprint Section 3.2 Invariant 1 (Sec3 DeFiTuna audit finding):
    // Fixed-point denominators MUST be exact Q64 = 1u128 << 64, never u64::MAX (FRAC_MASK).
    let frac_mask = u64::MAX as u128;
    assert_eq!(Q64, 1u128 << 64);
    assert_eq!(Q64 - frac_mask, 1);

    let unit_q64 = ratio_to_q64_64_floor(1, 1).unwrap();
    assert_eq!(unit_q64, Q64);
    assert_eq!(ratio_to_q64_64_ceil(1, 1).unwrap(), Q64);

    // Multiplying by unit 1.0 in Q64.64 returns exact identity with zero drift:
    let sample = 10_000_000_000_000u128;
    assert_eq!(mul_q64_64_floor(sample, unit_q64).unwrap(), sample);
    assert_eq!(mul_q64_64_ceil(sample, unit_q64).unwrap(), sample);

    // Squaring unit sqrt_price_x64 == Q64 yields exact Q64 (whereas dividing by u64::MAX yields Q64 + 1):
    let price_q64 = sqrt_price_q64_64_to_price_q64_64_floor(Q64).unwrap();
    assert_eq!(price_q64, Q64);
    let buggy_frac_mask_div = mul_div_floor(Q64, Q64, frac_mask).unwrap();
    assert_eq!(buggy_frac_mask_div, Q64 + 1);
}

#[test]
fn test_q64_96_and_decimal_mismatch_sqrt_prices() {
    assert_eq!(Q64_U256.as_u128().unwrap(), Q64);
    assert_eq!(ratio_to_q64_96_floor(1, 1).unwrap(), Q96_U256);
    assert_eq!(mul_q64_96_floor(5_000_000, Q96_U256).unwrap(), 5_000_000);
    assert_eq!(mul_q64_96_ceil(5_000_000, Q96_U256).unwrap(), 5_000_000);

    // Balanced reserves -> sqrt_price == 1.0 in both Q64.64 and Q64.96.
    let sp64 = reserves_to_sqrt_price_q64_64_floor(100_000_000, 100_000_000).unwrap();
    let sp96 = reserves_to_sqrt_price_q64_96_floor(100_000_000, 100_000_000).unwrap();
    assert_eq!(sp64, Q64);
    assert_eq!(sp96, Q96_U256);
    assert_eq!(sqrt_price_q64_64_to_q64_96(sp64).unwrap(), sp96);
    assert_eq!(sqrt_price_q64_96_to_q64_64_floor(sp96).unwrap(), sp64);
    assert_eq!(sqrt_price_q64_96_to_q64_64_ceil(sp96).unwrap(), sp64);

    // Extreme (0, 9) decimal mismatch: reserve_0 = 1 (0 decimals), reserve_1 = 10^18.
    // sqrt(10^18 / 1) = 10^9, so sqrt_price_x64 == 10^9 * 2^64.
    let sp64_mismatch = reserves_to_sqrt_price_q64_64_floor(1, 1_000_000_000_000_000_000).unwrap();
    assert_eq!(sp64_mismatch, 1_000_000_000u128 * Q64);

    // Extreme u64::MAX ratio: reserve_0 = 1, reserve_1 = u64::MAX.
    let sp96_max = reserves_to_sqrt_price_q64_96_floor(1, u64::MAX as u128).unwrap();
    assert!(sp96_max > Q96_U256);
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(512)
    })]

    #[test]
    fn prop_isqrt_u256_exact(l0 in any::<u64>(), l1 in any::<u64>(), l2 in any::<u64>(), l3 in any::<u64>()) {
        let n = U256::from_le_limbs([l0, l1, l2, l3]);
        let r = isqrt_u256(n);
        let r_sq = r.widening_mul(r);
        let n_512 = U512::from_lo_hi(n, U256::ZERO);
        prop_assert!(r_sq <= n_512);

        let r_plus_1 = r.checked_add(U256::ONE).unwrap();
        let next_sq = r_plus_1.widening_mul(r_plus_1);
        prop_assert!(next_sq > n_512);
    }

    #[test]
    fn prop_u256_div_rem_identity(
        n0 in any::<u64>(), n1 in any::<u64>(), n2 in any::<u64>(), n3 in any::<u64>(),
        d0 in any::<u64>(), d1 in any::<u64>(), d2 in any::<u64>(), d3 in 0u64..=u64::MAX,
        shift in 0u32..4,
    ) {
        let dividend = U256::from_le_limbs([n0, n1, n2, n3]);
        // Mix full-width and narrower divisors so multi-limb paths are heavily exercised.
        let mut div_limbs = [d0, d1, d2, d3];
        for limb in div_limbs.iter_mut().skip(4 - shift as usize) {
            *limb = 0;
        }
        let divisor = U256::from_le_limbs(div_limbs);
        prop_assume!(!divisor.is_zero());

        let (q, r) = dividend.checked_div_rem(divisor).unwrap();
        prop_assert!(r < divisor);
        let reconstructed = q.checked_mul(divisor).unwrap().checked_add(r).unwrap();
        prop_assert_eq!(reconstructed, dividend);
    }

    #[test]
    fn prop_mul_div_floor_and_ceil_bounds(
        a in any::<u128>(),
        b in any::<u128>(),
        d in 1u128..=u128::MAX,
    ) {
        let floor_res = mul_div_floor(a, b, d);
        let ceil_res = mul_div_ceil(a, b, d);
        if let (Ok(fl), Ok(ce)) = (floor_res, ceil_res) {
            prop_assert!(ce >= fl);
            prop_assert!(ce - fl <= 1);
            // Verify fl * d <= a * b <= ce * d in U256.
            let ab = U256::from_u128(a).widening_mul(U256::from_u128(b)).lo();
            let fl_d = U256::from_u128(fl).widening_mul(U256::from_u128(d)).lo();
            let ce_d = U256::from_u128(ce).widening_mul(U256::from_u128(d)).lo();
            prop_assert!(fl_d <= ab);
            prop_assert!(ab <= ce_d);
        }
    }
}
