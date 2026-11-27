use amm_math::{
    calculate_gross_amount_for_net, calculate_inverse_transfer_fee, calculate_net_received,
    calculate_transfer_fee, MathError, TransferFeeConfig, MAX_TRANSFER_FEE_BASIS_POINTS,
};
use proptest::prelude::*;

#[test]
fn test_transfer_fee_validation_and_zero_cases() {
    assert_eq!(
        TransferFeeConfig::new(10_001, 1_000),
        Err(MathError::InvalidFeeRate)
    );
    let invalid = TransferFeeConfig {
        transfer_fee_basis_points: 10_001,
        maximum_fee: 1_000,
    };
    assert_eq!(
        calculate_transfer_fee(100, &invalid),
        Err(MathError::InvalidFeeRate)
    );
    assert_eq!(
        calculate_inverse_transfer_fee(100, &invalid),
        Err(MathError::InvalidFeeRate)
    );

    let none = TransferFeeConfig::NONE;
    assert_eq!(calculate_transfer_fee(1_234_567, &none), Ok(0));
    assert_eq!(calculate_net_received(1_234_567, &none), Ok(1_234_567));
    let inv = calculate_inverse_transfer_fee(1_234_567, &none).unwrap();
    assert_eq!(inv.gross_amount, 1_234_567);
    assert_eq!(inv.transfer_fee, 0);
    assert_eq!(inv.net_received, 1_234_567);

    // Non-zero bps with maximum_fee == 0 charges 0 fee.
    let zero_cap = TransferFeeConfig::new(500, 0).unwrap();
    assert_eq!(calculate_transfer_fee(999_999, &zero_cap), Ok(0));
    assert_eq!(
        calculate_gross_amount_for_net(999_999, &zero_cap),
        Ok(999_999)
    );
}

#[test]
fn test_transfer_fee_100_percent_edge_cases() {
    // 100% (10_000 bps) where fee MUST equal min(amount, maximum_fee).
    let capped_100 = TransferFeeConfig::new(MAX_TRANSFER_FEE_BASIS_POINTS, 250).unwrap();
    assert_eq!(calculate_transfer_fee(0, &capped_100), Ok(0));
    assert_eq!(calculate_transfer_fee(100, &capped_100), Ok(100));
    assert_eq!(calculate_net_received(100, &capped_100), Ok(0));
    assert_eq!(calculate_transfer_fee(250, &capped_100), Ok(250));
    assert_eq!(calculate_net_received(250, &capped_100), Ok(0));
    assert_eq!(calculate_transfer_fee(251, &capped_100), Ok(250));
    assert_eq!(calculate_net_received(251, &capped_100), Ok(1));
    assert_eq!(calculate_transfer_fee(1_000, &capped_100), Ok(250));
    assert_eq!(calculate_net_received(1_000, &capped_100), Ok(750));

    // Inverse at 100% bps with cap = 250: to receive target_net = 1, must send 251;
    // sending 250 yields 0.
    let inv_1 = calculate_inverse_transfer_fee(1, &capped_100).unwrap();
    assert_eq!(inv_1.gross_amount, 251);
    assert_eq!(inv_1.transfer_fee, 250);
    assert_eq!(inv_1.net_received, 1);
    assert_eq!(calculate_net_received(250, &capped_100), Ok(0));

    // Uncapped 100% (maximum_fee = u64::MAX): impossible to receive >= 1 net unit in u64.
    let uncapped_100 = TransferFeeConfig::new(MAX_TRANSFER_FEE_BASIS_POINTS, u64::MAX).unwrap();
    assert_eq!(
        calculate_transfer_fee(u64::MAX, &uncapped_100),
        Ok(u64::MAX)
    );
    assert_eq!(calculate_net_received(u64::MAX, &uncapped_100), Ok(0));
    assert_eq!(
        calculate_inverse_transfer_fee(1, &uncapped_100),
        Err(MathError::Overflow)
    );
    assert_eq!(
        calculate_inverse_transfer_fee(0, &uncapped_100)
            .unwrap()
            .gross_amount,
        0
    );
}

#[test]
fn test_inverse_transfer_fee_across_max_fee_cap_transitions() {
    // Exhaustively sweep around the maximum_fee cap transition for diverse basis points.
    let cases = [
        (1u16, 10u64),
        (33, 50),
        (200, 100),
        (250, 250),
        (333, 1_000),
        (2_500, 500),
        (7_777, 1_234),
        (9_999, 9_999),
        (10_000, 500),
    ];

    for (bps, max_fee) in cases {
        let cfg = TransferFeeConfig::new(bps, max_fee).unwrap();
        // Kink occurs roughly where gross * bps / 10_000 == max_fee -> target_net ~ max_fee * (10_000 - bps) / bps.
        let kink_net = if bps == 10_000 {
            1
        } else {
            ((max_fee as u128) * ((10_000 - bps) as u128) / (bps as u128)) as u64
        };
        let start = kink_net.saturating_sub(150);
        let end = kink_net.saturating_add(150);

        for target_net in start..=end {
            let inv = calculate_inverse_transfer_fee(target_net, &cfg).unwrap();
            let actual_net = calculate_net_received(inv.gross_amount, &cfg).unwrap();
            assert_eq!(inv.net_received, actual_net);
            assert!(
                actual_net >= target_net,
                "net {} < target {} for {:?}",
                actual_net,
                target_net,
                cfg
            );
            if target_net == 0 {
                assert_eq!(inv.gross_amount, 0);
            } else {
                let prev_net = calculate_net_received(inv.gross_amount - 1, &cfg).unwrap();
                assert!(
                    prev_net < target_net,
                    "gross {} not minimal (prev_net {} >= target {}) for {:?}",
                    inv.gross_amount,
                    prev_net,
                    target_net,
                    cfg
                );
            }
        }
    }
}

#[test]
fn test_u64_max_boundary_transfer_fees() {
    let cfg = TransferFeeConfig::new(200, u64::MAX).unwrap();
    let max_achievable_net = calculate_net_received(u64::MAX, &cfg).unwrap();
    let inv_ok = calculate_inverse_transfer_fee(max_achievable_net, &cfg).unwrap();
    assert!(inv_ok.net_received >= max_achievable_net);
    assert_eq!(
        calculate_inverse_transfer_fee(max_achievable_net + 1, &cfg),
        Err(MathError::Overflow)
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(2_000)
    })]

    #[test]
    fn prop_transfer_fee_forward_and_inverse_minimality(
        bps in 0u16..=10_000u16,
        max_fee in prop_oneof![
            Just(0u64),
            Just(1u64),
            1u64..=100_000u64,
            any::<u64>(),
            Just(u64::MAX),
        ],
        target_net in prop_oneof![
            Just(0u64),
            1u64..=200_000u64,
            any::<u64>(),
            (u64::MAX - 10_000)..=u64::MAX,
        ],
    ) {
        let cfg = TransferFeeConfig::new(bps, max_fee).unwrap();
        let max_possible_net = calculate_net_received(u64::MAX, &cfg).unwrap();

        match calculate_inverse_transfer_fee(target_net, &cfg) {
            Ok(inv) => {
                prop_assert!(target_net <= max_possible_net);
                let forward_fee = calculate_transfer_fee(inv.gross_amount, &cfg).unwrap();
                let forward_net = calculate_net_received(inv.gross_amount, &cfg).unwrap();
                prop_assert_eq!(inv.transfer_fee, forward_fee);
                prop_assert_eq!(inv.net_received, forward_net);
                prop_assert!(forward_net >= target_net);

                if target_net == 0 {
                    prop_assert_eq!(inv.gross_amount, 0);
                } else {
                    let below_net = calculate_net_received(inv.gross_amount - 1, &cfg).unwrap();
                    prop_assert!(below_net < target_net);
                }
            }
            Err(e) => {
                prop_assert_eq!(e, MathError::Overflow);
                prop_assert!(target_net > max_possible_net);
            }
        }
    }
}
