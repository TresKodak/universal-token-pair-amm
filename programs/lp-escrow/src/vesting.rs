//! Pure `#![no_std]` Lock & Earn vesting, `AR-M1-006` dual-actor principal/fee
//! isolation math, and CLMM full-range permanent-lock validation.

use amm_abi::{LockMode, ProtocolError, PubkeyBytes, ZERO_PUBKEY};
use amm_math::{
    isqrt_u256, mul_div_ceil, mul_div_ceil_u256, mul_div_floor, mul_div_floor_u256,
    withdraw_liquidity_floor, MathError, Q64, U256,
};

/// Canonical 8-byte discriminator and exact byte length of the Bounded/CLMM position header
/// passed as optional Account 13 on `LockLp` when `pool.curve_type == BoundedClmm && lock_mode == 0`.
pub const CLMM_POSITION_DISCRIMINATOR: [u8; 8] = *b"CLMMPOS\x01";
pub const CLMM_POSITION_HEADER_LEN: usize = 88;

#[inline]
fn math_to_proto(err: MathError) -> ProtocolError {
    ProtocolError::from_code(err.canonical_protocol_code()).unwrap_or(ProtocolError::MathOverflow)
}

/// Validates `LockLp` mode (`0 = Permanent`, `1 = CliffLinearVesting`) and timestamps/beneficiary (`AR-M1-004`).
///
/// Returns `(stored_cliff_timestamp, stored_end_timestamp)`.
#[inline]
pub fn validate_lock_schedule(
    lock_mode: u8,
    now: i64,
    cliff_timestamp: i64,
    end_timestamp: i64,
    vesting_beneficiary: &PubkeyBytes,
) -> Result<(i64, i64), ProtocolError> {
    match LockMode::from_u8(lock_mode) {
        Some(LockMode::Permanent) => {
            if *vesting_beneficiary != ZERO_PUBKEY {
                return Err(ProtocolError::InvalidVestingSchedule);
            }
            Ok((i64::MAX, i64::MAX))
        }
        Some(LockMode::CliffLinearVesting) => {
            if *vesting_beneficiary == ZERO_PUBKEY {
                return Err(ProtocolError::InvalidVestingSchedule);
            }
            if cliff_timestamp < now || end_timestamp < cliff_timestamp {
                return Err(ProtocolError::InvalidVestingSchedule);
            }
            Ok((cliff_timestamp, end_timestamp))
        }
        None => Err(ProtocolError::InvalidVestingSchedule),
    }
}

/// Enforces the Bounded/CLMM permanent-lock full-range guard (`SPEC.md` §2.5, `6074`).
///
/// Expected 88-byte layout:
/// `[b"CLMMPOS\x01", pool_state: [u8; 32], position_mint: [u8; 32], tick_lower: i32, tick_upper: i32, min_tick: i32, max_tick: i32]`
#[inline]
pub fn validate_clmm_full_range_position(
    data: &[u8],
    expected_pool_state: &PubkeyBytes,
    expected_position_mint: &PubkeyBytes,
) -> Result<(), ProtocolError> {
    if data.len() != CLMM_POSITION_HEADER_LEN {
        return Err(ProtocolError::TightRangePermanentLockForbidden);
    }
    if data[0..8] != CLMM_POSITION_DISCRIMINATOR {
        return Err(ProtocolError::TightRangePermanentLockForbidden);
    }
    if &data[8..40] != expected_pool_state || &data[40..72] != expected_position_mint {
        return Err(ProtocolError::TightRangePermanentLockForbidden);
    }
    let tick_lower = i32::from_le_bytes([data[72], data[73], data[74], data[75]]);
    let tick_upper = i32::from_le_bytes([data[76], data[77], data[78], data[79]]);
    let min_tick = i32::from_le_bytes([data[80], data[81], data[82], data[83]]);
    let max_tick = i32::from_le_bytes([data[84], data[85], data[86], data[87]]);

    if tick_lower >= tick_upper || tick_lower != min_tick || tick_upper != max_tick {
        return Err(ProtocolError::TightRangePermanentLockForbidden);
    }
    Ok(())
}

/// Computes `ceil(lp_amount * isqrt_u256(R0 * R1) / lp_supply)` in `U256` arithmetic.
#[inline]
pub fn compute_locked_sqrt_k_principal(
    lp_amount: u64,
    reserve_0: u64,
    reserve_1: u64,
    lp_supply: u64,
) -> Result<u128, ProtocolError> {
    if lp_amount == 0 {
        return Err(ProtocolError::ZeroAmount);
    }
    if lp_supply == 0 {
        return Err(ProtocolError::DivisionByZero);
    }
    if reserve_0 == 0 || reserve_1 == 0 {
        return Err(ProtocolError::InsufficientReserves);
    }
    let k = (reserve_0 as u128)
        .checked_mul(reserve_1 as u128)
        .ok_or(ProtocolError::MathOverflow)?;
    let pool_sqrt_k = isqrt_u256(U256::from_u128(k));
    let principal = mul_div_ceil_u256(
        U256::from_u64(lp_amount),
        pool_sqrt_k,
        U256::from_u64(lp_supply),
    )
    .map_err(math_to_proto)?;
    principal.as_u128().map_err(|_| ProtocolError::MathOverflow)
}

/// Result of `ClaimLockedFee` excess compounding fee-share computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimLockedFeePlan {
    pub lp_fee_shares: u64,
    pub gross_0: u64,
    pub gross_1: u64,
    pub new_current_locked_lp: u64,
}

/// Computes excess compounding LP fee shares above `locked_sqrt_k_principal` and the
/// corresponding `(gross_0, gross_1)` payout (`SPEC.md` §5.9).
#[inline]
pub fn compute_claimable_fee_shares(
    locked_sqrt_k_principal: u128,
    current_locked_lp: u64,
    max_lp_fee_shares: u64,
    reserve_0: u64,
    reserve_1: u64,
    lp_supply: u64,
) -> Result<ClaimLockedFeePlan, ProtocolError> {
    if max_lp_fee_shares == 0 || current_locked_lp == 0 {
        return Err(ProtocolError::ZeroClaimableLockedFees);
    }
    if reserve_0 == 0 || reserve_1 == 0 || lp_supply == 0 {
        return Err(ProtocolError::InsufficientReserves);
    }

    let k = (reserve_0 as u128)
        .checked_mul(reserve_1 as u128)
        .ok_or(ProtocolError::MathOverflow)?;
    let current_sqrt_k = isqrt_u256(U256::from_u128(k));
    if current_sqrt_k.is_zero() {
        return Err(ProtocolError::DivisionByZero);
    }

    let lp_principal_required_u256 = mul_div_ceil_u256(
        U256::from_u128(locked_sqrt_k_principal),
        U256::from_u64(lp_supply),
        current_sqrt_k,
    )
    .map_err(math_to_proto)?;

    let Ok(lp_principal_required) = lp_principal_required_u256.as_u64() else {
        return Err(ProtocolError::ZeroClaimableLockedFees);
    };

    let excess = current_locked_lp
        .checked_sub(lp_principal_required)
        .ok_or(ProtocolError::ZeroClaimableLockedFees)?;
    if excess == 0 {
        return Err(ProtocolError::ZeroClaimableLockedFees);
    }

    let lp_fee_shares = excess.min(max_lp_fee_shares);
    if lp_fee_shares == 0 {
        return Err(ProtocolError::ZeroClaimableLockedFees);
    }

    let withdraw = withdraw_liquidity_floor(lp_fee_shares, reserve_0, reserve_1, lp_supply)
        .map_err(|err| {
            if err == MathError::ZeroWithdrawalOutput {
                ProtocolError::ZeroClaimableLockedFees
            } else {
                math_to_proto(err)
            }
        })?;

    let new_current_locked_lp = current_locked_lp
        .checked_sub(lp_fee_shares)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    Ok(ClaimLockedFeePlan {
        lp_fee_shares,
        gross_0: withdraw.token_0_amount,
        gross_1: withdraw.token_1_amount,
        new_current_locked_lp,
    })
}

/// Crystallizes accrued `BothTokens` swap fees on `current_locked_lp` before principal is
/// reduced to `new_current_locked_lp`, returning
/// `(new_pending_0, new_pending_1, new_checkpoint_0_x64, new_checkpoint_1_x64)`.
///
/// Advances each side's checkpoint to `fee_growth_i_x64` whenever `live_i > 0` or
/// `new_current_locked_lp == 0` so post-unlock fee growth never accrues to `0` locked LP
/// while tiny dust unlocks cannot discard sub-unit accumulated fee growth.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn crystallize_both_tokens_fees(
    current_locked_lp: u64,
    new_current_locked_lp: u64,
    pending_0: u64,
    pending_1: u64,
    checkpoint_0_x64: u128,
    checkpoint_1_x64: u128,
    fee_growth_0_x64: u128,
    fee_growth_1_x64: u128,
) -> Result<(u64, u64, u128, u128), ProtocolError> {
    let delta_0 = fee_growth_0_x64
        .checked_sub(checkpoint_0_x64)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let delta_1 = fee_growth_1_x64
        .checked_sub(checkpoint_1_x64)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    let (live_0, live_1) = if current_locked_lp > 0 {
        let locked_u256 = U256::from_u64(current_locked_lp);
        let q64_u256 = U256::from_u128(Q64);
        let l0 = mul_div_floor_u256(U256::from_u128(delta_0), locked_u256, q64_u256)
            .map_err(math_to_proto)?
            .as_u64()
            .map_err(|_| ProtocolError::MathOverflow)?;
        let l1 = mul_div_floor_u256(U256::from_u128(delta_1), locked_u256, q64_u256)
            .map_err(math_to_proto)?
            .as_u64()
            .map_err(|_| ProtocolError::MathOverflow)?;
        (l0, l1)
    } else {
        (0, 0)
    };

    let new_pending_0 = pending_0
        .checked_add(live_0)
        .ok_or(ProtocolError::MathOverflow)?;
    let new_pending_1 = pending_1
        .checked_add(live_1)
        .ok_or(ProtocolError::MathOverflow)?;
    let new_cp0 = if live_0 > 0 || new_current_locked_lp == 0 {
        fee_growth_0_x64
    } else {
        checkpoint_0_x64
    };
    let new_cp1 = if live_1 > 0 || new_current_locked_lp == 0 {
        fee_growth_1_x64
    } else {
        checkpoint_1_x64
    };

    Ok((new_pending_0, new_pending_1, new_cp0, new_cp1))
}

/// Computes accrued non-compounding (`BothTokens`) swap fees from crystallized pending
/// entitlements plus global Q64.64 fee-growth deltas without burning principal LP shares
/// (`SPEC.md` §5.9).
#[inline]
pub fn compute_claimable_both_tokens_fees(
    current_locked_lp: u64,
    pending_0: u64,
    pending_1: u64,
    checkpoint_0_x64: u128,
    checkpoint_1_x64: u128,
    fee_growth_0_x64: u128,
    fee_growth_1_x64: u128,
) -> Result<ClaimLockedFeePlan, ProtocolError> {
    let delta_0 = fee_growth_0_x64
        .checked_sub(checkpoint_0_x64)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let delta_1 = fee_growth_1_x64
        .checked_sub(checkpoint_1_x64)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    let (live_0, live_1) = if current_locked_lp > 0 {
        let locked_u256 = U256::from_u64(current_locked_lp);
        let q64_u256 = U256::from_u128(Q64);

        let live_0_u256 = mul_div_floor_u256(U256::from_u128(delta_0), locked_u256, q64_u256)
            .map_err(math_to_proto)?;
        let live_0 = live_0_u256
            .as_u64()
            .map_err(|_| ProtocolError::MathOverflow)?;

        let live_1_u256 = mul_div_floor_u256(U256::from_u128(delta_1), locked_u256, q64_u256)
            .map_err(math_to_proto)?;
        let live_1 = live_1_u256
            .as_u64()
            .map_err(|_| ProtocolError::MathOverflow)?;

        (live_0, live_1)
    } else {
        (0, 0)
    };

    let gross_0 = pending_0
        .checked_add(live_0)
        .ok_or(ProtocolError::MathOverflow)?;
    let gross_1 = pending_1
        .checked_add(live_1)
        .ok_or(ProtocolError::MathOverflow)?;

    if gross_0 == 0 && gross_1 == 0 {
        return Err(ProtocolError::ZeroClaimableLockedFees);
    }

    Ok(ClaimLockedFeePlan {
        lp_fee_shares: 0,
        gross_0,
        gross_1,
        new_current_locked_lp: current_locked_lp,
    })
}

/// Inputs for `UnlockVestedLp` (`AR-M1-006` dual-actor vesting math).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockVestedParams {
    pub lock_mode: u8,
    pub is_compounding: bool,
    pub now: i64,
    pub start_timestamp: i64,
    pub cliff_timestamp: i64,
    pub end_timestamp: i64,
    pub initial_locked_lp: u64,
    pub current_locked_lp: u64,
    pub unlocked_vested_lp: u64,
    pub locked_sqrt_k_principal: u128,
    pub max_unlock_lp: u64,
    pub reserve_0: u64,
    pub reserve_1: u64,
    pub lp_supply: u64,
}

/// Outputs for `UnlockVestedLp` (`AR-M1-006`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockVestedPlan {
    pub claimable_lp: u64,
    pub new_current_locked_lp: u64,
    pub new_unlocked_vested_lp: u64,
    pub new_locked_sqrt_k_principal: u128,
}

/// Computes vested principal LP shares under `AR-M1-006` dual-actor invariance:
/// - Guarantees `FeeKeyNft` fee claims never accelerate principal vesting.
/// - Guarantees principal unlocks never confiscate accrued compounding fees.
#[inline]
pub fn compute_unlock_vested_lp(
    params: UnlockVestedParams,
) -> Result<UnlockVestedPlan, ProtocolError> {
    match LockMode::from_u8(params.lock_mode) {
        Some(LockMode::Permanent) => return Err(ProtocolError::LockIsPermanent),
        Some(LockMode::CliffLinearVesting) => {}
        None => return Err(ProtocolError::InvalidVestingSchedule),
    }

    if params.now < params.cliff_timestamp {
        return Err(ProtocolError::VestingCliffNotReached);
    }
    if params.cliff_timestamp < params.start_timestamp
        || params.end_timestamp < params.cliff_timestamp
    {
        return Err(ProtocolError::InvalidVestingSchedule);
    }

    let vested_units: u64 = if params.now >= params.end_timestamp {
        params.initial_locked_lp
    } else {
        let elapsed = params
            .now
            .checked_sub(params.start_timestamp)
            .ok_or(ProtocolError::InvalidVestingSchedule)?;
        let duration = params
            .end_timestamp
            .checked_sub(params.start_timestamp)
            .ok_or(ProtocolError::InvalidVestingSchedule)?;
        if elapsed < 0 || duration <= 0 {
            return Err(ProtocolError::InvalidVestingSchedule);
        }
        let v = mul_div_floor(
            params.initial_locked_lp as u128,
            elapsed as u128,
            duration as u128,
        )
        .map_err(math_to_proto)?;
        u64::try_from(v).map_err(|_| ProtocolError::MathOverflow)?
    };

    let newly_vested_units = vested_units
        .checked_sub(params.unlocked_vested_lp)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if newly_vested_units == 0 {
        return Err(ProtocolError::VestingCliffNotReached);
    }

    let prev_unvested_units = params
        .initial_locked_lp
        .checked_sub(params.unlocked_vested_lp)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if prev_unvested_units == 0 || params.current_locked_lp == 0 || params.max_unlock_lp == 0 {
        return Err(ProtocolError::VestingCliffNotReached);
    }

    let lp_principal_pool = if params.is_compounding {
        if params.reserve_0 == 0 || params.reserve_1 == 0 || params.lp_supply == 0 {
            return Err(ProtocolError::InsufficientReserves);
        }

        let k = (params.reserve_0 as u128)
            .checked_mul(params.reserve_1 as u128)
            .ok_or(ProtocolError::MathOverflow)?;
        let current_sqrt_k = isqrt_u256(U256::from_u128(k));
        if current_sqrt_k.is_zero() {
            return Err(ProtocolError::DivisionByZero);
        }

        let k_rem_lp_u256 = mul_div_ceil_u256(
            U256::from_u128(params.locked_sqrt_k_principal),
            U256::from_u64(params.lp_supply),
            current_sqrt_k,
        )
        .map_err(math_to_proto)?;

        match k_rem_lp_u256.as_u64() {
            Ok(v) => params.current_locked_lp.min(v),
            Err(_) => params.current_locked_lp,
        }
    } else {
        params.current_locked_lp
    };

    let full_claimable_u128 = mul_div_floor(
        lp_principal_pool as u128,
        newly_vested_units as u128,
        prev_unvested_units as u128,
    )
    .map_err(math_to_proto)?;
    let full_claimable_lp =
        u64::try_from(full_claimable_u128).map_err(|_| ProtocolError::MathOverflow)?;
    let claimable_lp = full_claimable_lp.min(params.max_unlock_lp);
    if claimable_lp == 0 {
        return Err(ProtocolError::VestingCliffNotReached);
    }

    let applied_newly_vested_units = if claimable_lp == full_claimable_lp {
        newly_vested_units
    } else {
        let scaled = mul_div_ceil(
            claimable_lp as u128,
            prev_unvested_units as u128,
            lp_principal_pool as u128,
        )
        .map_err(math_to_proto)?;
        let scaled_u64 = u64::try_from(scaled).map_err(|_| ProtocolError::MathOverflow)?;
        scaled_u64.min(newly_vested_units)
    };

    let new_unlocked_vested_lp = params
        .unlocked_vested_lp
        .checked_add(applied_newly_vested_units)
        .ok_or(ProtocolError::MathOverflow)?;
    let new_current_locked_lp = params
        .current_locked_lp
        .checked_sub(claimable_lp)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let remaining_unvested_units = prev_unvested_units
        .checked_sub(applied_newly_vested_units)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    let new_locked_sqrt_k_principal = if !params.is_compounding || remaining_unvested_units == 0 {
        0
    } else {
        let k_next = mul_div_ceil_u256(
            U256::from_u128(params.locked_sqrt_k_principal),
            U256::from_u64(remaining_unvested_units),
            U256::from_u64(prev_unvested_units),
        )
        .map_err(math_to_proto)?;
        k_next.as_u128().map_err(|_| ProtocolError::MathOverflow)?
    };

    Ok(UnlockVestedPlan {
        claimable_lp,
        new_current_locked_lp,
        new_unlocked_vested_lp,
        new_locked_sqrt_k_principal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_clmm_pos(
        disc: [u8; 8],
        pool_state: [u8; 32],
        position_mint: [u8; 32],
        tick_lower: i32,
        tick_upper: i32,
        min_tick: i32,
        max_tick: i32,
    ) -> [u8; CLMM_POSITION_HEADER_LEN] {
        let mut buf = [0u8; CLMM_POSITION_HEADER_LEN];
        buf[0..8].copy_from_slice(&disc);
        buf[8..40].copy_from_slice(&pool_state);
        buf[40..72].copy_from_slice(&position_mint);
        buf[72..76].copy_from_slice(&tick_lower.to_le_bytes());
        buf[76..80].copy_from_slice(&tick_upper.to_le_bytes());
        buf[80..84].copy_from_slice(&min_tick.to_le_bytes());
        buf[84..88].copy_from_slice(&max_tick.to_le_bytes());
        buf
    }

    #[test]
    fn lock_mode_validation_rejects_two_or_higher_with_6072() {
        let beneficiary = [7u8; 32];
        assert_eq!(
            validate_lock_schedule(2, 1_000, 1_000, 2_000, &beneficiary),
            Err(ProtocolError::InvalidVestingSchedule)
        );
        assert_eq!(
            validate_lock_schedule(255, 1_000, 1_000, 2_000, &ZERO_PUBKEY),
            Err(ProtocolError::InvalidVestingSchedule)
        );
        // Permanent requires zero beneficiary and stores i64::MAX
        assert_eq!(
            validate_lock_schedule(0, 1_000, 500, 500, &ZERO_PUBKEY),
            Ok((i64::MAX, i64::MAX))
        );
        assert_eq!(
            validate_lock_schedule(0, 1_000, 500, 500, &beneficiary),
            Err(ProtocolError::InvalidVestingSchedule)
        );
        // CliffLinearVesting requires non-zero beneficiary and cliff >= now, end >= cliff
        assert_eq!(
            validate_lock_schedule(1, 1_000, 1_100, 2_000, &beneficiary),
            Ok((1_100, 2_000))
        );
        assert_eq!(
            validate_lock_schedule(1, 1_000, 1_100, 2_000, &ZERO_PUBKEY),
            Err(ProtocolError::InvalidVestingSchedule)
        );
        assert_eq!(
            validate_lock_schedule(1, 1_000, 999, 2_000, &beneficiary),
            Err(ProtocolError::InvalidVestingSchedule)
        );
        assert_eq!(
            validate_lock_schedule(1, 1_000, 1_500, 1_400, &beneficiary),
            Err(ProtocolError::InvalidVestingSchedule)
        );
    }

    #[test]
    fn clmm_permanent_lock_guard_full_range_vs_narrow_range_6074() {
        let pool = [11u8; 32];
        let mint = [22u8; 32];
        let full_range = encode_clmm_pos(
            CLMM_POSITION_DISCRIMINATOR,
            pool,
            mint,
            -443_636,
            443_636,
            -443_636,
            443_636,
        );
        assert_eq!(
            validate_clmm_full_range_position(&full_range, &pool, &mint),
            Ok(())
        );

        let narrow_lower = encode_clmm_pos(
            CLMM_POSITION_DISCRIMINATOR,
            pool,
            mint,
            -10_000,
            443_636,
            -443_636,
            443_636,
        );
        assert_eq!(
            validate_clmm_full_range_position(&narrow_lower, &pool, &mint),
            Err(ProtocolError::TightRangePermanentLockForbidden)
        );

        let narrow_upper = encode_clmm_pos(
            CLMM_POSITION_DISCRIMINATOR,
            pool,
            mint,
            -443_636,
            10_000,
            -443_636,
            443_636,
        );
        assert_eq!(
            validate_clmm_full_range_position(&narrow_upper, &pool, &mint),
            Err(ProtocolError::TightRangePermanentLockForbidden)
        );

        let inverted_ticks =
            encode_clmm_pos(CLMM_POSITION_DISCRIMINATOR, pool, mint, 100, 100, 100, 100);
        assert_eq!(
            validate_clmm_full_range_position(&inverted_ticks, &pool, &mint),
            Err(ProtocolError::TightRangePermanentLockForbidden)
        );

        let wrong_pool = encode_clmm_pos(
            CLMM_POSITION_DISCRIMINATOR,
            [99u8; 32],
            mint,
            -443_636,
            443_636,
            -443_636,
            443_636,
        );
        assert_eq!(
            validate_clmm_full_range_position(&wrong_pool, &pool, &mint),
            Err(ProtocolError::TightRangePermanentLockForbidden)
        );

        let wrong_disc = encode_clmm_pos(
            *b"BADPOS\x00\x00",
            pool,
            mint,
            -443_636,
            443_636,
            -443_636,
            443_636,
        );
        assert_eq!(
            validate_clmm_full_range_position(&wrong_disc, &pool, &mint),
            Err(ProtocolError::TightRangePermanentLockForbidden)
        );
        assert_eq!(
            validate_clmm_full_range_position(&full_range[..87], &pool, &mint),
            Err(ProtocolError::TightRangePermanentLockForbidden)
        );
    }

    #[test]
    fn unlock_rejects_permanent_6070_and_pre_cliff_6071() {
        let perm_res = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 0,
            is_compounding: true,
            now: i64::MAX,
            start_timestamp: 100,
            cliff_timestamp: i64::MAX,
            end_timestamp: i64::MAX,
            initial_locked_lp: 10_000,
            current_locked_lp: 10_000,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: 10_000,
            max_unlock_lp: u64::MAX,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        });
        assert_eq!(perm_res, Err(ProtocolError::LockIsPermanent));

        let pre_cliff = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: true,
            now: 149,
            start_timestamp: 100,
            cliff_timestamp: 150,
            end_timestamp: 200,
            initial_locked_lp: 10_000,
            current_locked_lp: 10_000,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: 10_000,
            max_unlock_lp: u64::MAX,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        });
        assert_eq!(pre_cliff, Err(ProtocolError::VestingCliffNotReached));
    }

    #[test]
    fn ar_m1_006_dual_order_invariance_with_4x_compounding_growth() {
        // Pool starts with R0 = R1 = 20_000, lp_supply = 20_000 (sqrt_k = 20_000).
        // Locker locks 10_000 LP (50% of pool -> K_0 = 10_000) for [start=0, cliff=0, end=100].
        let initial_locked_lp = 10_000u64;
        let k_0 =
            compute_locked_sqrt_k_principal(initial_locked_lp, 20_000, 20_000, 20_000).unwrap();
        assert_eq!(k_0, 10_000);

        // Compounding swap fees quadruple pool sqrt(k): R0 = R1 = 80_000 (sqrt_k = 80_000), lp_supply = 20_000.
        let r0_4x = 80_000u64;
        let r1_4x = 80_000u64;
        let lp_supply_4x = 20_000u64;

        // ── Order A: ClaimLockedFee THEN UnlockVestedLp at 50% (now = 50) ───
        let claim_a = compute_claimable_fee_shares(
            k_0,
            initial_locked_lp,
            u64::MAX,
            r0_4x,
            r1_4x,
            lp_supply_4x,
        )
        .unwrap();
        // 7_500 excess LP fee shares burned; 2_500 principal LP remains (worth K_0 = 10_000).
        assert_eq!(claim_a.lp_fee_shares, 7_500);
        assert_eq!(claim_a.gross_0, 30_000);
        assert_eq!(claim_a.gross_1, 30_000);
        assert_eq!(claim_a.new_current_locked_lp, 2_500);

        let post_claim_r0 = r0_4x - claim_a.gross_0;
        let post_claim_r1 = r1_4x - claim_a.gross_1;
        let post_claim_supply = lp_supply_4x - claim_a.lp_fee_shares;
        assert_eq!(
            (post_claim_r0, post_claim_r1, post_claim_supply),
            (50_000, 50_000, 12_500)
        );

        let unlock_a = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: true,
            now: 50,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp,
            current_locked_lp: claim_a.new_current_locked_lp,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: k_0,
            max_unlock_lp: u64::MAX,
            reserve_0: post_claim_r0,
            reserve_1: post_claim_r1,
            lp_supply: post_claim_supply,
        })
        .unwrap();
        assert_eq!(unlock_a.claimable_lp, 1_250);
        assert_eq!(unlock_a.new_current_locked_lp, 1_250);
        assert_eq!(unlock_a.new_unlocked_vested_lp, 5_000);
        assert_eq!(unlock_a.new_locked_sqrt_k_principal, 5_000);

        // ── Order B: UnlockVestedLp at 50% THEN ClaimLockedFee ───────────────
        let unlock_b = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: true,
            now: 50,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp,
            current_locked_lp: initial_locked_lp,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: k_0,
            max_unlock_lp: u64::MAX,
            reserve_0: r0_4x,
            reserve_1: r1_4x,
            lp_supply: lp_supply_4x,
        })
        .unwrap();
        // Beneficiary unlocks strictly 50% of principal = 1_250 LP (NOT 5_000 LP!), leaving 8_750 LP.
        assert_eq!(unlock_b.claimable_lp, 1_250);
        assert_eq!(unlock_b.new_current_locked_lp, 8_750);
        assert_eq!(unlock_b.new_unlocked_vested_lp, 5_000);
        assert_eq!(unlock_b.new_locked_sqrt_k_principal, 5_000);

        let claim_b = compute_claimable_fee_shares(
            unlock_b.new_locked_sqrt_k_principal,
            unlock_b.new_current_locked_lp,
            u64::MAX,
            r0_4x,
            r1_4x,
            lp_supply_4x,
        )
        .unwrap();
        // Fee Key NFT holder still claims the exact 7_500 excess LP fee shares!
        assert_eq!(claim_b.lp_fee_shares, 7_500);
        assert_eq!(claim_b.gross_0, 30_000);
        assert_eq!(claim_b.gross_1, 30_000);
        assert_eq!(claim_b.new_current_locked_lp, 1_250);

        // Dual-order invariance: both orders yield identical principal, fees, and remaining escrow state.
        assert_eq!(unlock_a.claimable_lp, unlock_b.claimable_lp);
        assert_eq!(claim_a.lp_fee_shares, claim_b.lp_fee_shares);
        assert_eq!(claim_a.gross_0, claim_b.gross_0);
        assert_eq!(claim_a.gross_1, claim_b.gross_1);
        assert_eq!(
            unlock_a.new_current_locked_lp,
            claim_b.new_current_locked_lp
        );
        assert_eq!(
            unlock_a.new_locked_sqrt_k_principal,
            unlock_b.new_locked_sqrt_k_principal
        );

        // At full maturity (now = 100), beneficiary unlocks the remaining 1_250 LP (K_rem -> 0),
        // even if fees hadn't been claimed yet (leaving residual pure fee shares for FeeKeyNft).
        let final_unlock_a = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: true,
            now: 100,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp,
            current_locked_lp: unlock_a.new_current_locked_lp,
            unlocked_vested_lp: unlock_a.new_unlocked_vested_lp,
            locked_sqrt_k_principal: unlock_a.new_locked_sqrt_k_principal,
            max_unlock_lp: u64::MAX,
            reserve_0: post_claim_r0,
            reserve_1: post_claim_r1,
            lp_supply: post_claim_supply,
        })
        .unwrap();
        assert_eq!(final_unlock_a.claimable_lp, 1_250);
        assert_eq!(final_unlock_a.new_current_locked_lp, 0);
        assert_eq!(final_unlock_a.new_unlocked_vested_lp, 10_000);
        assert_eq!(final_unlock_a.new_locked_sqrt_k_principal, 0);
    }

    #[test]
    fn partial_unlock_advances_unlocked_units_proportionally() {
        let plan_1 = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: true,
            now: 50,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp: 10_000,
            current_locked_lp: 10_000,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: 10_000,
            max_unlock_lp: 2_000,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        })
        .unwrap();
        assert_eq!(plan_1.claimable_lp, 2_000);
        assert_eq!(plan_1.new_unlocked_vested_lp, 2_000);
        assert_eq!(plan_1.new_current_locked_lp, 8_000);
        assert_eq!(plan_1.new_locked_sqrt_k_principal, 8_000);

        let plan_2 = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: true,
            now: 50,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp: 10_000,
            current_locked_lp: plan_1.new_current_locked_lp,
            unlocked_vested_lp: plan_1.new_unlocked_vested_lp,
            locked_sqrt_k_principal: plan_1.new_locked_sqrt_k_principal,
            max_unlock_lp: u64::MAX,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        })
        .unwrap();
        assert_eq!(plan_2.claimable_lp, 3_000);
        assert_eq!(plan_2.new_unlocked_vested_lp, 5_000);
        assert_eq!(plan_2.new_current_locked_lp, 5_000);
        assert_eq!(plan_2.new_locked_sqrt_k_principal, 5_000);
    }

    #[test]
    fn compute_claimable_both_tokens_fees_unit_cases() {
        // Single-side 0
        let side_0 = compute_claimable_both_tokens_fees(
            1_000,
            0,
            0,
            Q64,
            2 * Q64,
            Q64 + (Q64 / 2), // +0.5 per LP -> 500
            2 * Q64,
        )
        .unwrap();
        assert_eq!(
            side_0,
            ClaimLockedFeePlan {
                lp_fee_shares: 0,
                gross_0: 500,
                gross_1: 0,
                new_current_locked_lp: 1_000,
            }
        );

        // Single-side 1
        let side_1 = compute_claimable_both_tokens_fees(
            2_500,
            0,
            0,
            5 * Q64,
            Q64,
            5 * Q64,
            Q64 + (Q64 / 4), // +0.25 per LP -> 625
        )
        .unwrap();
        assert_eq!(
            side_1,
            ClaimLockedFeePlan {
                lp_fee_shares: 0,
                gross_0: 0,
                gross_1: 625,
                new_current_locked_lp: 2_500,
            }
        );

        // Both sides + crystallized pending fees even after current_locked_lp == 0
        let both = compute_claimable_both_tokens_fees(
            10_000,
            125,
            250,
            10,
            20,
            10 + 3 * Q64 + (Q64 / 8),
            20 + 7 * Q64 + (Q64 / 16),
        )
        .unwrap();
        assert_eq!(both.lp_fee_shares, 0);
        assert_eq!(both.gross_0, 31_375);
        assert_eq!(both.gross_1, 70_875);
        assert_eq!(both.new_current_locked_lp, 10_000);

        let fully_unlocked =
            compute_claimable_both_tokens_fees(0, 777, 888, Q64, Q64, 5 * Q64, 9 * Q64).unwrap();
        assert_eq!(
            fully_unlocked,
            ClaimLockedFeePlan {
                lp_fee_shares: 0,
                gross_0: 777,
                gross_1: 888,
                new_current_locked_lp: 0,
            }
        );

        // Repeat-zero (6075)
        assert_eq!(
            compute_claimable_both_tokens_fees(1_000, 0, 0, Q64, 2 * Q64, Q64, 2 * Q64),
            Err(ProtocolError::ZeroClaimableLockedFees)
        );
        assert_eq!(
            compute_claimable_both_tokens_fees(0, 0, 0, 0, 0, Q64, Q64),
            Err(ProtocolError::ZeroClaimableLockedFees)
        );

        // Sub-unit dust (6075)
        assert_eq!(
            compute_claimable_both_tokens_fees(
                1_000,
                0,
                0,
                0,
                0,
                (Q64 / 1_000) - 1,
                (Q64 / 1_000) - 1
            ),
            Err(ProtocolError::ZeroClaimableLockedFees)
        );

        // Underflow (6024)
        assert_eq!(
            compute_claimable_both_tokens_fees(1_000, 0, 0, Q64 + 1, 0, Q64, Q64),
            Err(ProtocolError::FeeAccountingUnderflow)
        );
        assert_eq!(
            compute_claimable_both_tokens_fees(1_000, 0, 0, 0, Q64 + 1, Q64, Q64),
            Err(ProtocolError::FeeAccountingUnderflow)
        );
    }

    #[test]
    fn unlock_non_compounding_uses_current_locked_lp_directly() {
        let plan = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: false,
            now: 50,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp: 10_000,
            current_locked_lp: 10_000,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: 0,
            max_unlock_lp: u64::MAX,
            reserve_0: 80_000,
            reserve_1: 80_000,
            lp_supply: 20_000,
        })
        .unwrap();
        assert_eq!(plan.claimable_lp, 5_000);
        assert_eq!(plan.new_current_locked_lp, 5_000);
        assert_eq!(plan.new_unlocked_vested_lp, 5_000);
        assert_eq!(plan.new_locked_sqrt_k_principal, 0);
    }

    #[test]
    fn both_tokens_crystallizes_earned_fees_across_partial_and_final_unlocks_both_orders() {
        // Phase 1: 10_000 LP locked, fg grows from (0, 0) to (+1.5, +0.25) -> earned (15_000, 2_500).
        // Phase 2: After 40% unlock (6_000 LP left), fg grows by (+2.0, +3.0) -> earned (12_000, 18_000).
        // Phase 3: After 100% unlock (0 LP left), fg grows further -> 0 extra fees earned.
        let fg0_p1 = Q64 + (Q64 / 2);
        let fg1_p1 = Q64 / 4;
        let fg0_p2 = fg0_p1 + 2 * Q64;
        let fg1_p2 = fg1_p1 + 3 * Q64;
        let fg0_p3 = fg0_p2 + 10 * Q64;
        let fg1_p3 = fg1_p2 + 10 * Q64;

        // Order A: Claim -> Unlock at 40%, then Claim -> Unlock at 100%
        let a_claim1 =
            compute_claimable_both_tokens_fees(10_000, 0, 0, 0, 0, fg0_p1, fg1_p1).unwrap();
        let a_unlock1 = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: false,
            now: 40,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp: 10_000,
            current_locked_lp: 10_000,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: 0,
            max_unlock_lp: u64::MAX,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        })
        .unwrap();
        let a_cryst1 = crystallize_both_tokens_fees(
            10_000,
            a_unlock1.new_current_locked_lp,
            0,
            0,
            fg0_p1,
            fg1_p1,
            fg0_p1,
            fg1_p1,
        )
        .unwrap();
        assert_eq!(a_cryst1, (0, 0, fg0_p1, fg1_p1));

        let a_claim2 = compute_claimable_both_tokens_fees(
            a_unlock1.new_current_locked_lp,
            a_cryst1.0,
            a_cryst1.1,
            a_cryst1.2,
            a_cryst1.3,
            fg0_p2,
            fg1_p2,
        )
        .unwrap();
        let a_unlock2 = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: false,
            now: 100,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp: 10_000,
            current_locked_lp: a_unlock1.new_current_locked_lp,
            unlocked_vested_lp: a_unlock1.new_unlocked_vested_lp,
            locked_sqrt_k_principal: 0,
            max_unlock_lp: u64::MAX,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        })
        .unwrap();
        assert_eq!(a_unlock2.new_current_locked_lp, 0);

        // Order B: Unlock -> Claim at 40%, then Unlock (without claiming yet!) -> post-unlock swaps -> Claim at 100%
        let b_unlock1 = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: false,
            now: 40,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp: 10_000,
            current_locked_lp: 10_000,
            unlocked_vested_lp: 0,
            locked_sqrt_k_principal: 0,
            max_unlock_lp: u64::MAX,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        })
        .unwrap();
        let b_cryst1 = crystallize_both_tokens_fees(
            10_000,
            b_unlock1.new_current_locked_lp,
            0,
            0,
            0,
            0,
            fg0_p1,
            fg1_p1,
        )
        .unwrap();
        let b_claim1 = compute_claimable_both_tokens_fees(
            b_unlock1.new_current_locked_lp,
            b_cryst1.0,
            b_cryst1.1,
            b_cryst1.2,
            b_cryst1.3,
            fg0_p1,
            fg1_p1,
        )
        .unwrap();
        assert_eq!((b_claim1.gross_0, b_claim1.gross_1), (15_000, 2_500));

        let b_unlock2 = compute_unlock_vested_lp(UnlockVestedParams {
            lock_mode: 1,
            is_compounding: false,
            now: 100,
            start_timestamp: 0,
            cliff_timestamp: 0,
            end_timestamp: 100,
            initial_locked_lp: 10_000,
            current_locked_lp: b_unlock1.new_current_locked_lp,
            unlocked_vested_lp: b_unlock1.new_unlocked_vested_lp,
            locked_sqrt_k_principal: 0,
            max_unlock_lp: u64::MAX,
            reserve_0: 20_000,
            reserve_1: 20_000,
            lp_supply: 20_000,
        })
        .unwrap();
        let b_cryst2 = crystallize_both_tokens_fees(
            b_unlock1.new_current_locked_lp,
            b_unlock2.new_current_locked_lp,
            0,
            0,
            fg0_p1,
            fg1_p1,
            fg0_p2,
            fg1_p2,
        )
        .unwrap();
        assert_eq!(b_cryst2, (12_000, 18_000, fg0_p2, fg1_p2));

        // Even after fg climbs to p3 while current_locked_lp == 0, only phase-2 crystallized fees are claimable.
        let b_claim2 = compute_claimable_both_tokens_fees(
            b_unlock2.new_current_locked_lp,
            b_cryst2.0,
            b_cryst2.1,
            b_cryst2.2,
            b_cryst2.3,
            fg0_p3,
            fg1_p3,
        )
        .unwrap();
        assert_eq!((b_claim2.gross_0, b_claim2.gross_1), (12_000, 18_000));
        assert_eq!(
            (
                a_claim1.gross_0 + a_claim2.gross_0,
                a_claim1.gross_1 + a_claim2.gross_1,
            ),
            (
                b_claim1.gross_0 + b_claim2.gross_0,
                b_claim1.gross_1 + b_claim2.gross_1,
            )
        );
        assert_eq!(
            a_unlock1.claimable_lp + a_unlock2.claimable_lp,
            b_unlock1.claimable_lp + b_unlock2.claimable_lp
        );

        // Once claimed (pending reset to 0, checkpoint == fg_p3), repeat claim reverts 6075.
        assert_eq!(
            compute_claimable_both_tokens_fees(0, 0, 0, fg0_p3, fg1_p3, fg0_p3, fg1_p3),
            Err(ProtocolError::ZeroClaimableLockedFees)
        );

        // Dust-griefing resilience: sub-unit unlock does NOT advance checkpoint when live == 0.
        let sub_unit_fg0 = (Q64 / 1_000) - 1;
        let dust_cryst =
            crystallize_both_tokens_fees(1_000, 999, 0, 0, 0, 0, sub_unit_fg0, 0).unwrap();
        assert_eq!(dust_cryst, (0, 0, 0, 0));
    }
}
