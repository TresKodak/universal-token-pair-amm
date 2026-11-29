//! Pool, Config, and TWAP state helpers for `universal-amm`.

use amm_abi::{
    seeds::{
        DEFAULT_MAX_TICK_DELTA_PER_SLOT, DEFAULT_MIN_OBSERVATION_INTERVAL_SEC,
        TWAP_OBSERVATION_COUNT,
    },
    I128Le, PoolState, ProtocolError, TwapExtension, TwapObservation, U128Le,
    POOL_AUTHORITY_SEED,
};
use amm_math::{effective_reserves, isqrt_u128, FeeConfig};
use pinocchio::{
    account_info::AccountInfo,
    pubkey::{create_program_address, Pubkey},
};

use crate::error::AmmResult;

/// Canonical `FeeConfig` bridge from `PoolState` (`AR-M1-001`).
///
/// Always delegates to `FeeConfig::with_protocol_split` so `protocol_fee_rate`
/// and `fund_fee_rate` are interpreted as shares of `trade_fee_rate`, never
/// raw principal tax rates.
#[inline]
pub fn pool_fee_config(pool: &PoolState) -> AmmResult<FeeConfig> {
    Ok(FeeConfig::with_protocol_split(
        u64::from(pool.trade_fee_rate),
        u64::from(pool.protocol_fee_rate),
        u64::from(pool.fund_fee_rate),
        u64::from(pool.creator_fee_rate),
    )?)
}

/// Computes tracked effective curve reserves `(reserve_0, reserve_1)` using strictly
/// checked subtraction (`SPEC.md` §7 Invariant 3 & 5).
#[inline]
pub fn pool_effective_reserves(pool: &PoolState) -> AmmResult<(u64, u64)> {
    let r0 = effective_reserves(
        pool.vault_0_amount,
        pool.protocol_fees_token_0,
        pool.fund_fees_token_0,
        pool.creator_fees_token_0,
    )?;
    let r1 = effective_reserves(
        pool.vault_1_amount,
        pool.protocol_fees_token_1,
        pool.fund_fees_token_1,
        pool.creator_fees_token_1,
    )?;
    Ok((r0, r1))
}

/// Verifies `pool_authority` PDA derivation using the stored `authority_bump`.
#[inline]
pub fn verify_pool_authority(
    pool_authority: &AccountInfo,
    pool_state_key: &Pubkey,
    authority_bump: u8,
) -> AmmResult {
    let bump_seed = [authority_bump];
    let expected = create_program_address(
        &[POOL_AUTHORITY_SEED, pool_state_key, &bump_seed],
        &crate::ID,
    )
    .map_err(|_| ProtocolError::InvalidPdaDerivation)?;
    if pool_authority.key() != &expected {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    Ok(())
}

/// Reads `(mint, owner, amount)` from an initialized SPL Token or Token-2022 account.
#[inline]
pub fn read_token_account_fields(
    account: &AccountInfo,
    expected_token_program: &Pubkey,
) -> AmmResult<(Pubkey, Pubkey, u64)> {
    if !account.is_owned_by(expected_token_program) {
        return Err(ProtocolError::InvalidTokenProgram.into());
    }
    let data = account.try_borrow_data()?;
    if data.len() < 165 {
        return Err(ProtocolError::InvalidAccountDiscriminator.into());
    }
    if data[108] != 1 {
        return Err(ProtocolError::VaultFrozenOrUnthawed.into());
    }
    let mut mint = [0u8; 32];
    mint.copy_from_slice(&data[0..32]);
    let mut owner = [0u8; 32];
    owner.copy_from_slice(&data[32..64]);
    let amount = read_u64_le(&data[64..72]);
    Ok((mint, owner, amount))
}

/// Reads the `amount: u64` field (`64..72`) from a token account.
#[inline]
pub fn read_token_amount(account: &AccountInfo) -> AmmResult<u64> {
    let data = account.try_borrow_data()?;
    if data.len() < 72 {
        return Err(ProtocolError::InvalidAccountDiscriminator.into());
    }
    Ok(read_u64_le(&data[64..72]))
}

/// Reads `u64` LE from an 8-byte slice.
#[inline(always)]
pub fn read_u64_le(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[0..8]);
    u64::from_le_bytes(buf)
}

/// Initializes an inline 16-slot `TwapExtension` when `enable_twap == 1` (`SPEC.md` §2.3).
pub fn init_twap(
    twap: &mut TwapExtension,
    reserve_0: u64,
    reserve_1: u64,
    unix_timestamp: i64,
    slot: u64,
) -> AmmResult {
    let (sqrt_price_x64, tick) = price_and_tick_from_reserves(reserve_0, reserve_1)?;

    twap.observation_index = 0;
    twap.observation_cardinality = 1;
    twap.max_tick_delta_per_slot = DEFAULT_MAX_TICK_DELTA_PER_SLOT;
    twap.min_observation_interval_sec = DEFAULT_MIN_OBSERVATION_INTERVAL_SEC;
    twap.last_truncated_tick = tick;
    twap.last_observation_timestamp = unix_timestamp;
    twap.last_observation_slot = slot;
    twap.last_sqrt_price_x64 = U128Le::from_u128(sqrt_price_x64);
    twap.cumulative_tick_accumulator = I128Le::ZERO;
    twap.cumulative_liquidity_x64 = U128Le::ZERO;
    twap.twap_reserved = [0; 6];
    twap.observations[0] = TwapObservation {
        block_timestamp: unix_timestamp,
        slot,
        tick_cumulative: I128Le::ZERO,
    };
    Ok(())
}

/// Advances the inline 16-slot geometric-mean TWAP accumulator (`SPEC.md` §2.3).
pub fn update_twap(
    twap: &mut TwapExtension,
    reserve_0: u64,
    reserve_1: u64,
    unix_timestamp: i64,
    slot: u64,
) -> AmmResult {
    let (sqrt_price_x64, raw_tick) = price_and_tick_from_reserves(reserve_0, reserve_1)?;

    let slot_delta = slot.saturating_sub(twap.last_observation_slot).max(1);
    let max_delta_i64 = i64::from(twap.max_tick_delta_per_slot)
        .saturating_mul(i64::try_from(slot_delta).unwrap_or(i64::MAX));
    let prev_tick = i64::from(twap.last_truncated_tick);
    let min_tick = prev_tick.saturating_sub(max_delta_i64);
    let max_tick = prev_tick.saturating_add(max_delta_i64);
    let clamped_tick = i64::from(raw_tick).clamp(min_tick, max_tick) as i32;

    if unix_timestamp > twap.last_observation_timestamp {
        let dt = i128::from(unix_timestamp - twap.last_observation_timestamp);
        let next_cum_tick = twap
            .cumulative_tick_accumulator
            .to_i128()
            .wrapping_add(i128::from(twap.last_truncated_tick).wrapping_mul(dt));
        twap.cumulative_tick_accumulator = I128Le::from_i128(next_cum_tick);

        let liq = isqrt_u128((reserve_0 as u128) * (reserve_1 as u128));
        let next_cum_liq = twap
            .cumulative_liquidity_x64
            .to_u128()
            .wrapping_add(liq.wrapping_mul(dt as u128));
        twap.cumulative_liquidity_x64 = U128Le::from_u128(next_cum_liq);
    }

    twap.last_truncated_tick = clamped_tick;
    twap.last_observation_timestamp = unix_timestamp;
    twap.last_observation_slot = slot;
    twap.last_sqrt_price_x64 = U128Le::from_u128(sqrt_price_x64);

    let cur_idx = usize::from(twap.observation_index) % TWAP_OBSERVATION_COUNT;
    let last_checkpoint_ts = twap.observations[cur_idx].block_timestamp;
    let interval = i64::from(twap.min_observation_interval_sec);
    if unix_timestamp >= last_checkpoint_ts.saturating_add(interval) {
        let next_idx = (cur_idx + 1) % TWAP_OBSERVATION_COUNT;
        twap.observation_index = next_idx as u16;
        if usize::from(twap.observation_cardinality) < TWAP_OBSERVATION_COUNT {
            twap.observation_cardinality += 1;
        }
        twap.observations[next_idx] = TwapObservation {
            block_timestamp: unix_timestamp,
            slot,
            tick_cumulative: twap.cumulative_tick_accumulator,
        };
    }

    Ok(())
}

/// Computes `(sqrt_price_x64, floor(log_{1.0001}(reserve_1 / reserve_0)))` using fast `u128`
/// normalization (~500 CU in SBF, zero `U256` division, zero floats).
pub fn price_and_tick_from_reserves(reserve_0: u64, reserve_1: u64) -> AmmResult<(u128, i32)> {
    if reserve_0 == 0 {
        return Err(ProtocolError::DivisionByZero.into());
    }
    if reserve_1 == 0 {
        return Ok((0, -887_272));
    }
    if reserve_0 == reserve_1 {
        return Ok((1u128 << 64, 0));
    }

    let e0 = 63i32 - (reserve_0.leading_zeros() as i32);
    let e1 = 63i32 - (reserve_1.leading_zeros() as i32);
    // Normalize mantissas to [2^63, 2^64)
    let m0 = (reserve_0 as u128) << (63 - e0);
    let m1 = (reserve_1 as u128) << (63 - e1);

    // Ratio mantissa in Q64.64: m1 / m0 in (0.5, 2.0)
    let mut q = (m1 << 64) / m0;
    let mut exp2 = e1 - e0;
    if q < (1u128 << 64) {
        q <<= 1;
        exp2 -= 1;
    }
    // Now r1 / r0 == 2^exp2 * (q / 2^64) with q in [2^64, 2^65).

    // Compute sqrt_price_x64 = floor(sqrt(r1 / r0) * 2^64):
    // Since sqrt(2^exp2 * q/2^64) * 2^64 = 2^(exp2 / 2) * sqrt(q * 2^64) (adjusted for odd exp2):
    let sqrt_price_x64 = {
        let (q_sqrt, even_exp) = if (exp2 & 1) != 0 {
            (q << 1, exp2 - 1)
        } else {
            (q, exp2)
        };
        let half_exp = even_exp >> 1;
        // q_sqrt is in [2^64, 2^66); q_sqrt << 62 is in [2^126, 2^128) — fits in u128!
        let s_q31 = isqrt_u128(q_sqrt << 62); // equals floor(sqrt(q_sqrt/2^64) * 2^63)
        let shift = half_exp + 1;
        if shift >= 0 {
            s_q31.checked_shl(shift as u32).unwrap_or(u128::MAX)
        } else {
            s_q31.checked_shr((-shift) as u32).unwrap_or(0)
        }
    };

    // Compute log2(r1 / r0) in Q32.32:
    let mut log2_q32: i64 = i64::from(exp2) << 32;
    // q is in [2^64, 2^65), representing x in [1.0, 2.0) in Q64.64.
    // Convert to Q63: x_q63 in [2^63, 2^64).
    let mut x = q >> 1;
    let mut bit: i64 = 1i64 << 31;
    let mut i = 0;
    while i < 32 {
        x = (x * x) >> 63;
        if x >= (1u128 << 64) {
            log2_q32 |= bit;
            x >>= 1;
        }
        bit >>= 1;
        i += 1;
    }

    // 1 / log2(1.0001) = ln(2) / ln(1.0001) = 6931.818393898319...
    // Scaled by 2^32: round(6931.818393898319 * 2^32) = 29_771_929_752_115
    const INV_LOG2_10001_Q32: i128 = 29_771_929_752_115;
    let prod = i128::from(log2_q32) * INV_LOG2_10001_Q32;
    let tick = (prod >> 64) as i32;

    Ok((sqrt_price_x64, tick))
}

/// Computes `floor(log_{1.0001}(reserve_1 / reserve_0))` without floating-point arithmetic.
pub fn tick_from_reserves(reserve_0: u64, reserve_1: u64) -> AmmResult<i32> {
    Ok(price_and_tick_from_reserves(reserve_0, reserve_1)?.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_from_reserves_matches_log_10001() {
        assert_eq!(tick_from_reserves(1_000_000, 1_000_000).unwrap(), 0);
        // 100x price -> log_{1.0001}(100) ~= 46054
        let t_up = tick_from_reserves(1_000_000, 100_000_000).unwrap();
        assert!((46050..=46056).contains(&t_up), "got {t_up}");
        let t_dn = tick_from_reserves(100_000_000, 1_000_000).unwrap();
        assert!((-46056..=-46050).contains(&t_dn), "got {t_dn}");
    }
}
