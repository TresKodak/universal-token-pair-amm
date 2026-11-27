//! Deterministic pool fee configuration and 1-unit parity fee calculators.
//!
//! Enforces Blueprint Section 2.3 and Section 3.2 Invariant 6:
//! - Separately floored `trade` (LP compounding), `protocol`, `fund`, and
//!   independent `creator` fee buckets, each enforcing a 1-unit minimum whenever
//!   `amount > 0` and `rate > 0` so SDK quotes and on-chain execution match to 1 base unit.
//! - Independent creator fee is never shaved from LP yields.
//! - Exact inverse solver (`solve_gross_for_net_after_fees`) finding the minimal
//!   gross input whose post-fee net curve input `>= required_net_in`.

use crate::error::MathError;
use crate::uint::{mul_div_ceil, mul_div_floor_u64};

/// Parts-per-million fee rate denominator (`1_000_000 = 100%`, `100 = 1 bps`, `50 = 0.005%`).
pub const FEE_RATE_DENOMINATOR: u64 = 1_000_000;

/// Maximum total combined swap fee rate (`990_000 / 1_000_000 = 99.00%`),
/// matching Blueprint Section 2.3's maximum anti-sniper scheduler cap.
pub const MAX_TOTAL_FEE_RATE: u64 = 990_000;

/// Standard basis-points denominator (`10_000 = 100%`).
pub const BPS_DENOMINATOR: u64 = 10_000;

/// Pool-local swap fee rates in parts-per-million (`FEE_RATE_DENOMINATOR = 1_000_000`).
///
/// - `trade_fee_rate`: LP fee retained inside effective pool reserves (`k` grows).
/// - `protocol_fee_rate`: Protocol fee accumulated in `protocol_fees` bucket.
/// - `fund_fee_rate`: Treasury/fund fee accumulated in `fund_fees` bucket.
/// - `creator_fee_rate`: Independent creator fee accumulated in `creator_fees` bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
pub struct FeeConfig {
    pub trade_fee_rate: u64,
    pub protocol_fee_rate: u64,
    pub fund_fee_rate: u64,
    pub creator_fee_rate: u64,
}

/// Exact integer breakdown of swap fees deducted from a gross pool input amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
pub struct FeeBreakdown {
    /// Gross token amount entering the pool vault (post inbound Token-2022 transfer tax).
    pub gross_amount: u64,
    /// Net token amount entering the `x * y = k` curve (`gross_amount - total_fee`).
    pub net_amount: u64,
    /// LP compounding trade fee remaining inside effective pool reserves.
    pub trade_fee: u64,
    /// Protocol fee added to pool-local `protocol_fees` bucket.
    pub protocol_fee: u64,
    /// Fund fee added to pool-local `fund_fees` bucket.
    pub fund_fee: u64,
    /// Independent creator fee added to pool-local `creator_fees` bucket.
    pub creator_fee: u64,
    /// Sum of `trade_fee + protocol_fee + fund_fee + creator_fee`.
    pub total_fee: u64,
}

impl FeeConfig {
    /// Zero-fee configuration (`0` across all buckets).
    pub const ZERO: Self = Self {
        trade_fee_rate: 0,
        protocol_fee_rate: 0,
        fund_fee_rate: 0,
        creator_fee_rate: 0,
    };

    /// Constructs and validates a [`FeeConfig`] from parts-per-million (`1_000_000`) rates.
    #[inline]
    pub fn new(
        trade_fee_rate: u64,
        protocol_fee_rate: u64,
        fund_fee_rate: u64,
        creator_fee_rate: u64,
    ) -> Result<Self, MathError> {
        let cfg = Self {
            trade_fee_rate,
            protocol_fee_rate,
            fund_fee_rate,
            creator_fee_rate,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Constructs and validates a [`FeeConfig`] from basis-point (`10_000`) rates.
    #[inline]
    pub fn from_bps(
        trade_fee_bps: u16,
        protocol_fee_bps: u16,
        fund_fee_bps: u16,
        creator_fee_bps: u16,
    ) -> Result<Self, MathError> {
        Self::new(
            (trade_fee_bps as u64) * 100,
            (protocol_fee_bps as u64) * 100,
            (fund_fee_bps as u64) * 100,
            (creator_fee_bps as u64) * 100,
        )
    }

    /// Constructs a [`FeeConfig`] by splitting a `total_trade_fee_rate` into LP, protocol,
    /// and fund rates (where `protocol_share_ppm + fund_share_ppm <= 1_000_000`), plus an
    /// independent `creator_fee_rate`.
    pub fn with_protocol_split(
        total_trade_fee_rate: u64,
        protocol_share_ppm: u64,
        fund_share_ppm: u64,
        creator_fee_rate: u64,
    ) -> Result<Self, MathError> {
        let share_sum = protocol_share_ppm
            .checked_add(fund_share_ppm)
            .ok_or(MathError::InvalidFeeRate)?;
        if share_sum > FEE_RATE_DENOMINATOR {
            return Err(MathError::InvalidFeeRate);
        }
        let protocol_fee_rate = mul_div_floor_u64(
            total_trade_fee_rate,
            protocol_share_ppm,
            FEE_RATE_DENOMINATOR,
        )?;
        let fund_fee_rate =
            mul_div_floor_u64(total_trade_fee_rate, fund_share_ppm, FEE_RATE_DENOMINATOR)?;
        let trade_fee_rate = total_trade_fee_rate
            .checked_sub(protocol_fee_rate)
            .and_then(|v| v.checked_sub(fund_fee_rate))
            .ok_or(MathError::InvalidFeeRate)?;
        Self::new(
            trade_fee_rate,
            protocol_fee_rate,
            fund_fee_rate,
            creator_fee_rate,
        )
    }

    /// Checked sum of all four fee rates (`trade + protocol + fund + creator`).
    #[inline]
    pub fn total_fee_rate(&self) -> Result<u64, MathError> {
        self.trade_fee_rate
            .checked_add(self.protocol_fee_rate)
            .and_then(|v| v.checked_add(self.fund_fee_rate))
            .and_then(|v| v.checked_add(self.creator_fee_rate))
            .ok_or(MathError::InvalidFeeRate)
    }

    /// Checked sum of non-LP fee rates (`protocol + fund + creator`) that leave effective reserves.
    #[inline]
    pub fn non_lp_fee_rate(&self) -> Result<u64, MathError> {
        self.protocol_fee_rate
            .checked_add(self.fund_fee_rate)
            .and_then(|v| v.checked_add(self.creator_fee_rate))
            .ok_or(MathError::InvalidFeeRate)
    }

    /// Validates that total combined fee rate does not exceed [`MAX_TOTAL_FEE_RATE`] (`99%`).
    #[inline]
    pub fn validate(&self) -> Result<(), MathError> {
        let total = self.total_fee_rate()?;
        if total > MAX_TOTAL_FEE_RATE {
            return Err(MathError::InvalidFeeRate);
        }
        Ok(())
    }

    /// Number of active (non-zero) fee buckets (`0..=4`).
    #[inline]
    pub const fn active_bucket_count(&self) -> u32 {
        (self.trade_fee_rate > 0) as u32
            + (self.protocol_fee_rate > 0) as u32
            + (self.fund_fee_rate > 0) as u32
            + (self.creator_fee_rate > 0) as u32
    }
}

impl FeeBreakdown {
    /// Non-LP fees (`protocol + fund + creator`) transferred into claimable fee buckets.
    #[inline]
    pub fn non_lp_fees(&self) -> Result<u64, MathError> {
        self.protocol_fee
            .checked_add(self.fund_fee)
            .and_then(|v| v.checked_add(self.creator_fee))
            .ok_or(MathError::Overflow)
    }
}

/// Computes a single floored fee bucket with a strict 1-unit minimum whenever
/// `amount > 0` and `rate > 0` (`max(1, floor(amount * rate / FEE_RATE_DENOMINATOR))`).
#[inline]
pub fn calculate_fee_floor_min_one(amount: u64, rate: u64) -> Result<u64, MathError> {
    if rate >= FEE_RATE_DENOMINATOR {
        return Err(MathError::InvalidFeeRate);
    }
    if amount == 0 || rate == 0 {
        return Ok(0);
    }
    let floored = mul_div_floor_u64(amount, rate, FEE_RATE_DENOMINATOR)?;
    Ok(floored.max(1))
}

/// Deducts deterministic trade, protocol, fund, and creator fees from `amount_in`,
/// returning [`MathError::InsufficientInputAmount`] if `amount_in == 0` or `net_amount == 0`.
pub fn calculate_swap_fees(amount_in: u64, config: &FeeConfig) -> Result<FeeBreakdown, MathError> {
    config.validate()?;
    if amount_in == 0 {
        return Err(MathError::InsufficientInputAmount);
    }
    let trade_fee = calculate_fee_floor_min_one(amount_in, config.trade_fee_rate)?;
    let protocol_fee = calculate_fee_floor_min_one(amount_in, config.protocol_fee_rate)?;
    let fund_fee = calculate_fee_floor_min_one(amount_in, config.fund_fee_rate)?;
    let creator_fee = calculate_fee_floor_min_one(amount_in, config.creator_fee_rate)?;

    let total_fee = trade_fee
        .checked_add(protocol_fee)
        .and_then(|v| v.checked_add(fund_fee))
        .and_then(|v| v.checked_add(creator_fee))
        .ok_or(MathError::Overflow)?;

    let net_amount = amount_in
        .checked_sub(total_fee)
        .ok_or(MathError::InsufficientInputAmount)?;
    if net_amount == 0 {
        return Err(MathError::InsufficientInputAmount);
    }

    Ok(FeeBreakdown {
        gross_amount: amount_in,
        net_amount,
        trade_fee,
        protocol_fee,
        fund_fee,
        creator_fee,
        total_fee,
    })
}

/// Solves the exact minimal `gross_amount` (`u64`) whose post-fee `net_amount` under
/// [`calculate_swap_fees`] satisfies `net_amount >= required_net_in`.
pub fn solve_gross_for_net_after_fees(
    required_net_in: u64,
    config: &FeeConfig,
) -> Result<FeeBreakdown, MathError> {
    config.validate()?;
    if required_net_in == 0 {
        return Err(MathError::InsufficientInputAmount);
    }

    let k = config.active_bucket_count() as u128;
    if k == 0 {
        return Ok(FeeBreakdown {
            gross_amount: required_net_in,
            net_amount: required_net_in,
            trade_fee: 0,
            protocol_fee: 0,
            fund_fee: 0,
            creator_fee: 0,
            total_fee: 0,
        });
    }

    let r_sum = config.total_fee_rate()? as u128;
    let d = FEE_RATE_DENOMINATOR as u128;
    let denom = d.checked_sub(r_sum).ok_or(MathError::InvalidFeeRate)?;
    let target = required_net_in as u128;

    // Proven mathematical lower bounds:
    // 1. Every active fee is >= 1, so gross >= required_net_in + k.
    // 2. sum(floor(x * r_i / d)) >= (x * r_sum - k * (d - 1)) / d, so
    //    x >= ceil((target * d - k * (d - 1)) / (d - r_sum)).
    let low_min_fees = target.checked_add(k).ok_or(MathError::Overflow)?;
    let lhs = target.checked_mul(d).ok_or(MathError::Overflow)?;
    let slack = k * (d - 1);
    let low_rate = if lhs > slack {
        mul_div_ceil(lhs - slack, 1, denom)?
    } else {
        1
    };

    let mut candidate_u128 = low_min_fees.max(low_rate);
    loop {
        let candidate = u64::try_from(candidate_u128).map_err(|_| MathError::Overflow)?;
        if let Ok(breakdown) = calculate_swap_fees(candidate, config) {
            if breakdown.net_amount >= required_net_in {
                return Ok(breakdown);
            }
        }
        candidate_u128 = candidate_u128.checked_add(1).ok_or(MathError::Overflow)?;
    }
}

/// Carves a referral/host share (e.g., `2_000 bps = 20%` per Blueprint Section 2.3)
/// out of `protocol_fee` using `floor` rounding so swapper fees never increase.
///
/// Returns `(net_protocol_fee, referral_fee)`.
#[inline]
pub fn split_protocol_referral_fee(
    protocol_fee: u64,
    referral_bps: u16,
) -> Result<(u64, u64), MathError> {
    if (referral_bps as u64) > BPS_DENOMINATOR {
        return Err(MathError::InvalidFeeRate);
    }
    let referral_fee = mul_div_floor_u64(protocol_fee, referral_bps as u64, BPS_DENOMINATOR)?;
    let net_protocol_fee = protocol_fee
        .checked_sub(referral_fee)
        .ok_or(MathError::Underflow)?;
    Ok((net_protocol_fee, referral_fee))
}
