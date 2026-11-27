//! Exact SPL Token-2022 `TransferFeeConfig` forward and inverse fee math.
//!
//! Enforces Blueprint Section 3.1 (Tier-1 `TransferFeeConfig` native handling):
//! - Forward fee (`calculate_transfer_fee`): exact ceiling basis-point calculation
//!   `min(maximum_fee, ceil(amount * bps / 10_000))` matching `spl-token-2022` on-chain,
//!   including `0 bps` and `100%` (`10_000 bps` -> `min(amount, maximum_fee)`) edge cases.
//! - Net received (`calculate_net_received`): exact `amount - calculate_transfer_fee(amount)`.
//! - Inverse fee (`calculate_inverse_transfer_fee`): closed-form exact solver finding the
//!   minimal pre-fee `gross_amount` (`u64`) whose post-fee `net_received >= target_net`
//!   across rounding boundaries and `maximum_fee` cap transitions.

use crate::error::MathError;
use crate::uint::mul_div_ceil;

/// Maximum valid Token-2022 `transfer_fee_basis_points` (`10_000 = 100%`).
pub const MAX_TRANSFER_FEE_BASIS_POINTS: u16 = 10_000;

const ONE_IN_BASIS_POINTS: u128 = 10_000;

/// Mirror of SPL Token-2022's active epoch `TransferFee` parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
pub struct TransferFeeConfig {
    /// Transfer fee in basis points (`0..=10_000`).
    pub transfer_fee_basis_points: u16,
    /// Per-transfer maximum fee cap in raw token base units.
    pub maximum_fee: u64,
}

/// Exact inverse Token-2022 transfer fee result for a desired `target_net` receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
pub struct InverseTransferFee {
    /// Minimal pre-fee gross transfer amount required (`gross_amount - transfer_fee >= target_net`).
    pub gross_amount: u64,
    /// Exact Token-2022 transfer fee withheld on `gross_amount`.
    pub transfer_fee: u64,
    /// Post-fee net amount received at destination (`gross_amount - transfer_fee`).
    pub net_received: u64,
}

impl TransferFeeConfig {
    /// Zero-tax standard SPL / bare Token-2022 configuration.
    pub const NONE: Self = Self {
        transfer_fee_basis_points: 0,
        maximum_fee: 0,
    };

    /// Constructs and validates a [`TransferFeeConfig`].
    #[inline]
    pub const fn new(transfer_fee_basis_points: u16, maximum_fee: u64) -> Result<Self, MathError> {
        if transfer_fee_basis_points > MAX_TRANSFER_FEE_BASIS_POINTS {
            return Err(MathError::InvalidFeeRate);
        }
        Ok(Self {
            transfer_fee_basis_points,
            maximum_fee,
        })
    }

    /// Validates `transfer_fee_basis_points <= 10_000`.
    #[inline]
    pub const fn validate(&self) -> Result<(), MathError> {
        if self.transfer_fee_basis_points > MAX_TRANSFER_FEE_BASIS_POINTS {
            return Err(MathError::InvalidFeeRate);
        }
        Ok(())
    }
}

/// Computes the exact SPL Token-2022 transfer fee withheld from `gross_amount`.
///
/// Matches `spl_token_2022::extension::transfer_fee::TransferFee::calculate_fee`:
/// - `0` when `gross_amount == 0`, `transfer_fee_basis_points == 0`, or `maximum_fee == 0`.
/// - `min(gross_amount, maximum_fee)` when `transfer_fee_basis_points == 10_000` (`100%`).
/// - `min(maximum_fee, ceil(gross_amount * transfer_fee_basis_points / 10_000))` otherwise.
#[inline]
pub fn calculate_transfer_fee(
    gross_amount: u64,
    config: &TransferFeeConfig,
) -> Result<u64, MathError> {
    config.validate()?;
    let bps = config.transfer_fee_basis_points;
    if gross_amount == 0 || bps == 0 || config.maximum_fee == 0 {
        return Ok(0);
    }
    if bps == MAX_TRANSFER_FEE_BASIS_POINTS {
        return Ok(gross_amount.min(config.maximum_fee));
    }

    let raw_fee_u128 = mul_div_ceil(gross_amount as u128, bps as u128, ONE_IN_BASIS_POINTS)?;
    // Since bps < 10_000, raw_fee_u128 <= gross_amount <= u64::MAX.
    let raw_fee = u64::try_from(raw_fee_u128).map_err(|_| MathError::Overflow)?;
    Ok(raw_fee.min(config.maximum_fee).min(gross_amount))
}

/// Computes the exact post-fee net token amount arriving at destination
/// (`gross_amount - calculate_transfer_fee(gross_amount, config)`).
#[inline]
pub fn calculate_net_received(
    gross_amount: u64,
    config: &TransferFeeConfig,
) -> Result<u64, MathError> {
    let fee = calculate_transfer_fee(gross_amount, config)?;
    gross_amount.checked_sub(fee).ok_or(MathError::Underflow)
}

/// Solves the exact minimal pre-fee `gross_amount` (`u64`) whose post-fee net receipt
/// satisfies `calculate_net_received(gross_amount, config) >= target_net`.
///
/// Proof of exactness for `0 < bps < 10_000`:
/// `net(x) = x - min(max_fee, ceil(x * bps / 10_000)) = max(x - max_fee, floor(x * (10_000 - bps) / 10_000))`.
/// Hence `net(x) >= target_net` iff `x >= target_net + max_fee` OR `x >= ceil(target_net * 10_000 / (10_000 - bps))`,
/// giving the unique minimal integer `x* = min(target_net + max_fee, ceil(target_net * 10_000 / (10_000 - bps)))`.
/// At `bps == 10_000` (`100%`), `net(x) = max(0, x - max_fee)`, so `x* = target_net + max_fee` for `target_net > 0`.
pub fn calculate_inverse_transfer_fee(
    target_net: u64,
    config: &TransferFeeConfig,
) -> Result<InverseTransferFee, MathError> {
    config.validate()?;
    if target_net == 0 {
        return Ok(InverseTransferFee {
            gross_amount: 0,
            transfer_fee: 0,
            net_received: 0,
        });
    }

    let bps = config.transfer_fee_basis_points;
    let max_fee = config.maximum_fee;
    if bps == 0 || max_fee == 0 {
        return Ok(InverseTransferFee {
            gross_amount: target_net,
            transfer_fee: 0,
            net_received: target_net,
        });
    }

    let x_capped = (target_net as u128) + (max_fee as u128);
    let x_star_u128 = if bps == MAX_TRANSFER_FEE_BASIS_POINTS {
        x_capped
    } else {
        let one_minus_bps = ONE_IN_BASIS_POINTS - (bps as u128);
        let x_uncapped = mul_div_ceil(target_net as u128, ONE_IN_BASIS_POINTS, one_minus_bps)?;
        x_capped.min(x_uncapped)
    };

    let gross_amount = u64::try_from(x_star_u128).map_err(|_| MathError::Overflow)?;
    let transfer_fee = calculate_transfer_fee(gross_amount, config)?;
    let net_received = gross_amount
        .checked_sub(transfer_fee)
        .ok_or(MathError::Underflow)?;

    if net_received < target_net {
        return Err(MathError::InvariantViolation);
    }

    Ok(InverseTransferFee {
        gross_amount,
        transfer_fee,
        net_received,
    })
}

/// Convenience helper returning the minimal pre-fee `gross_amount` (`u64`) for `target_net`.
#[inline]
pub fn calculate_gross_amount_for_net(
    target_net: u64,
    config: &TransferFeeConfig,
) -> Result<u64, MathError> {
    Ok(calculate_inverse_transfer_fee(target_net, config)?.gross_amount)
}
