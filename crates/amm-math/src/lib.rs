//! `amm-math` — Hardened `#![no_std]` mathematical core for the Universal Solana
//! Token-Pairing AMM.
//!
//! Shared across the Pinocchio SBF on-chain program (`programs/universal-amm`),
//! the Jupiter Metis `Amm` adapter (`crates/jupiter-amm`), and off-chain Rust SDKs
//! to guarantee exact 1-base-unit rounding and fee parity.
//!
//! ### Enforced Blueprint Section 3.2 Invariants
//! 1. **Wide Fixed-Point Precision & Zero Floats:** Checked `u128`/`U256`/`U512` integer
//!    math, exact `isqrt_u256`, and Q64.64 / Q64.96 fixed-point conversions using exact
//!    `Q64 = 1u128 << 64` (`Q96 = 1 << 96`) denominators (never `u64::MAX` / `FRAC_MASK`).
//! 2. **Strict Pool-Favoring Rounding:** `ceil` required user swap/deposit inputs; `floor`
//!    swap outputs, minted LP shares, and withdrawal payouts (`k_after >= k_before`).
//! 3. **Internal Tracked Reserves:** `effective_reserves(vault, protocol, fund, creator)`
//!    immunizes curve pricing and LP share math against direct vault-donation attacks.
//! 4. **First-Depositor Minimum Liquidity Lock:** Enforces `isqrt(amount_0 * amount_1) >= 100`
//!    and locks `MINIMUM_LIQUIDITY = 1_000` LP units permanently (`InitLpAmountTooLess`).
//! 5. **No Unchecked Saturating Subtractions:** Every reserve, fee, and LP accounting seam
//!    uses checked arithmetic returning typed [`MathError`] values.
//! 6. **Exact 1-Unit Quote Parity:** Separately floored `trade`, `protocol`, `fund`, and
//!    independent `creator` fees with 1-unit minimums on non-zero rates, plus exact
//!    Token-2022 `TransferFeeConfig` forward/inverse math and single-transfer virtual Zap.

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod cpmm;
pub mod error;
pub mod fees;
pub mod fixed_point;
pub mod reserves;
pub mod transfer_fee;
pub mod uint;
pub mod zap;

pub use cpmm::{
    swap_base_input, swap_base_input_with_transfer_fees, swap_base_output,
    swap_base_output_with_transfer_fees, QuotedSwapInputResult, QuotedSwapOutputResult,
    SwapBaseInputResult, SwapBaseOutputResult,
};
pub use error::MathError;
pub use fees::{
    calculate_fee_floor_min_one, calculate_swap_fees, solve_gross_for_net_after_fees,
    split_protocol_referral_fee, FeeBreakdown, FeeConfig, BPS_DENOMINATOR, FEE_RATE_DENOMINATOR,
    MAX_TOTAL_FEE_RATE,
};
pub use fixed_point::{
    mul_q64_64_ceil, mul_q64_64_floor, mul_q64_96_ceil, mul_q64_96_floor, ratio_to_q64_64_ceil,
    ratio_to_q64_64_floor, ratio_to_q64_96_ceil, ratio_to_q64_96_floor,
    reserves_to_sqrt_price_q64_64_floor, reserves_to_sqrt_price_q64_96_floor,
    sqrt_price_q64_64_to_price_q64_64_floor, sqrt_price_q64_64_to_q64_96,
    sqrt_price_q64_96_to_q64_64_ceil, sqrt_price_q64_96_to_q64_64_floor, Q128_U256, Q192_U256, Q64,
    Q64_SHIFT, Q64_U256, Q96_SHIFT, Q96_U256,
};
pub use reserves::{
    calculate_initial_liquidity, deposit_exact_tokens_floor, deposit_tokens_for_lp_ceil,
    effective_reserves, effective_reserves_u128, withdraw_liquidity_floor, DepositAmountsResult,
    DepositMintResult, InitialLiquidityResult, WithdrawResult, MINIMUM_GEOMETRIC_MEAN,
    MINIMUM_LIQUIDITY,
};
pub use transfer_fee::{
    calculate_gross_amount_for_net, calculate_inverse_transfer_fee, calculate_net_received,
    calculate_transfer_fee, InverseTransferFee, TransferFeeConfig, MAX_TRANSFER_FEE_BASIS_POINTS,
};
pub use uint::{
    isqrt_u128, isqrt_u256, mul_div_ceil, mul_div_ceil_u256, mul_div_ceil_u64, mul_div_floor,
    mul_div_floor_u256, mul_div_floor_u64, U256, U512,
};
pub use zap::{
    simulate_external_router_zap_in, solve_zap_in, solve_zap_in_swap_amount, solve_zap_out,
    solve_zap_out_exact_out, ExternalRouterZapInResult, ZapInResult, ZapOutResult,
};
