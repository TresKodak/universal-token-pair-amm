//! Direct Bilateral `A / B` vs Two-Hop `A -> SOL -> B` Execution Cost Benchmark.
//!
//! Reproduces Blueprint Section 1 (Pages 1 & 5, Panel 1) by executing exact integer
//! constant-product and Token-2022 `TransferFeeConfig` swaps through `amm-math` across
//! equally capitalized `$500,000` TVL pools (`$250,000` per side) at `$250` and `$2,500`
//! trade sizes across all four pair archetypes.

use amm_math::{
    mul_div_floor, swap_base_input_with_transfer_fees, FeeConfig, MathError, TransferFeeConfig,
};

/// Standard 6-decimal USD normalization (`1_000_000` base units = `$1.00`).
pub const USD_DECIMALS_SCALE: u64 = 1_000_000;

/// Canonical Blueprint Section 1 pool TVL (`$500,000` total -> `$250,000` per side).
pub const BENCHMARK_POOL_TVL_USD: u64 = 500_000;

/// Canonical Blueprint Section 1 single-side reserve (`$250,000`).
pub const BENCHMARK_SIDE_RESERVE_USD: u64 = BENCHMARK_POOL_TVL_USD / 2;

/// Canonical Blueprint Section 1 trade sizes (`$250` and `$2,500`).
pub const BENCHMARK_TRADE_SIZES_USD: [u64; 2] = [250, 2_500];

/// Four canonical token-pair archetypes from Blueprint Section 1 (Panel 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairArchetype {
    /// Standard SPL (`0.25%` direct pool fee vs `0.25% + 0.25%` SOL 2-hop; `0%` transfer tax).
    StandardSpl,
    /// Volatile Long-Tail SPL (`1.00%` direct pool fee vs `1.00% + 1.00%` SOL 2-hop; `0%` transfer tax).
    VolatileLongTailSpl,
    /// Token-2022 Tax Pair (`0.25%` pool fee + `1.00%` Token A tax + `1.00%` Token B tax; `0%` SOL tax).
    Token2022TaxPair,
    /// Correlated Pair (`0.05%` direct pool fee vs `0.25% + 0.25%` SOL 2-hop; `0%` transfer tax).
    CorrelatedPair,
}

impl PairArchetype {
    /// All four canonical Blueprint archetypes in Panel 1 display order.
    pub const ALL: [Self; 4] = [
        Self::StandardSpl,
        Self::VolatileLongTailSpl,
        Self::Token2022TaxPair,
        Self::CorrelatedPair,
    ];

    /// Human-readable archetype label matching Blueprint Panel 1.
    pub const fn label(self) -> &'static str {
        match self {
            Self::StandardSpl => "Standard SPL",
            Self::VolatileLongTailSpl => "Volatile Long-Tail SPL",
            Self::Token2022TaxPair => "Token-2022 Tax Pair",
            Self::CorrelatedPair => "Correlated Pair",
        }
    }

    /// Short description of direct vs two-hop fee and tax structure.
    pub const fn fee_summary(self) -> &'static str {
        match self {
            Self::StandardSpl => "0.25% direct vs 0.25% + 0.25% 2-hop",
            Self::VolatileLongTailSpl => "1.00% direct vs 1.00% + 1.00% 2-hop",
            Self::Token2022TaxPair => "0.25% pool + 1% A + 1% B tax (0% SOL tax)",
            Self::CorrelatedPair => "0.05% direct vs 0.25% + 0.25% SOL hops",
        }
    }

    /// Direct `A / B` pool `FeeConfig` (LP trade fee in ppm out of `1_000_000`).
    pub fn direct_fee_config(self) -> Result<FeeConfig, MathError> {
        match self {
            Self::StandardSpl | Self::Token2022TaxPair => FeeConfig::from_bps(25, 0, 0, 0),
            Self::VolatileLongTailSpl => FeeConfig::from_bps(100, 0, 0, 0),
            Self::CorrelatedPair => FeeConfig::from_bps(5, 0, 0, 0),
        }
    }

    /// Per-hop `A / SOL` and `SOL / B` pool `FeeConfig`.
    pub fn two_hop_leg_fee_config(self) -> Result<FeeConfig, MathError> {
        match self {
            Self::StandardSpl | Self::Token2022TaxPair | Self::CorrelatedPair => {
                FeeConfig::from_bps(25, 0, 0, 0)
            }
            Self::VolatileLongTailSpl => FeeConfig::from_bps(100, 0, 0, 0),
        }
    }

    /// Token A `TransferFeeConfig`.
    pub const fn token_a_tax(self) -> TransferFeeConfig {
        match self {
            Self::Token2022TaxPair => TransferFeeConfig {
                transfer_fee_basis_points: 100,
                maximum_fee: u64::MAX,
            },
            _ => TransferFeeConfig::NONE,
        }
    }

    /// Token B `TransferFeeConfig`.
    pub const fn token_b_tax(self) -> TransferFeeConfig {
        match self {
            Self::Token2022TaxPair => TransferFeeConfig {
                transfer_fee_basis_points: 100,
                maximum_fee: u64::MAX,
            },
            _ => TransferFeeConfig::NONE,
        }
    }

    /// Intermediate hub asset (`SOL` / `wSOL`) `TransferFeeConfig` (`0 bps`).
    pub const fn hub_sol_tax(self) -> TransferFeeConfig {
        let _ = self;
        TransferFeeConfig::NONE
    }
}

/// Deterministic output of comparing a Direct `A / B` swap against a Two-Hop `A -> SOL -> B` swap.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ExecutionCostRow {
    pub archetype: PairArchetype,
    pub pool_tvl_usd: u64,
    pub trade_size_usd: u64,
    pub decimals_scale: u64,
    /// Gross user input in raw token base units (`trade_size_usd * decimals_scale`).
    pub gross_amount_in: u64,
    /// Net Token B received from the direct `A / B` swap.
    pub direct_net_out: u64,
    /// Intermediate `SOL` output from Hop 1 (`A -> SOL`) on the two-hop route.
    pub two_hop_sol_intermediate: u64,
    /// Net Token B received from Hop 2 (`SOL -> B`) on the two-hop route.
    pub two_hop_net_out: u64,
    /// Direct execution cost in basis points (`(1 - direct_net_out / gross_in) * 10_000`).
    pub direct_cost_bps: f64,
    /// Two-hop execution cost in basis points (`(1 - two_hop_net_out / gross_in) * 10_000`).
    pub two_hop_cost_bps: f64,
    /// Basis points saved by direct bilateral routing (`two_hop_cost_bps - direct_cost_bps`).
    pub bps_saved: f64,
    /// Integer hundredths of a basis point (`1 bps = 100`) for deterministic integer assertions.
    pub direct_cost_bps_x100: u64,
    /// Integer hundredths of a basis point (`1 bps = 100`) for two-hop cost.
    pub two_hop_cost_bps_x100: u64,
    /// Integer hundredths of a basis point saved (`two_hop - direct`).
    pub bps_saved_x100: u64,
    /// Net USD value saved per trade (`(direct_net_out - two_hop_net_out) / decimals_scale`).
    pub usd_saved: f64,
}

/// Simulates a single `(archetype, pool_tvl_usd, trade_size_usd, decimals_scale)` cell
/// using exact `amm-math` integer curve and Token-2022 transfer-fee primitives.
pub fn simulate_execution_cost_row(
    archetype: PairArchetype,
    pool_tvl_usd: u64,
    trade_size_usd: u64,
    decimals_scale: u64,
) -> Result<ExecutionCostRow, MathError> {
    let side_reserve = (pool_tvl_usd / 2)
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;
    let gross_amount_in = trade_size_usd
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;

    let direct_fee = archetype.direct_fee_config()?;
    let hop_fee = archetype.two_hop_leg_fee_config()?;
    let tax_a = archetype.token_a_tax();
    let tax_b = archetype.token_b_tax();
    let tax_sol = archetype.hub_sol_tax();

    // 1. Direct A / B swap:
    let direct_quote = swap_base_input_with_transfer_fees(
        gross_amount_in,
        side_reserve,
        side_reserve,
        &direct_fee,
        &tax_a,
        &tax_b,
    )?;

    // 2. Two-Hop A -> SOL -> B swap across equally capitalized SOL pools:
    let hop1 = swap_base_input_with_transfer_fees(
        gross_amount_in,
        side_reserve,
        side_reserve,
        &hop_fee,
        &tax_a,
        &tax_sol,
    )?;
    let hop2 = swap_base_input_with_transfer_fees(
        hop1.net_user_amount_out,
        side_reserve,
        side_reserve,
        &hop_fee,
        &tax_sol,
        &tax_b,
    )?;

    let direct_shortfall = gross_amount_in
        .checked_sub(direct_quote.net_user_amount_out)
        .ok_or(MathError::Underflow)?;
    let two_hop_shortfall = gross_amount_in
        .checked_sub(hop2.net_user_amount_out)
        .ok_or(MathError::Underflow)?;

    // Nearest integer hundredth-of-bps: round((shortfall * 1_000_000) / gross_amount_in).
    let direct_cost_bps_x100 = mul_div_floor(
        (direct_shortfall as u128) * 1_000_000 + (gross_amount_in as u128) / 2,
        1,
        gross_amount_in as u128,
    )? as u64;
    let two_hop_cost_bps_x100 = mul_div_floor(
        (two_hop_shortfall as u128) * 1_000_000 + (gross_amount_in as u128) / 2,
        1,
        gross_amount_in as u128,
    )? as u64;

    let net_gain_units = direct_quote
        .net_user_amount_out
        .checked_sub(hop2.net_user_amount_out)
        .ok_or(MathError::Underflow)?;
    let bps_saved_x100 = mul_div_floor(
        (net_gain_units as u128) * 1_000_000 + (gross_amount_in as u128) / 2,
        1,
        gross_amount_in as u128,
    )? as u64;

    let direct_cost_bps = (direct_shortfall as f64) * 10_000.0 / (gross_amount_in as f64);
    let two_hop_cost_bps = (two_hop_shortfall as f64) * 10_000.0 / (gross_amount_in as f64);
    let bps_saved = two_hop_cost_bps - direct_cost_bps;
    let usd_saved = (net_gain_units as f64) / (decimals_scale as f64);

    Ok(ExecutionCostRow {
        archetype,
        pool_tvl_usd,
        trade_size_usd,
        decimals_scale,
        gross_amount_in,
        direct_net_out: direct_quote.net_user_amount_out,
        two_hop_sol_intermediate: hop1.net_user_amount_out,
        two_hop_net_out: hop2.net_user_amount_out,
        direct_cost_bps,
        two_hop_cost_bps,
        bps_saved,
        direct_cost_bps_x100,
        two_hop_cost_bps_x100,
        bps_saved_x100,
        usd_saved,
    })
}

/// Simulates a multi-hop Token-2022 route when the intermediate bridge asset ITSELF carries
/// a Token-2022 transfer tax (e.g., routing `A -> TaxedBridge -> B` incurring two extra
/// intermediate transfer-tax legs on top of the extra pool hop, exceeding `200+ bps` saved).
pub fn simulate_taxed_bridge_execution_cost(
    pool_tvl_usd: u64,
    trade_size_usd: u64,
    pool_fee_bps: u16,
    token_a_tax_bps: u16,
    bridge_tax_bps: u16,
    token_b_tax_bps: u16,
    decimals_scale: u64,
) -> Result<(u64, u64, f64, f64, f64), MathError> {
    let side_reserve = (pool_tvl_usd / 2)
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;
    let gross_in = trade_size_usd
        .checked_mul(decimals_scale)
        .ok_or(MathError::Overflow)?;

    let fee = FeeConfig::from_bps(pool_fee_bps, 0, 0, 0)?;
    let tax_a = TransferFeeConfig::new(token_a_tax_bps, u64::MAX)?;
    let tax_bridge = TransferFeeConfig::new(bridge_tax_bps, u64::MAX)?;
    let tax_b = TransferFeeConfig::new(token_b_tax_bps, u64::MAX)?;

    let direct = swap_base_input_with_transfer_fees(
        gross_in,
        side_reserve,
        side_reserve,
        &fee,
        &tax_a,
        &tax_b,
    )?;
    let hop1 = swap_base_input_with_transfer_fees(
        gross_in,
        side_reserve,
        side_reserve,
        &fee,
        &tax_a,
        &tax_bridge,
    )?;
    let hop2 = swap_base_input_with_transfer_fees(
        hop1.net_user_amount_out,
        side_reserve,
        side_reserve,
        &fee,
        &tax_bridge,
        &tax_b,
    )?;

    let direct_cost_bps =
        ((gross_in - direct.net_user_amount_out) as f64) * 10_000.0 / (gross_in as f64);
    let two_hop_cost_bps =
        ((gross_in - hop2.net_user_amount_out) as f64) * 10_000.0 / (gross_in as f64);
    let saved_bps = two_hop_cost_bps - direct_cost_bps;

    Ok((
        direct.net_user_amount_out,
        hop2.net_user_amount_out,
        direct_cost_bps,
        two_hop_cost_bps,
        saved_bps,
    ))
}

/// Runs all 8 canonical Blueprint Section 1 cells (`4 archetypes x [$250, $2,500]` at `$500K` TVL).
pub fn run_canonical_execution_cost_suite() -> Result<Vec<ExecutionCostRow>, MathError> {
    let mut rows = Vec::with_capacity(PairArchetype::ALL.len() * BENCHMARK_TRADE_SIZES_USD.len());
    for archetype in PairArchetype::ALL {
        for trade_size_usd in BENCHMARK_TRADE_SIZES_USD {
            rows.push(simulate_execution_cost_row(
                archetype,
                BENCHMARK_POOL_TVL_USD,
                trade_size_usd,
                USD_DECIMALS_SCALE,
            )?);
        }
    }
    Ok(rows)
}
