//! Deterministic, zero-network Jupiter Metis `Amm` adapter stub (M1 scaffold).
//!
//! Per Blueprint Section 5.2, the adapter performs account deserialization in `update()`
//! and pure integer curve/transfer-fee math in `quote()` with zero network I/O.

#![forbid(unsafe_code)]

/// Canonical DEX label registered with Jupiter Metis / Ultra.
pub const DEX_LABEL: &str = "Universal Pair";

/// Canonical 32-byte Universal AMM program identifier.
pub const UNIVERSAL_AMM_PROGRAM_ID: [u8; 32] = [
    0x0d, 0x91, 0x55, 0x41, 0x4d, 0x4d, 0x00, 0x01, 0x55, 0x6e, 0x69, 0x76, 0x65, 0x72, 0x73, 0x61,
    0x6c, 0x50, 0x61, 0x69, 0x72, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x56, 0x31, 0x00, 0x00, 0x01,
];

/// Quote request inputs mirrored against `jupiter-amm-interface`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuoteParams {
    pub amount: u64,
    pub input_mint: [u8; 32],
    pub output_mint: [u8; 32],
}

/// Deterministic quote output with explicit fee accounting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub in_amount: u64,
    pub out_amount: u64,
    pub fee_amount: u64,
    pub fee_mint: [u8; 32],
}

/// Minimal M1 scaffold state for the Jupiter Metis `Amm` adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniversalPairJupiterAmm {
    key: [u8; 32],
    token_0_mint: [u8; 32],
    token_1_mint: [u8; 32],
    active: bool,
}

impl UniversalPairJupiterAmm {
    /// Creates a new adapter instance enforcing canonical byte-order mint sorting.
    pub fn new(key: [u8; 32], mint_a: [u8; 32], mint_b: [u8; 32]) -> Result<Self, &'static str> {
        if mint_a == mint_b {
            return Err("identical mints cannot form a pair");
        }
        let (token_0_mint, token_1_mint) = if mint_a < mint_b {
            (mint_a, mint_b)
        } else {
            (mint_b, mint_a)
        };
        Ok(Self {
            key,
            token_0_mint,
            token_1_mint,
            active: true,
        })
    }

    pub const fn label(&self) -> &'static str {
        DEX_LABEL
    }

    pub const fn program_id(&self) -> [u8; 32] {
        UNIVERSAL_AMM_PROGRAM_ID
    }

    pub const fn key(&self) -> [u8; 32] {
        self.key
    }

    pub const fn reserve_mints(&self) -> [[u8; 32]; 2] {
        [self.token_0_mint, self.token_1_mint]
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_mint_byte_order_and_exposes_metadata() {
        let pool_key = [7u8; 32];
        let higher_mint = [9u8; 32];
        let lower_mint = [2u8; 32];

        let adapter = UniversalPairJupiterAmm::new(pool_key, higher_mint, lower_mint)
            .expect("distinct mints must succeed");

        assert_eq!(adapter.label(), "Universal Pair");
        assert_eq!(adapter.program_id(), UNIVERSAL_AMM_PROGRAM_ID);
        assert_eq!(adapter.key(), pool_key);
        assert_eq!(adapter.reserve_mints(), [lower_mint, higher_mint]);
        assert!(adapter.is_active());
    }

    #[test]
    fn rejects_identical_mints() {
        let same = [4u8; 32];
        assert!(UniversalPairJupiterAmm::new([1u8; 32], same, same).is_err());
    }
}
