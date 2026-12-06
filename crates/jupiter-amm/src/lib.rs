//! Deterministic, zero-network SDK-agnostic core and Jupiter Metis `Amm` adapter bridge
//! (`TRE-30`, Blueprint §3.2 Invariant 6 & §5.2, `RUNTIME_VALIDATION.md` §4.3).
//!
//! - **`UniversalAmmCore`**: Decouples zero-copy `PoolState` parsing (`crates/amm-abi`),
//!   Token-2022 TLV extraction (`TransferFeeConfig`, `MemoTransfer`, `Pausable`, `TransferHook`),
//!   and deterministic integer quoting (`crates/amm-math`) from any Solana SDK version.
//! - **Cryptographic Frontend Signer Verification (`signer_auth`)**: Strict Ed25519 signature
//!   verification over serialized transaction message bytes for Jupiter's optional frontend
//!   signer (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`).
//! - **Forkable `jupiter-amm-interface` v0.6.1 Wrapper**: Located in
//!   `crates/jupiter-amm/jupiter-adapter/` with its own isolated `[workspace]` and `Cargo.lock`
//!   matching Jupiter's Linux SDK pins.

#![forbid(unsafe_code)]

pub mod core;
pub mod pda;
pub mod signer_auth;
pub mod tlv;
pub mod types;

pub use crate::core::UniversalAmmCore;
pub use crate::pda::{
    create_program_address, derive_event_authority, derive_extra_account_metas_pda,
    derive_pool_authority, find_program_address, PRECOMPUTED_EVENT_AUTHORITY_BUMP,
    PRECOMPUTED_EVENT_AUTHORITY_PDA,
};
pub use crate::signer_auth::{
    jupiter_frontend_signer_pubkey, verify_ed25519_signature, verify_jupiter_frontend_signature,
    verify_jupiter_frontend_signer_in_tx, verify_signer_in_serialized_tx,
};
pub use crate::tlv::{
    account_data_requires_incoming_memo, parse_mint_state, parse_static_extra_account_metas,
    parse_token_account_fields, MintTransferFeeSchedule, ParsedMintState, TransferFeeScheduleEntry,
};
pub use crate::types::{
    BridgeAccountMeta, BridgeAccountsType, BridgeClockRef, BridgeFeeMode, BridgeQuote,
    BridgeQuoteParams, BridgeRemainingAccountsSlice, BridgeSwapAndAccountMetas, BridgeSwapMode,
    BridgeSwapParams, RawKey, UniversalAmmError, DEX_LABEL, JUPITER_FRONTEND_SIGNER_STR,
    SPL_MEMO_PROGRAM_ID, UNIVERSAL_AMM_PROGRAM_ID,
};

/// Quote request inputs mirrored against `jupiter-amm-interface` (M1 scaffold compatibility).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuoteParams {
    pub amount: u64,
    pub input_mint: RawKey,
    pub output_mint: RawKey,
}

/// Deterministic quote output with explicit fee accounting (M1 scaffold compatibility).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub in_amount: u64,
    pub out_amount: u64,
    pub fee_amount: u64,
    pub fee_mint: RawKey,
}

/// Minimal M1 scaffold metadata wrapper preserved for backward compatibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniversalPairJupiterAmm {
    key: RawKey,
    token_0_mint: RawKey,
    token_1_mint: RawKey,
    active: bool,
}

impl UniversalPairJupiterAmm {
    /// Creates a new adapter instance enforcing canonical byte-order mint sorting.
    pub fn new(key: RawKey, mint_a: RawKey, mint_b: RawKey) -> Result<Self, &'static str> {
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

    pub const fn program_id(&self) -> RawKey {
        UNIVERSAL_AMM_PROGRAM_ID
    }

    pub const fn key(&self) -> RawKey {
        self.key
    }

    pub const fn reserve_mints(&self) -> [RawKey; 2] {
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
