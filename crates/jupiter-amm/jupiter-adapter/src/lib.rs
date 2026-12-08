//! Forkable `jupiter-amm-interface` v0.6.1 adapter wrapping [`jupiter_amm::UniversalAmmCore`].
//!
//! Isolated in its own Cargo workspace (`crates/jupiter-amm/jupiter-adapter/`) with a committed
//! `Cargo.lock` pinned to Jupiter's Linux Solana v2.2 SDK versions so the root monorepo remains
//! clean on Windows MSVC (`rustc 1.93.0`, `litesvm = "=0.9.1"`).
//!
//! - **Zero network calls** inside `Amm` (`update()` parses accounts; `quote()` executes pure
//!   `amm-math` using `ClockRef`).
//! - **Overrides**: `supports_exact_out() -> true`, `has_dynamic_accounts()`,
//!   `get_accounts_len() -> 13` (`14` when either mint is Token-2022, plus dynamic hook accounts),
//!   and `is_active()` (fails closed prior to `update()` or on failed refresh).
//! - **Fail-Closed `Amm::get_swap_and_account_metas`**: Stock crates.io
//!   `jupiter-amm-interface = "=0.6.1"` has a closed `Swap` enum lacking `Swap::UniversalPair`,
//!   so `Amm::get_swap_and_account_metas` fails closed until `TRE-40` upstream onboarding lands;
//!   direct builders call `UniversalPairAmm::get_universal_swap_instruction`.

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;

use anyhow::{anyhow, Result};
use jupiter_amm::{
    verify_jupiter_frontend_signature, verify_jupiter_frontend_signer_in_tx, BridgeAccountMeta,
    BridgeClockRef, BridgeFeeMode, BridgeQuoteParams, BridgeSwapMode, BridgeSwapParams, RawKey,
    UniversalAmmCore, SPL_MEMO_PROGRAM_ID,
};
use jupiter_amm_interface::{
    AccountMap, Amm, AmmContext, ClockRef, FeeMode, KeyedAccount, Quote, QuoteParams,
    SwapAndAccountMetas, SwapMode, SwapParams,
};
use rust_decimal::Decimal;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

/// Forkable Jupiter Metis / Ultra `Amm` adapter for Universal Pair pools.
#[derive(Clone)]
pub struct UniversalPairAmm {
    core: UniversalAmmCore,
    bridge_clock: BridgeClockRef,
    jupiter_clock_ref: ClockRef,
}

impl UniversalPairAmm {
    /// Exposes the underlying SDK-agnostic `UniversalAmmCore`.
    pub fn core(&self) -> &UniversalAmmCore {
        &self.core
    }

    /// Exposes a mutable reference to `UniversalAmmCore` (e.g., to register `MemoTransfer`
    /// destination accounts prior to building swap instructions).
    pub fn core_mut(&mut self) -> &mut UniversalAmmCore {
        &mut self.core
    }

    /// Synchronizes `BridgeClockRef` from Jupiter's live atomic `ClockRef`.
    fn sync_clock(&self) {
        self.bridge_clock.update_values(
            self.jupiter_clock_ref.slot.load(Ordering::Relaxed),
            self.jupiter_clock_ref
                .epoch_start_timestamp
                .load(Ordering::Relaxed),
            self.jupiter_clock_ref.epoch.load(Ordering::Relaxed),
            self.jupiter_clock_ref
                .leader_schedule_epoch
                .load(Ordering::Relaxed),
            self.jupiter_clock_ref
                .unix_timestamp
                .load(Ordering::Relaxed),
        );
    }

    /// Builds the complete `universal-amm` `SwapBaseIn` (`0x03`) or `SwapBaseOut` (`0x04`)
    /// `Instruction` with exact 24-byte LE wire data and `account_metas` (including optional
    /// referral ATA, dynamic `TransferHook` slices, and trailing `SPL_MEMO_PROGRAM_ID`).
    pub fn get_universal_swap_instruction(
        &self,
        swap_params: &SwapParams,
        destination_requires_memo: Option<bool>,
    ) -> Result<Instruction> {
        let bridge_params = to_bridge_swap_params(swap_params, destination_requires_memo, None);
        let res = self
            .core
            .get_swap_and_account_metas(&bridge_params)
            .map_err(|e| anyhow!(e))?;
        Ok(Instruction {
            program_id: Pubkey::new_from_array(res.program_id),
            accounts: res.account_metas.iter().map(to_v2_account_meta).collect(),
            data: res.instruction_data.to_vec(),
        })
    }

    /// Cryptographically verifies Jupiter's frontend signer
    /// (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`) over raw message bytes.
    pub fn verify_frontend_signature(message_bytes: &[u8], signature: &[u8; 64]) -> Result<()> {
        verify_jupiter_frontend_signature(message_bytes, signature).map_err(|e| anyhow!(e))
    }

    /// Cryptographically verifies Jupiter's frontend signer inside a serialized Solana transaction.
    pub fn verify_frontend_signer_in_tx(tx_bytes: &[u8]) -> Result<()> {
        verify_jupiter_frontend_signer_in_tx(tx_bytes).map_err(|e| anyhow!(e))
    }
}

impl Amm for UniversalPairAmm {
    fn from_keyed_account(keyed_account: &KeyedAccount, amm_context: &AmmContext) -> Result<Self>
    where
        Self: Sized,
    {
        let bridge_clock = BridgeClockRef::from_values(
            amm_context.clock_ref.slot.load(Ordering::Relaxed),
            amm_context
                .clock_ref
                .epoch_start_timestamp
                .load(Ordering::Relaxed),
            amm_context.clock_ref.epoch.load(Ordering::Relaxed),
            amm_context
                .clock_ref
                .leader_schedule_epoch
                .load(Ordering::Relaxed),
            amm_context.clock_ref.unix_timestamp.load(Ordering::Relaxed),
        );
        let core = UniversalAmmCore::from_keyed_account(
            keyed_account.key.to_bytes(),
            &keyed_account.account.data,
            &keyed_account.account.owner.to_bytes(),
            bridge_clock.clone(),
        )
        .map_err(|e| anyhow!(e))?;

        Ok(Self {
            core,
            bridge_clock,
            jupiter_clock_ref: amm_context.clock_ref.clone(),
        })
    }

    fn label(&self) -> String {
        self.core.label().to_string()
    }

    fn program_id(&self) -> Pubkey {
        Pubkey::new_from_array(self.core.program_id())
    }

    fn key(&self) -> Pubkey {
        Pubkey::new_from_array(self.core.key())
    }

    fn get_reserve_mints(&self) -> Vec<Pubkey> {
        self.core
            .get_reserve_mints()
            .into_iter()
            .map(Pubkey::new_from_array)
            .collect()
    }

    fn get_accounts_to_update(&self) -> Vec<Pubkey> {
        self.core
            .get_accounts_to_update()
            .into_iter()
            .map(Pubkey::new_from_array)
            .collect()
    }

    fn update(&mut self, account_map: &AccountMap) -> Result<()> {
        self.sync_clock();
        self.core
            .update_from_accounts(|raw_key: &RawKey| {
                let pubkey = Pubkey::new_from_array(*raw_key);
                account_map
                    .get(&pubkey)
                    .map(|acc| (acc.data.as_slice(), acc.owner.as_array()))
            })
            .map_err(|e| anyhow!(e))
    }

    fn quote(&self, quote_params: &QuoteParams) -> Result<Quote> {
        self.sync_clock();
        let bridge_params = BridgeQuoteParams {
            amount: quote_params.amount,
            input_mint: quote_params.input_mint.to_bytes(),
            output_mint: quote_params.output_mint.to_bytes(),
            swap_mode: match quote_params.swap_mode {
                SwapMode::ExactIn => BridgeSwapMode::ExactIn,
                SwapMode::ExactOut => BridgeSwapMode::ExactOut,
            },
            fee_mode: match quote_params.fee_mode {
                FeeMode::Normal => BridgeFeeMode::Normal,
                FeeMode::Ultra => BridgeFeeMode::Ultra,
            },
        };
        let q = self.core.quote(&bridge_params).map_err(|e| anyhow!(e))?;
        let fee_pct = if q.in_amount > 0 {
            Decimal::from(q.fee_amount) / Decimal::from(q.in_amount)
        } else {
            Decimal::ZERO
        };

        Ok(Quote {
            in_amount: q.in_amount,
            out_amount: q.out_amount,
            fee_amount: q.fee_amount,
            fee_mint: Pubkey::new_from_array(q.fee_mint),
            fee_pct,
        })
    }

    fn get_swap_and_account_metas(&self, _swap_params: &SwapParams) -> Result<SwapAndAccountMetas> {
        // Fail closed on stock crates.io `jupiter-amm-interface = "=0.6.1"`: its closed `Swap`
        // enum has no `Swap::UniversalPair` variant and MUST NOT emit a `Swap::RaydiumCP`
        // placeholder. Live Jupiter Metis/Ultra routing awaits the `TRE-40` upstream partner
        // onboarding PR in `jup-ag/jupiter-amm-interface` adding `Swap::UniversalPair`.
        // Direct integrators should call `UniversalPairAmm::get_universal_swap_instruction`.
        Err(anyhow!(
            "stock jupiter-amm-interface = 0.6.1 lacks Swap::UniversalPair; live Jupiter routing awaits TRE-40 partner onboarding (use UniversalPairAmm::get_universal_swap_instruction)"
        ))
    }

    fn has_dynamic_accounts(&self) -> bool {
        self.core.has_dynamic_accounts()
    }

    fn supports_exact_out(&self) -> bool {
        self.core.supports_exact_out()
    }

    fn clone_amm(&self) -> Box<dyn Amm + Send + Sync> {
        Box::new(self.clone())
    }

    fn program_dependencies(&self) -> Vec<(Pubkey, String)> {
        vec![
            (
                Pubkey::new_from_array(self.core.program_id()),
                "Universal Pair AMM".to_string(),
            ),
            (
                Pubkey::new_from_array(amm_abi::SPL_TOKEN_PROGRAM_ID),
                "SPL Token".to_string(),
            ),
            (
                Pubkey::new_from_array(amm_abi::SPL_TOKEN_2022_PROGRAM_ID),
                "SPL Token-2022".to_string(),
            ),
            (
                Pubkey::new_from_array(SPL_MEMO_PROGRAM_ID),
                "SPL Memo v2".to_string(),
            ),
        ]
    }

    fn get_accounts_len(&self) -> usize {
        self.core.get_accounts_len()
    }

    fn is_active(&self) -> bool {
        self.sync_clock();
        self.core.is_active()
    }
}

fn to_v2_account_meta(meta: &BridgeAccountMeta) -> AccountMeta {
    let pubkey = Pubkey::new_from_array(meta.pubkey);
    if meta.is_writable {
        AccountMeta::new(pubkey, meta.is_signer)
    } else {
        AccountMeta::new_readonly(pubkey, meta.is_signer)
    }
}

fn to_bridge_swap_params(
    swap_params: &SwapParams,
    destination_requires_memo: Option<bool>,
    referral_requires_memo: Option<bool>,
) -> BridgeSwapParams {
    let referrer_token_account = swap_params
        .quote_mint_to_referrer
        .and_then(|map| map.get(&swap_params.source_mint))
        .map(|pk| pk.to_bytes());

    BridgeSwapParams {
        swap_mode: match swap_params.swap_mode {
            SwapMode::ExactIn => BridgeSwapMode::ExactIn,
            SwapMode::ExactOut => BridgeSwapMode::ExactOut,
        },
        in_amount: swap_params.in_amount,
        out_amount: swap_params.out_amount,
        source_mint: swap_params.source_mint.to_bytes(),
        destination_mint: swap_params.destination_mint.to_bytes(),
        source_token_account: swap_params.source_token_account.to_bytes(),
        destination_token_account: swap_params.destination_token_account.to_bytes(),
        token_transfer_authority: swap_params.token_transfer_authority.to_bytes(),
        user: swap_params.user.to_bytes(),
        payer: swap_params.payer.to_bytes(),
        referrer_token_account,
        jupiter_program_id: swap_params.jupiter_program_id.to_bytes(),
        missing_dynamic_accounts_as_default: swap_params.missing_dynamic_accounts_as_default,
        destination_requires_memo,
        referral_requires_memo,
    }
}
