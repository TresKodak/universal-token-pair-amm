//! SDK-agnostic `UniversalAmmCore` implementing zero-network deserialization,
//! deterministic `amm-math` quoting, and `SwapBaseIn`/`SwapBaseOut` meta construction.

use std::collections::HashMap;

use amm_abi::{
    instructions::ACCOUNTS_LEN_SWAP_BASE, token_program_flags, PoolState, PoolStatus, SwapBaseInIx,
    SwapBaseOutIx, EXTENDED_POOL_STATE_SIZE, FEE_RATE_DENOMINATOR, POOL_STATE_SIZE, ZERO_PUBKEY,
};
use amm_math::{
    effective_reserves, swap_base_input_with_transfer_fees, swap_base_output_with_transfer_fees,
    FeeConfig,
};

use crate::pda::{derive_event_authority, derive_extra_account_metas_pda, derive_pool_authority};
use crate::tlv::{
    parse_mint_state, parse_static_extra_account_metas, parse_token_account_fields, ParsedMintState,
};
use crate::types::{
    BridgeAccountMeta, BridgeAccountsType, BridgeClockRef, BridgeQuote, BridgeQuoteParams,
    BridgeRemainingAccountsSlice, BridgeSwapAndAccountMetas, BridgeSwapMode, BridgeSwapParams,
    RawKey, UniversalAmmError, DEX_LABEL, SPL_MEMO_PROGRAM_ID, UNIVERSAL_AMM_PROGRAM_ID,
};

/// SDK-agnostic Universal Pair AMM core (`Blueprint §5.2` + `RUNTIME_VALIDATION.md §4.3`).
///
/// - **Zero network I/O**: `update_from_accounts` deserializes `PoolState`, vaults, and mint
///   TLV extensions; `quote` runs pure deterministic integer `amm-math` using `ClockRef`.
/// - **1-unit parity**: Shares exact `amm-math` forward/inverse `TransferFeeConfig` and
///   separately floored fee logic with `programs/universal-amm`.
#[derive(Clone, Debug)]
pub struct UniversalAmmCore {
    key: RawKey,
    program_id: RawKey,
    pool_authority: RawKey,
    event_authority: RawKey,
    pool: PoolState,
    clock_ref: BridgeClockRef,
    mint_0: ParsedMintState,
    mint_1: ParsedMintState,
    vault_0_solvent: bool,
    vault_1_solvent: bool,
    snapshot_ready: bool,
    hook_0_extra_accounts: Vec<BridgeAccountMeta>,
    hook_1_extra_accounts: Vec<BridgeAccountMeta>,
    memo_destinations: HashMap<RawKey, bool>,
}

impl UniversalAmmCore {
    /// Constructs a `UniversalAmmCore` from a `PoolState` account owned by `UNIVERSAL_AMM_PROGRAM_ID`.
    pub fn from_keyed_account(
        key: RawKey,
        account_data: &[u8],
        owner: &RawKey,
        clock_ref: BridgeClockRef,
    ) -> Result<Self, UniversalAmmError> {
        Self::from_keyed_account_for_program(
            key,
            account_data,
            owner,
            &UNIVERSAL_AMM_PROGRAM_ID,
            clock_ref,
        )
    }

    /// Constructs a `UniversalAmmCore` validating against an explicit `expected_program_id`
    /// (useful for fork deployments or custom program IDs).
    pub fn from_keyed_account_for_program(
        key: RawKey,
        account_data: &[u8],
        owner: &RawKey,
        expected_program_id: &RawKey,
        clock_ref: BridgeClockRef,
    ) -> Result<Self, UniversalAmmError> {
        if owner != expected_program_id {
            return Err(UniversalAmmError::InvalidProgramOwner {
                expected: *expected_program_id,
                actual: *owner,
            });
        }
        let pool = parse_pool_state_aligned(account_data)?;
        let (pool_authority, _) = derive_pool_authority(&key, expected_program_id);
        let (event_authority, _) = derive_event_authority(expected_program_id);

        let mint_0 = ParsedMintState {
            decimals: pool.mint_0_decimals,
            is_token_2022: (pool.token_program_flags & token_program_flags::TOKEN_0_IS_2022) != 0,
            has_active_or_updatable_hook: (pool.token_program_flags
                & token_program_flags::TOKEN_0_HAS_ACTIVE_HOOK)
                != 0,
            ..ParsedMintState::default()
        };
        let mint_1 = ParsedMintState {
            decimals: pool.mint_1_decimals,
            is_token_2022: (pool.token_program_flags & token_program_flags::TOKEN_1_IS_2022) != 0,
            has_active_or_updatable_hook: (pool.token_program_flags
                & token_program_flags::TOKEN_1_HAS_ACTIVE_HOOK)
                != 0,
            ..ParsedMintState::default()
        };

        Ok(Self {
            key,
            program_id: *expected_program_id,
            pool_authority,
            event_authority,
            pool,
            clock_ref,
            mint_0,
            mint_1,
            vault_0_solvent: false,
            vault_1_solvent: false,
            snapshot_ready: false,
            hook_0_extra_accounts: Vec::new(),
            hook_1_extra_accounts: Vec::new(),
            memo_destinations: HashMap::new(),
        })
    }

    #[inline]
    pub const fn label(&self) -> &'static str {
        DEX_LABEL
    }

    #[inline]
    pub const fn program_id(&self) -> RawKey {
        self.program_id
    }

    #[inline]
    pub const fn key(&self) -> RawKey {
        self.key
    }

    #[inline]
    pub const fn pool_state(&self) -> &PoolState {
        &self.pool
    }

    #[inline]
    pub const fn clock_ref(&self) -> &BridgeClockRef {
        &self.clock_ref
    }

    #[inline]
    pub const fn get_reserve_mints(&self) -> [RawKey; 2] {
        [self.pool.token_0_mint, self.pool.token_1_mint]
    }

    #[inline]
    pub const fn supports_exact_out(&self) -> bool {
        true
    }

    #[inline]
    pub const fn has_dynamic_accounts(&self) -> bool {
        (self.pool.token_program_flags & token_program_flags::ANY_ACTIVE_HOOK_MASK) != 0
            || self.mint_0.has_active_or_updatable_hook
            || self.mint_1.has_active_or_updatable_hook
    }

    /// Fixed swap account count (`13`), plus `1` conservative trailing `SPL_MEMO_PROGRAM_ID` slot
    /// when either pool mint is Token-2022, plus any resolved dynamic `TransferHook` accounts,
    /// avoiding `jupiter-amm-interface`'s default `32`-account penalty.
    #[inline]
    pub fn get_accounts_len(&self) -> usize {
        let memo_account = usize::from(self.mint_0.is_token_2022 || self.mint_1.is_token_2022);
        ACCOUNTS_LEN_SWAP_BASE
            + self.hook_0_extra_accounts.len()
            + self.hook_1_extra_accounts.len()
            + memo_account
    }

    /// Returns the exact account keys required by `update_from_accounts`:
    /// `[pool_state, token_0_vault, token_1_vault, token_0_mint, token_1_mint]`
    /// plus any `ExtraAccountMetaList` PDAs for active `TransferHook` mints.
    pub fn get_accounts_to_update(&self) -> Vec<RawKey> {
        let mut keys = Vec::with_capacity(7);
        keys.push(self.key);
        keys.push(self.pool.token_0_vault);
        keys.push(self.pool.token_1_vault);
        keys.push(self.pool.token_0_mint);
        keys.push(self.pool.token_1_mint);
        if let Some(hook_prog) = self.mint_0.hook_program_id {
            let (pda, _) = derive_extra_account_metas_pda(&self.pool.token_0_mint, &hook_prog);
            keys.push(pda);
        }
        if let Some(hook_prog) = self.mint_1.hook_program_id {
            let (pda, _) = derive_extra_account_metas_pda(&self.pool.token_1_mint, &hook_prog);
            keys.push(pda);
        }
        keys
    }

    /// Zero-network state refresh from an account-lookup closure.
    ///
    /// Performs `PoolState` deserialization, vault solvency checks (`raw_vault >= tracked`),
    /// mint TLV parsing (`TransferFeeConfig`, `Pausable`, UI multiplier mutual exclusion,
    /// `TransferHook`), and optional static `ExtraAccountMetaList` extraction.
    pub fn update_from_accounts<'a, F>(
        &mut self,
        mut get_account: F,
    ) -> Result<(), UniversalAmmError>
    where
        F: FnMut(&RawKey) -> Option<(&'a [u8], &'a RawKey)>,
    {
        // Fail closed on any partial or failed refresh so stale cached state can never be quoted.
        self.snapshot_ready = false;
        self.vault_0_solvent = false;
        self.vault_1_solvent = false;

        let (pool_data, pool_owner) =
            get_account(&self.key).ok_or(UniversalAmmError::MissingAccount(self.key))?;
        if pool_owner != &self.program_id {
            return Err(UniversalAmmError::InvalidProgramOwner {
                expected: self.program_id,
                actual: *pool_owner,
            });
        }
        let pool = parse_pool_state_aligned(pool_data)?;

        let (v0_data, v0_owner) = get_account(&pool.token_0_vault)
            .ok_or(UniversalAmmError::MissingAccount(pool.token_0_vault))?;
        let (v0_mint, raw_v0, _) = parse_token_account_fields(v0_data, v0_owner)?;
        if v0_mint != pool.token_0_mint {
            return Err(UniversalAmmError::InvalidTokenAccountData(
                "token_0_vault mint mismatch",
            ));
        }

        let (v1_data, v1_owner) = get_account(&pool.token_1_vault)
            .ok_or(UniversalAmmError::MissingAccount(pool.token_1_vault))?;
        let (v1_mint, raw_v1, _) = parse_token_account_fields(v1_data, v1_owner)?;
        if v1_mint != pool.token_1_mint {
            return Err(UniversalAmmError::InvalidTokenAccountData(
                "token_1_vault mint mismatch",
            ));
        }

        let (m0_data, m0_owner) = get_account(&pool.token_0_mint)
            .ok_or(UniversalAmmError::MissingAccount(pool.token_0_mint))?;
        if m0_owner != &pool.token_0_program {
            return Err(UniversalAmmError::InvalidMintData(
                "token_0_mint owner mismatch",
            ));
        }
        let mint_0 = parse_mint_state(m0_data, m0_owner)?;
        if mint_0.decimals != pool.mint_0_decimals {
            return Err(UniversalAmmError::InvalidMintData(
                "token_0_mint decimals mismatch",
            ));
        }

        let (m1_data, m1_owner) = get_account(&pool.token_1_mint)
            .ok_or(UniversalAmmError::MissingAccount(pool.token_1_mint))?;
        if m1_owner != &pool.token_1_program {
            return Err(UniversalAmmError::InvalidMintData(
                "token_1_mint owner mismatch",
            ));
        }
        let mint_1 = parse_mint_state(m1_data, m1_owner)?;
        if mint_1.decimals != pool.mint_1_decimals {
            return Err(UniversalAmmError::InvalidMintData(
                "token_1_mint decimals mismatch",
            ));
        }

        self.hook_0_extra_accounts = if let Some(hook_prog) = mint_0.hook_program_id {
            let (pda, _) = derive_extra_account_metas_pda(&pool.token_0_mint, &hook_prog);
            if let Some((extra_data, _)) = get_account(&pda) {
                parse_static_extra_account_metas(extra_data, &pda, &hook_prog)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        self.hook_1_extra_accounts = if let Some(hook_prog) = mint_1.hook_program_id {
            let (pda, _) = derive_extra_account_metas_pda(&pool.token_1_mint, &hook_prog);
            if let Some((extra_data, _)) = get_account(&pda) {
                parse_static_extra_account_metas(extra_data, &pda, &hook_prog)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        self.pool = pool;
        self.mint_0 = mint_0;
        self.mint_1 = mint_1;
        self.vault_0_solvent = raw_v0 >= pool.vault_0_amount;
        self.vault_1_solvent = raw_v1 >= pool.vault_1_amount;
        self.snapshot_ready = true;

        Ok(())
    }

    /// Inspects and caches whether a Token-2022 destination account enforces `MemoTransfer`
    /// (`require_incoming_transfer_memos != 0`) so `get_swap_and_account_metas` appends
    /// `SPL_MEMO_PROGRAM_ID` automatically with zero network I/O.
    pub fn register_destination_account(
        &mut self,
        account_key: RawKey,
        data: &[u8],
        owner: &RawKey,
    ) -> Result<bool, UniversalAmmError> {
        let (_, _, requires_memo) = parse_token_account_fields(data, owner)?;
        self.memo_destinations.insert(account_key, requires_memo);
        Ok(requires_memo)
    }

    /// Returns whether the pool is open and eligible for quoting/swapping at `ClockRef::unix_timestamp`.
    ///
    /// Enforces `PoolState.status` `(s & 0x0C) == 0` (`!DISABLE_SWAP && !EMERGENCY_WITHDRAW_ONLY`),
    /// `clock_ref.unix_timestamp >= pool.open_time`, vault solvency, unlocked reentrancy, and
    /// active non-paused mints.
    pub fn is_active(&self) -> bool {
        if !self.snapshot_ready {
            return false;
        }
        let status_ok = PoolStatus::from_raw(self.pool.status).is_ok_and(|s| s.can_swap());
        if !status_ok {
            return false;
        }
        if self.pool.reentrancy_lock != 0 {
            return false;
        }
        if self.clock_ref.current_unix_timestamp() < self.pool.open_time {
            return false;
        }
        if !self.vault_0_solvent || !self.vault_1_solvent {
            return false;
        }
        if self.mint_0.is_paused
            || self.mint_1.is_paused
            || self.mint_0.conflicting_ui_multipliers
            || self.mint_1.conflicting_ui_multipliers
            || self.mint_0.has_tier3_blocked_extension
            || self.mint_1.has_tier3_blocked_extension
        {
            return false;
        }
        if self.pool.lp_supply == 0 {
            return false;
        }
        self.effective_reserves()
            .is_ok_and(|(r0, r1)| r0 > 0 && r1 > 0)
    }

    /// Computes tracked effective reserves `(reserve_0, reserve_1)` using checked subtraction.
    pub fn effective_reserves(&self) -> Result<(u64, u64), UniversalAmmError> {
        let r0 = effective_reserves(
            self.pool.vault_0_amount,
            self.pool.protocol_fees_token_0,
            self.pool.fund_fees_token_0,
            self.pool.creator_fees_token_0,
        )?;
        let r1 = effective_reserves(
            self.pool.vault_1_amount,
            self.pool.protocol_fees_token_1,
            self.pool.fund_fees_token_1,
            self.pool.creator_fees_token_1,
        )?;
        Ok((r0, r1))
    }

    /// Returns the pool's `FeeConfig` matching `programs/universal-amm/src/state/mod.rs::pool_fee_config`.
    pub fn fee_config(&self) -> Result<FeeConfig, UniversalAmmError> {
        Ok(FeeConfig::with_protocol_split(
            u64::from(self.pool.trade_fee_rate),
            u64::from(self.pool.protocol_fee_rate),
            u64::from(self.pool.fund_fee_rate),
            u64::from(self.pool.creator_fee_rate),
        )?)
    }

    /// Executes a deterministic, zero-network quote matching `programs/universal-amm` to 1 base unit.
    pub fn quote(&self, params: &BridgeQuoteParams) -> Result<BridgeQuote, UniversalAmmError> {
        self.ensure_active_for_quote()?;
        if params.amount == 0 {
            return Err(UniversalAmmError::Protocol(
                amm_abi::ProtocolError::ZeroAmount,
            ));
        }

        let is_zero_to_one = if params.input_mint == self.pool.token_0_mint
            && params.output_mint == self.pool.token_1_mint
        {
            true
        } else if params.input_mint == self.pool.token_1_mint
            && params.output_mint == self.pool.token_0_mint
        {
            false
        } else {
            return Err(UniversalAmmError::UnsupportedMintPair);
        };

        let (r0, r1) = self.effective_reserves()?;
        let current_epoch = self.clock_ref.current_epoch();
        let tax_0 = self.mint_0.transfer_fee_for_epoch(current_epoch)?;
        let tax_1 = self.mint_1.transfer_fee_for_epoch(current_epoch)?;

        let (reserve_in, reserve_out, inbound_tax, outbound_tax) = if is_zero_to_one {
            (r0, r1, &tax_0, &tax_1)
        } else {
            (r1, r0, &tax_1, &tax_0)
        };

        let fee_cfg = self.fee_config()?;
        let total_fee_ppm = u64::from(self.pool.trade_fee_rate)
            .checked_add(u64::from(self.pool.creator_fee_rate))
            .ok_or(UniversalAmmError::Math(amm_math::MathError::Overflow))?;
        let _ = FEE_RATE_DENOMINATOR;

        match params.swap_mode {
            BridgeSwapMode::ExactIn => {
                let res = swap_base_input_with_transfer_fees(
                    params.amount,
                    reserve_in,
                    reserve_out,
                    &fee_cfg,
                    inbound_tax,
                    outbound_tax,
                )?;
                Ok(BridgeQuote {
                    in_amount: res.gross_amount_in,
                    out_amount: res.net_user_amount_out,
                    fee_amount: res.swap.total_fee,
                    fee_mint: params.input_mint,
                    amm_fee_ppm: total_fee_ppm,
                    inbound_transfer_fee: res.inbound_transfer_fee,
                    outbound_transfer_fee: res.outbound_transfer_fee,
                    trade_fee: res.swap.trade_fee,
                    protocol_fee: res.swap.protocol_fee,
                    fund_fee: res.swap.fund_fee,
                    creator_fee: res.swap.creator_fee,
                })
            }
            BridgeSwapMode::ExactOut => {
                let res = swap_base_output_with_transfer_fees(
                    params.amount,
                    reserve_in,
                    reserve_out,
                    &fee_cfg,
                    inbound_tax,
                    outbound_tax,
                )?;
                Ok(BridgeQuote {
                    in_amount: res.gross_user_amount_in,
                    out_amount: res.net_user_amount_out,
                    fee_amount: res.swap.total_fee,
                    fee_mint: params.input_mint,
                    amm_fee_ppm: total_fee_ppm,
                    inbound_transfer_fee: res.inbound_transfer_fee,
                    outbound_transfer_fee: res.outbound_transfer_fee,
                    trade_fee: res.swap.trade_fee,
                    protocol_fee: res.swap.protocol_fee,
                    fund_fee: res.swap.fund_fee,
                    creator_fee: res.swap.creator_fee,
                })
            }
        }
    }

    /// Builds exact `SwapBaseIn` (`0x03`) or `SwapBaseOut` (`0x04`) account metas and 24-byte
    /// wire instruction payload, including optional referral ATA, Tier-2 `TransferHook` slices,
    /// and trailing read-only `SPL_MEMO_PROGRAM_ID` for `MemoTransfer` destinations.
    pub fn get_swap_and_account_metas(
        &self,
        swap_params: &BridgeSwapParams,
    ) -> Result<BridgeSwapAndAccountMetas, UniversalAmmError> {
        if !self.snapshot_ready {
            return Err(UniversalAmmError::PoolInactive(
                "pool snapshot not yet updated or last refresh failed",
            ));
        }
        let is_zero_to_one = if swap_params.source_mint == self.pool.token_0_mint
            && swap_params.destination_mint == self.pool.token_1_mint
        {
            true
        } else if swap_params.source_mint == self.pool.token_1_mint
            && swap_params.destination_mint == self.pool.token_0_mint
        {
            false
        } else {
            return Err(UniversalAmmError::UnsupportedMintPair);
        };

        let (
            input_vault,
            output_vault,
            input_token_program,
            output_token_program,
            in_has_hook,
            out_has_hook,
            hook_in_accounts,
            hook_out_accounts,
        ) = if is_zero_to_one {
            (
                self.pool.token_0_vault,
                self.pool.token_1_vault,
                self.pool.token_0_program,
                self.pool.token_1_program,
                (self.pool.token_program_flags & token_program_flags::TOKEN_0_HAS_ACTIVE_HOOK) != 0
                    || self.mint_0.has_active_or_updatable_hook,
                (self.pool.token_program_flags & token_program_flags::TOKEN_1_HAS_ACTIVE_HOOK) != 0
                    || self.mint_1.has_active_or_updatable_hook,
                &self.hook_0_extra_accounts,
                &self.hook_1_extra_accounts,
            )
        } else {
            (
                self.pool.token_1_vault,
                self.pool.token_0_vault,
                self.pool.token_1_program,
                self.pool.token_0_program,
                (self.pool.token_program_flags & token_program_flags::TOKEN_1_HAS_ACTIVE_HOOK) != 0
                    || self.mint_1.has_active_or_updatable_hook,
                (self.pool.token_program_flags & token_program_flags::TOKEN_0_HAS_ACTIVE_HOOK) != 0
                    || self.mint_0.has_active_or_updatable_hook,
                &self.hook_1_extra_accounts,
                &self.hook_0_extra_accounts,
            )
        };

        let resolved_in_hook: Vec<BridgeAccountMeta> = if in_has_hook && hook_in_accounts.is_empty()
        {
            if swap_params.missing_dynamic_accounts_as_default {
                vec![BridgeAccountMeta::new_readonly(
                    swap_params.jupiter_program_id,
                    false,
                )]
            } else {
                return Err(UniversalAmmError::MissingDynamicHookAccounts(
                    swap_params.source_mint,
                ));
            }
        } else {
            hook_in_accounts.clone()
        };

        let resolved_out_hook: Vec<BridgeAccountMeta> =
            if out_has_hook && hook_out_accounts.is_empty() {
                if swap_params.missing_dynamic_accounts_as_default {
                    vec![BridgeAccountMeta::new_readonly(
                        swap_params.jupiter_program_id,
                        false,
                    )]
                } else {
                    return Err(UniversalAmmError::MissingDynamicHookAccounts(
                        swap_params.destination_mint,
                    ));
                }
            } else {
                hook_out_accounts.clone()
            };

        let has_nonzero_referral = swap_params
            .referrer_token_account
            .is_some_and(|k| k != ZERO_PUBKEY);
        let has_referral = u8::from(has_nonzero_referral);
        let hook_in_len = u8::try_from(resolved_in_hook.len())
            .map_err(|_| UniversalAmmError::Protocol(amm_abi::ProtocolError::MathOverflow))?;
        let hook_out_len = u8::try_from(resolved_out_hook.len())
            .map_err(|_| UniversalAmmError::Protocol(amm_abi::ProtocolError::MathOverflow))?;

        let mut account_metas = Vec::with_capacity(
            ACCOUNTS_LEN_SWAP_BASE
                + usize::from(has_referral)
                + resolved_in_hook.len()
                + resolved_out_hook.len()
                + 1,
        );

        // Fixed 13 accounts (`SPEC.md` §5.4 / `programs/universal-amm/src/instructions/swap.rs`):
        account_metas.push(BridgeAccountMeta::new_readonly(
            swap_params.token_transfer_authority,
            true,
        ));
        account_metas.push(BridgeAccountMeta::new_readonly(self.pool_authority, false));
        account_metas.push(BridgeAccountMeta::new(self.key, false));
        account_metas.push(BridgeAccountMeta::new(
            swap_params.source_token_account,
            false,
        ));
        account_metas.push(BridgeAccountMeta::new(
            swap_params.destination_token_account,
            false,
        ));
        account_metas.push(BridgeAccountMeta::new(input_vault, false));
        account_metas.push(BridgeAccountMeta::new(output_vault, false));
        account_metas.push(BridgeAccountMeta::new_readonly(input_token_program, false));
        account_metas.push(BridgeAccountMeta::new_readonly(output_token_program, false));
        account_metas.push(BridgeAccountMeta::new_readonly(
            swap_params.source_mint,
            false,
        ));
        account_metas.push(BridgeAccountMeta::new_readonly(
            swap_params.destination_mint,
            false,
        ));
        account_metas.push(BridgeAccountMeta::new_readonly(self.event_authority, false));
        account_metas.push(BridgeAccountMeta::new_readonly(self.program_id, false));

        if let Some(ref_ata) = swap_params.referrer_token_account {
            if ref_ata != ZERO_PUBKEY {
                account_metas.push(BridgeAccountMeta::new(ref_ata, false));
            }
        }

        let mut remaining_accounts_slices = Vec::new();
        if !resolved_in_hook.is_empty() {
            account_metas.extend(resolved_in_hook);
            remaining_accounts_slices.push(BridgeRemainingAccountsSlice {
                accounts_type: if is_zero_to_one {
                    BridgeAccountsType::TransferHookA
                } else {
                    BridgeAccountsType::TransferHookB
                },
                length: hook_in_len,
            });
        }
        if !resolved_out_hook.is_empty() {
            account_metas.extend(resolved_out_hook);
            remaining_accounts_slices.push(BridgeRemainingAccountsSlice {
                accounts_type: if is_zero_to_one {
                    BridgeAccountsType::TransferHookB
                } else {
                    BridgeAccountsType::TransferHookA
                },
                length: hook_out_len,
            });
        }

        let input_is_token_2022 = input_token_program == amm_abi::SPL_TOKEN_2022_PROGRAM_ID;
        let output_is_token_2022 = output_token_program == amm_abi::SPL_TOKEN_2022_PROGRAM_ID;

        // When `destination_requires_memo` is `None` (standard Jupiter path, unregistered
        // destination, or account mutated on-chain after registration), conservatively treat it
        // as `output_is_token_2022`. On-chain `swap.rs` allows trailing read-only
        // `SPL_MEMO_PROGRAM_ID` unconditionally and emits `spl_memo` CPI only when the account
        // actually requires incoming memos.
        let dest_memo = swap_params.destination_requires_memo.unwrap_or_else(|| {
            output_is_token_2022
                || self
                    .memo_destinations
                    .get(&swap_params.destination_token_account)
                    .copied()
                    .unwrap_or(false)
        });
        let ref_memo = if has_nonzero_referral {
            swap_params.referral_requires_memo.unwrap_or_else(|| {
                input_is_token_2022
                    || swap_params
                        .referrer_token_account
                        .and_then(|k| self.memo_destinations.get(&k).copied())
                        .unwrap_or(false)
            })
        } else {
            false
        };
        let memo_program_appended = dest_memo || ref_memo;
        if memo_program_appended {
            account_metas.push(BridgeAccountMeta::new_readonly(SPL_MEMO_PROGRAM_ID, false));
        }

        let effective_has_referral = has_referral;
        let instruction_data = match swap_params.swap_mode {
            BridgeSwapMode::ExactIn => SwapBaseInIx::new(
                swap_params.in_amount,
                swap_params.out_amount,
                effective_has_referral,
                hook_in_len,
                hook_out_len,
            )
            .encode(),
            BridgeSwapMode::ExactOut => SwapBaseOutIx::new(
                swap_params.in_amount,
                swap_params.out_amount,
                effective_has_referral,
                hook_in_len,
                hook_out_len,
            )
            .encode(),
        };

        Ok(BridgeSwapAndAccountMetas {
            swap_mode: swap_params.swap_mode,
            program_id: self.program_id,
            instruction_data,
            account_metas,
            remaining_accounts_slices,
            memo_program_appended,
        })
    }

    fn ensure_active_for_quote(&self) -> Result<(), UniversalAmmError> {
        if !self.snapshot_ready {
            return Err(UniversalAmmError::PoolInactive(
                "pool snapshot not yet updated or last refresh failed",
            ));
        }
        let status = PoolStatus::from_raw(self.pool.status)?;
        status.check_swap()?;
        if self.pool.reentrancy_lock != 0 {
            return Err(UniversalAmmError::PoolInactive("reentrancy lock active"));
        }
        if self.clock_ref.current_unix_timestamp() < self.pool.open_time {
            return Err(UniversalAmmError::PoolInactive(
                "current unix_timestamp precedes pool.open_time",
            ));
        }
        if !self.vault_0_solvent {
            return Err(UniversalAmmError::PoolInactive(
                "token_0_vault solvency check failed",
            ));
        }
        if !self.vault_1_solvent {
            return Err(UniversalAmmError::PoolInactive(
                "token_1_vault solvency check failed",
            ));
        }
        if self.mint_0.is_paused || self.mint_1.is_paused {
            return Err(UniversalAmmError::PoolInactive("mint currently paused"));
        }
        if self.mint_0.conflicting_ui_multipliers || self.mint_1.conflicting_ui_multipliers {
            return Err(UniversalAmmError::PoolInactive(
                "conflicting UI multiplier extensions on mint",
            ));
        }
        if self.mint_0.has_tier3_blocked_extension || self.mint_1.has_tier3_blocked_extension {
            return Err(UniversalAmmError::PoolInactive(
                "tier-3 blocked extension present on mint",
            ));
        }
        if self.pool.lp_supply == 0 {
            return Err(UniversalAmmError::PoolInactive("pool lp_supply is zero"));
        }
        Ok(())
    }
}

/// Parses `PoolState` zero-copy when 8-byte aligned, or via a heap-aligned copy otherwise.
fn parse_pool_state_aligned(data: &[u8]) -> Result<PoolState, UniversalAmmError> {
    if ((data.as_ptr() as usize) & 7) == 0 {
        return Ok(*PoolState::from_bytes(data)?);
    }
    if data.len() != POOL_STATE_SIZE && data.len() != EXTENDED_POOL_STATE_SIZE {
        return Err(amm_abi::AbiError::InvalidLength {
            expected: POOL_STATE_SIZE,
            actual: data.len(),
        }
        .into());
    }
    let aligned = data.to_vec();
    Ok(*PoolState::from_bytes(&aligned)?)
}
