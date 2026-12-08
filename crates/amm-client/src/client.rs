use amm_math::{
    swap_base_input_with_transfer_fees, swap_base_output_with_transfer_fees, FeeConfig, MathError,
    QuotedSwapInputResult, QuotedSwapOutputResult, TransferFeeConfig, BPS_DENOMINATOR,
    FEE_RATE_DENOMINATOR,
};
use num_traits::FromPrimitive;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::cpi_guard::{
    source_requires_cpi_guard_delegate, wrap_with_cpi_guard_if_required, CpiGuardLeg,
};
use crate::generated::errors::UniversalAmmError;
use crate::generated::instructions::{
    ClaimLockedFee, ClaimLockedFeeInstructionArgs, CollectCreatorFeePermissionless,
    CollectCreatorFeePermissionlessInstructionArgs, CollectProtocolAndFundFees,
    CollectProtocolAndFundFeesInstructionArgs, Deposit, DepositInstructionArgs, Initialize,
    InitializeAmmConfig, InitializeAmmConfigInstructionArgs, InitializeInstructionArgs, LockLp,
    LockLpInstructionArgs, SwapBaseIn, SwapBaseInInstructionArgs, SwapBaseOut,
    SwapBaseOutInstructionArgs, UnlockVestedLp, UnlockVestedLpInstructionArgs, UpdatePoolStatus,
    UpdatePoolStatusInstructionArgs, Withdraw, WithdrawInstructionArgs, ZapIn,
    ZapInInstructionArgs, ZapOut, ZapOutInstructionArgs,
};
use crate::memo::{append_memo_program_if_required, TokenAccountStateInput};
use crate::pda::{
    derive_escrow_lp_vault_pda, derive_event_authority_pda, derive_lp_escrow_pda,
    derive_lp_mint_pda, derive_pool_authority_pda, derive_pool_vault_pda,
    ASSOCIATED_TOKEN_PROGRAM_ID, LP_ESCROW_ID, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID,
    UNIVERSAL_AMM_ID,
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CompoundedEffectiveFee {
    pub effective_fee_ppm: u64,
    pub effective_fee_bps: u32,
    pub effective_fee_ratio: f64,
    pub inbound_transfer_fee_bps: u16,
    pub amm_fee_ppm: u64,
    pub outbound_transfer_fee_bps: u16,
}

/// Computes total compounded swap cost combining Token-2022 inbound transfer tax, AMM pool fee,
/// and Token-2022 outbound transfer tax: `1 - (1 - t_in) * (1 - f_amm) * (1 - t_out)`.
pub fn compute_compounded_effective_fee(
    fee_config: FeeConfig,
    inbound_tax: TransferFeeConfig,
    outbound_tax: TransferFeeConfig,
) -> CompoundedEffectiveFee {
    let amm_fee_ppm = u128::from(fee_config.trade_fee_rate)
        + u128::from(fee_config.protocol_fee_rate)
        + u128::from(fee_config.fund_fee_rate)
        + u128::from(fee_config.creator_fee_rate);
    let keep_in = u128::from(BPS_DENOMINATOR) - u128::from(inbound_tax.transfer_fee_basis_points);
    let keep_amm = u128::from(FEE_RATE_DENOMINATOR) - amm_fee_ppm;
    let keep_out = u128::from(BPS_DENOMINATOR) - u128::from(outbound_tax.transfer_fee_basis_points);
    let full_scale = u128::from(BPS_DENOMINATOR)
        * u128::from(FEE_RATE_DENOMINATOR)
        * u128::from(BPS_DENOMINATOR);
    let keep_prod = keep_in * keep_amm * keep_out;
    let fee_prod = full_scale.saturating_sub(keep_prod);
    let effective_fee_ppm = fee_prod
        .saturating_mul(u128::from(FEE_RATE_DENOMINATOR))
        .div_ceil(full_scale) as u64;
    let effective_fee_ratio = (fee_prod as f64) / (full_scale as f64);
    let effective_fee_bps = (effective_fee_ratio * 10_000.0).round() as u32;
    CompoundedEffectiveFee {
        effective_fee_ppm,
        effective_fee_bps,
        effective_fee_ratio,
        inbound_transfer_fee_bps: inbound_tax.transfer_fee_basis_points,
        amm_fee_ppm: amm_fee_ppm as u64,
        outbound_transfer_fee_bps: outbound_tax.transfer_fee_basis_points,
    }
}

pub fn quote_swap_base_input(
    gross_amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
    fee_config: FeeConfig,
    inbound_tax: TransferFeeConfig,
    outbound_tax: TransferFeeConfig,
) -> Result<QuotedSwapInputResult, MathError> {
    swap_base_input_with_transfer_fees(
        gross_amount_in,
        reserve_in,
        reserve_out,
        &fee_config,
        &inbound_tax,
        &outbound_tax,
    )
}

pub fn quote_swap_base_output(
    desired_net_out: u64,
    reserve_in: u64,
    reserve_out: u64,
    fee_config: FeeConfig,
    inbound_tax: TransferFeeConfig,
    outbound_tax: TransferFeeConfig,
) -> Result<QuotedSwapOutputResult, MathError> {
    swap_base_output_with_transfer_fees(
        desired_net_out,
        reserve_in,
        reserve_out,
        &fee_config,
        &inbound_tax,
        &outbound_tax,
    )
}

pub fn decode_protocol_error_code(code: u32) -> Option<UniversalAmmError> {
    UniversalAmmError::from_u32(code)
}

#[derive(Clone, Debug)]
pub struct InitializeAmmConfigParams {
    pub authority: Address,
    pub amm_config: Address,
    pub protocol_fee_recipient: Address,
    pub fund_fee_recipient: Address,
    pub emergency_pause_authority: Address,
    pub governance_proof: Address,
    pub ops_authority: Address,
    pub disable_create_pool: u8,
    pub index: u16,
    pub trade_fee_rate: u32,
    pub protocol_fee_rate: u32,
    pub fund_fee_rate: u32,
    pub default_creator_fee_rate: u32,
    pub referral_carveout_rate: u32,
    pub curve_support_mask: u32,
    pub create_pool_fee_lamports: u64,
    pub program_id: Option<Address>,
}

pub fn build_initialize_amm_config_ix(params: &InitializeAmmConfigParams) -> Instruction {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (event_authority, _) = derive_event_authority_pda(&program);
    let mut ix = InitializeAmmConfig {
        authority: params.authority,
        amm_config: params.amm_config,
        protocol_fee_recipient: params.protocol_fee_recipient,
        fund_fee_recipient: params.fund_fee_recipient,
        emergency_pause_authority: params.emergency_pause_authority,
        system_program: SYSTEM_PROGRAM_ID,
        governance_proof: params.governance_proof,
        ops_authority: params.ops_authority,
        event_authority,
        program,
    }
    .instruction(InitializeAmmConfigInstructionArgs {
        disable_create_pool: params.disable_create_pool,
        index: params.index,
        trade_fee_rate: params.trade_fee_rate,
        protocol_fee_rate: params.protocol_fee_rate,
        fund_fee_rate: params.fund_fee_rate,
        default_creator_fee_rate: params.default_creator_fee_rate,
        referral_carveout_rate: params.referral_carveout_rate,
        curve_support_mask: params.curve_support_mask,
        padding: [0; 4],
        create_pool_fee_lamports: params.create_pool_fee_lamports,
    });
    ix.program_id = program;
    ix
}

#[derive(Clone, Debug)]
pub struct InitializePoolParams {
    pub creator: Address,
    pub amm_config: Address,
    pub pool_state: Address,
    pub pool_state_is_signer: bool,
    pub token0_mint: Address,
    pub token1_mint: Address,
    pub creator_token0: Address,
    pub creator_token1: Address,
    pub creator_lp_ata: Address,
    pub creator_lp_ata_is_signer: bool,
    pub token0_program: Address,
    pub token1_program: Address,
    pub curve_type: u8,
    pub addressing_mode: u8,
    pub fee_collection_mode: u8,
    pub enable_twap: bool,
    pub sandboxed_hook_opt_in: bool,
    pub pool_nonce: u16,
    pub creator_fee_rate: u32,
    pub init_amount0: u64,
    pub init_amount1: u64,
    pub open_time: i64,
    pub include_associated_token_program: bool,
    pub badge_or_registry_accounts: Vec<AccountMeta>,
    pub hook0_extra_accounts: Vec<AccountMeta>,
    pub hook1_extra_accounts: Vec<AccountMeta>,
    pub program_id: Option<Address>,
}

pub fn build_initialize_pool_ix(params: &InitializePoolParams) -> Instruction {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (lp_mint, _) = derive_lp_mint_pda(&params.pool_state, &program);
    let (token0_vault, _) =
        derive_pool_vault_pda(&params.pool_state, &params.token0_mint, &program);
    let (token1_vault, _) =
        derive_pool_vault_pda(&params.pool_state, &params.token1_mint, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);

    let mut remaining = Vec::new();
    if params.include_associated_token_program {
        remaining.push(AccountMeta::new_readonly(
            ASSOCIATED_TOKEN_PROGRAM_ID,
            false,
        ));
    }
    remaining.extend_from_slice(&params.badge_or_registry_accounts);
    remaining.extend_from_slice(&params.hook0_extra_accounts);
    remaining.extend_from_slice(&params.hook1_extra_accounts);

    let mut ix = Initialize {
        creator: params.creator,
        amm_config: params.amm_config,
        pool_authority,
        pool_state: (params.pool_state, params.pool_state_is_signer),
        token0_mint: params.token0_mint,
        token1_mint: params.token1_mint,
        lp_mint,
        creator_token0: params.creator_token0,
        creator_token1: params.creator_token1,
        creator_lp_ata: (params.creator_lp_ata, params.creator_lp_ata_is_signer),
        token0_vault,
        token1_vault,
        token0_program: params.token0_program,
        token1_program: params.token1_program,
        lp_token_program: SPL_TOKEN_PROGRAM_ID,
        system_program: SYSTEM_PROGRAM_ID,
        event_authority,
        program,
    }
    .instruction_with_remaining_accounts(
        InitializeInstructionArgs {
            curve_type: params.curve_type,
            addressing_mode: params.addressing_mode,
            fee_collection_mode: params.fee_collection_mode,
            enable_twap: u8::from(params.enable_twap),
            hook0_accounts_len: params.hook0_extra_accounts.len() as u8,
            hook1_accounts_len: params.hook1_extra_accounts.len() as u8,
            sandboxed_hook_opt_in: u8::from(params.sandboxed_hook_opt_in),
            pool_nonce: params.pool_nonce,
            padding: [0; 2],
            creator_fee_rate: params.creator_fee_rate,
            init_amount0: params.init_amount0,
            init_amount1: params.init_amount1,
            open_time: params.open_time,
        },
        &remaining,
    );
    ix.program_id = program;
    ix
}

#[derive(Clone, Debug)]
pub struct SwapBaseInParams<'a> {
    pub payer: Address,
    pub pool_state: Address,
    pub user_input_token: Address,
    pub user_output_token: Address,
    pub input_vault: Address,
    pub output_vault: Address,
    pub input_token_program: Address,
    pub output_token_program: Address,
    pub input_token_mint: Address,
    pub output_token_mint: Address,
    pub input_token_decimals: u8,
    pub amount_in: u64,
    pub minimum_amount_out: u64,
    pub referral_token_account: Option<Address>,
    pub hook_in_extra_accounts: Vec<AccountMeta>,
    pub hook_out_extra_accounts: Vec<AccountMeta>,
    pub user_input_token_state: Option<TokenAccountStateInput<'a>>,
    pub user_output_token_state: Option<TokenAccountStateInput<'a>>,
    pub referral_token_account_state: Option<TokenAccountStateInput<'a>>,
    pub cpi_guard_delegate: Option<Address>,
    pub program_id: Option<Address>,
}

pub fn build_swap_base_in_ixs(params: &SwapBaseInParams<'_>) -> Result<Vec<Instruction>, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);
    let has_referral = u8::from(params.referral_token_account.is_some());

    let build_single = |authority: Option<Address>| -> Result<Instruction, String> {
        let mut remaining = Vec::new();
        if let Some(ref_ata) = params.referral_token_account {
            remaining.push(AccountMeta::new(ref_ata, false));
        }
        remaining.extend_from_slice(&params.hook_in_extra_accounts);
        remaining.extend_from_slice(&params.hook_out_extra_accounts);

        let mut ix = SwapBaseIn {
            payer: authority.unwrap_or(params.payer),
            pool_authority,
            pool_state: params.pool_state,
            user_input_token: params.user_input_token,
            user_output_token: params.user_output_token,
            input_vault: params.input_vault,
            output_vault: params.output_vault,
            input_token_program: params.input_token_program,
            output_token_program: params.output_token_program,
            input_token_mint: params.input_token_mint,
            output_token_mint: params.output_token_mint,
            event_authority,
            program,
        }
        .instruction_with_remaining_accounts(
            SwapBaseInInstructionArgs {
                has_referral,
                hook_in_accounts_len: params.hook_in_extra_accounts.len() as u8,
                hook_out_accounts_len: params.hook_out_extra_accounts.len() as u8,
                padding: [0; 4],
                amount_in: params.amount_in,
                minimum_amount_out: params.minimum_amount_out,
            },
            &remaining,
        );
        ix.program_id = program;
        append_memo_program_if_required(
            &mut ix,
            &[
                params.user_output_token_state,
                params.referral_token_account_state,
            ],
        )?;
        Ok(ix)
    };

    if let (Some(in_state), Some(delegate)) =
        (params.user_input_token_state, params.cpi_guard_delegate)
    {
        wrap_with_cpi_guard_if_required(
            &[CpiGuardLeg {
                source_account: params.user_input_token,
                source_account_state: in_state,
                mint: params.input_token_mint,
                decimals: params.input_token_decimals,
                amount: params.amount_in,
                owner: params.payer,
            }],
            delegate,
            build_single,
        )
    } else {
        Ok(vec![build_single(None)?])
    }
}

#[derive(Clone, Debug)]
pub struct SwapBaseOutParams<'a> {
    pub payer: Address,
    pub pool_state: Address,
    pub user_input_token: Address,
    pub user_output_token: Address,
    pub input_vault: Address,
    pub output_vault: Address,
    pub input_token_program: Address,
    pub output_token_program: Address,
    pub input_token_mint: Address,
    pub output_token_mint: Address,
    pub input_token_decimals: u8,
    pub maximum_amount_in: u64,
    pub amount_out: u64,
    pub referral_token_account: Option<Address>,
    pub hook_in_extra_accounts: Vec<AccountMeta>,
    pub hook_out_extra_accounts: Vec<AccountMeta>,
    pub user_input_token_state: Option<TokenAccountStateInput<'a>>,
    pub user_output_token_state: Option<TokenAccountStateInput<'a>>,
    pub referral_token_account_state: Option<TokenAccountStateInput<'a>>,
    pub cpi_guard_delegate: Option<Address>,
    pub program_id: Option<Address>,
}

pub fn build_swap_base_out_ixs(params: &SwapBaseOutParams<'_>) -> Result<Vec<Instruction>, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);
    let has_referral = u8::from(params.referral_token_account.is_some());

    let build_single = |authority: Option<Address>| -> Result<Instruction, String> {
        let mut remaining = Vec::new();
        if let Some(ref_ata) = params.referral_token_account {
            remaining.push(AccountMeta::new(ref_ata, false));
        }
        remaining.extend_from_slice(&params.hook_in_extra_accounts);
        remaining.extend_from_slice(&params.hook_out_extra_accounts);

        let mut ix = SwapBaseOut {
            payer: authority.unwrap_or(params.payer),
            pool_authority,
            pool_state: params.pool_state,
            user_input_token: params.user_input_token,
            user_output_token: params.user_output_token,
            input_vault: params.input_vault,
            output_vault: params.output_vault,
            input_token_program: params.input_token_program,
            output_token_program: params.output_token_program,
            input_token_mint: params.input_token_mint,
            output_token_mint: params.output_token_mint,
            event_authority,
            program,
        }
        .instruction_with_remaining_accounts(
            SwapBaseOutInstructionArgs {
                has_referral,
                hook_in_accounts_len: params.hook_in_extra_accounts.len() as u8,
                hook_out_accounts_len: params.hook_out_extra_accounts.len() as u8,
                padding: [0; 4],
                maximum_amount_in: params.maximum_amount_in,
                amount_out: params.amount_out,
            },
            &remaining,
        );
        ix.program_id = program;
        append_memo_program_if_required(
            &mut ix,
            &[
                params.user_output_token_state,
                params.referral_token_account_state,
            ],
        )?;
        Ok(ix)
    };

    if let (Some(in_state), Some(delegate)) =
        (params.user_input_token_state, params.cpi_guard_delegate)
    {
        wrap_with_cpi_guard_if_required(
            &[CpiGuardLeg {
                source_account: params.user_input_token,
                source_account_state: in_state,
                mint: params.input_token_mint,
                decimals: params.input_token_decimals,
                amount: params.maximum_amount_in,
                owner: params.payer,
            }],
            delegate,
            build_single,
        )
    } else {
        Ok(vec![build_single(None)?])
    }
}

static EMPTY_SPL_TOKEN_ACCOUNT: [u8; 165] = [0u8; 165];

#[derive(Clone, Debug)]
pub struct DepositParams<'a> {
    pub depositor: Address,
    pub pool_state: Address,
    pub lp_mint: Address,
    pub user_token0: Address,
    pub user_token1: Address,
    pub user_lp_token: Address,
    pub token0_vault: Address,
    pub token1_vault: Address,
    pub token0_mint: Address,
    pub token1_mint: Address,
    pub token0_program: Address,
    pub token1_program: Address,
    pub mint0_decimals: u8,
    pub mint1_decimals: u8,
    pub lp_token_amount: u64,
    pub maximum_token0_amount: u64,
    pub maximum_token1_amount: u64,
    pub pool_open_time: Option<i64>,
    pub current_unix_timestamp: Option<i64>,
    pub hook0_extra_accounts: Vec<AccountMeta>,
    pub hook1_extra_accounts: Vec<AccountMeta>,
    pub user_token0_state: Option<TokenAccountStateInput<'a>>,
    pub user_token1_state: Option<TokenAccountStateInput<'a>>,
    pub cpi_guard_delegate: Option<Address>,
    pub program_id: Option<Address>,
}

pub fn build_deposit_ixs(params: &DepositParams<'_>) -> Result<Vec<Instruction>, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);

    let build_single = |authority: Option<Address>| -> Result<Instruction, String> {
        let mut remaining = Vec::with_capacity(
            params.hook0_extra_accounts.len() + params.hook1_extra_accounts.len(),
        );
        remaining.extend_from_slice(&params.hook0_extra_accounts);
        remaining.extend_from_slice(&params.hook1_extra_accounts);

        let mut ix = Deposit {
            depositor: authority.unwrap_or(params.depositor),
            pool_authority,
            pool_state: params.pool_state,
            lp_mint: params.lp_mint,
            user_token0: params.user_token0,
            user_token1: params.user_token1,
            user_lp_token: params.user_lp_token,
            token0_vault: params.token0_vault,
            token1_vault: params.token1_vault,
            token0_mint: params.token0_mint,
            token1_mint: params.token1_mint,
            token0_program: params.token0_program,
            token1_program: params.token1_program,
            lp_token_program: SPL_TOKEN_PROGRAM_ID,
            event_authority,
            program,
        }
        .instruction_with_remaining_accounts(
            DepositInstructionArgs {
                hook0_accounts_len: params.hook0_extra_accounts.len() as u8,
                hook1_accounts_len: params.hook1_extra_accounts.len() as u8,
                padding: [0; 5],
                lp_token_amount: params.lp_token_amount,
                maximum_token0_amount: params.maximum_token0_amount,
                maximum_token1_amount: params.maximum_token1_amount,
            },
            &remaining,
        );
        ix.program_id = program;
        Ok(ix)
    };

    if let Some(delegate) = params.cpi_guard_delegate {
        if params.user_token0_state.is_some() || params.user_token1_state.is_some() {
            let leg0_guarded = params
                .user_token0_state
                .map(source_requires_cpi_guard_delegate)
                .transpose()?
                .unwrap_or(false);
            let leg1_guarded = params
                .user_token1_state
                .map(source_requires_cpi_guard_delegate)
                .transpose()?
                .unwrap_or(false);

            if leg0_guarded || leg1_guarded {
                if let (Some(open_time), Some(now)) =
                    (params.pool_open_time, params.current_unix_timestamp)
                {
                    if delegate != params.depositor && now < open_time {
                        return Err(format!(
                            "PoolNotYetOpen (6007): pre-open deposit (current_unix_timestamp={now} < pool_open_time={open_time}) forbids non-creator delegate {delegate} != depositor {}",
                            params.depositor
                        ));
                    }
                }

                let state0 = params
                    .user_token0_state
                    .map(|s| TokenAccountStateInput {
                        data: s.data,
                        owner_program: &params.token0_program,
                    })
                    .unwrap_or(TokenAccountStateInput {
                        data: &EMPTY_SPL_TOKEN_ACCOUNT,
                        owner_program: &params.token0_program,
                    });
                let state1 = params
                    .user_token1_state
                    .map(|s| TokenAccountStateInput {
                        data: s.data,
                        owner_program: &params.token1_program,
                    })
                    .unwrap_or(TokenAccountStateInput {
                        data: &EMPTY_SPL_TOKEN_ACCOUNT,
                        owner_program: &params.token1_program,
                    });

                let legs = [
                    CpiGuardLeg {
                        source_account: params.user_token0,
                        source_account_state: state0,
                        mint: params.token0_mint,
                        decimals: params.mint0_decimals,
                        amount: params.maximum_token0_amount,
                        owner: params.depositor,
                    },
                    CpiGuardLeg {
                        source_account: params.user_token1,
                        source_account_state: state1,
                        mint: params.token1_mint,
                        decimals: params.mint1_decimals,
                        amount: params.maximum_token1_amount,
                        owner: params.depositor,
                    },
                ];
                return wrap_with_cpi_guard_if_required(&legs, delegate, build_single);
            }
        }
    }

    Ok(vec![build_single(None)?])
}

#[derive(Clone, Debug)]
pub struct WithdrawParams<'a> {
    pub withdrawer: Address,
    pub pool_state: Address,
    pub lp_mint: Address,
    pub user_token0: Address,
    pub user_token1: Address,
    pub user_lp_token: Address,
    pub token0_vault: Address,
    pub token1_vault: Address,
    pub token0_mint: Address,
    pub token1_mint: Address,
    pub token0_program: Address,
    pub token1_program: Address,
    pub lp_token_amount: u64,
    pub minimum_token0_amount: u64,
    pub minimum_token1_amount: u64,
    pub hook0_extra_accounts: Vec<AccountMeta>,
    pub hook1_extra_accounts: Vec<AccountMeta>,
    pub user_token0_state: Option<TokenAccountStateInput<'a>>,
    pub user_token1_state: Option<TokenAccountStateInput<'a>>,
    pub program_id: Option<Address>,
}

pub fn build_withdraw_ix(params: &WithdrawParams<'_>) -> Result<Instruction, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);

    let mut remaining =
        Vec::with_capacity(params.hook0_extra_accounts.len() + params.hook1_extra_accounts.len());
    remaining.extend_from_slice(&params.hook0_extra_accounts);
    remaining.extend_from_slice(&params.hook1_extra_accounts);

    let mut ix = Withdraw {
        withdrawer: params.withdrawer,
        pool_authority,
        pool_state: params.pool_state,
        lp_mint: params.lp_mint,
        user_token0: params.user_token0,
        user_token1: params.user_token1,
        user_lp_token: params.user_lp_token,
        token0_vault: params.token0_vault,
        token1_vault: params.token1_vault,
        token0_mint: params.token0_mint,
        token1_mint: params.token1_mint,
        token0_program: params.token0_program,
        token1_program: params.token1_program,
        lp_token_program: SPL_TOKEN_PROGRAM_ID,
        event_authority,
        program,
    }
    .instruction_with_remaining_accounts(
        WithdrawInstructionArgs {
            hook0_accounts_len: params.hook0_extra_accounts.len() as u8,
            hook1_accounts_len: params.hook1_extra_accounts.len() as u8,
            padding: [0; 5],
            lp_token_amount: params.lp_token_amount,
            minimum_token0_amount: params.minimum_token0_amount,
            minimum_token1_amount: params.minimum_token1_amount,
        },
        &remaining,
    );
    ix.program_id = program;
    append_memo_program_if_required(
        &mut ix,
        &[params.user_token0_state, params.user_token1_state],
    )?;
    Ok(ix)
}

#[derive(Clone, Debug)]
pub struct ZapInParams<'a> {
    pub user: Address,
    pub pool_state: Address,
    pub lp_mint: Address,
    pub user_token: Address,
    pub user_lp_token: Address,
    pub token0_vault: Address,
    pub token1_vault: Address,
    pub token_mint: Address,
    pub token_program: Address,
    pub token_decimals: u8,
    pub input_side: u8,
    pub amount_in: u64,
    pub minimum_lp_out: u64,
    pub user_token_state: Option<TokenAccountStateInput<'a>>,
    pub cpi_guard_delegate: Option<Address>,
    pub program_id: Option<Address>,
}

pub fn build_zap_in_ixs(params: &ZapInParams<'_>) -> Result<Vec<Instruction>, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);

    let build_single = |authority: Option<Address>| -> Result<Instruction, String> {
        let mut ix = ZapIn {
            user: authority.unwrap_or(params.user),
            pool_authority,
            pool_state: params.pool_state,
            lp_mint: params.lp_mint,
            user_token: params.user_token,
            user_lp_token: params.user_lp_token,
            token0_vault: params.token0_vault,
            token1_vault: params.token1_vault,
            token_mint: params.token_mint,
            token_program: params.token_program,
            lp_token_program: SPL_TOKEN_PROGRAM_ID,
            event_authority,
            program,
        }
        .instruction(ZapInInstructionArgs {
            input_side: params.input_side,
            padding: [0; 6],
            amount_in: params.amount_in,
            minimum_lp_out: params.minimum_lp_out,
        });
        ix.program_id = program;
        Ok(ix)
    };

    if let (Some(in_state), Some(delegate)) = (params.user_token_state, params.cpi_guard_delegate) {
        wrap_with_cpi_guard_if_required(
            &[CpiGuardLeg {
                source_account: params.user_token,
                source_account_state: in_state,
                mint: params.token_mint,
                decimals: params.token_decimals,
                amount: params.amount_in,
                owner: params.user,
            }],
            delegate,
            build_single,
        )
    } else {
        Ok(vec![build_single(None)?])
    }
}

#[derive(Clone, Debug)]
pub struct ZapOutParams<'a> {
    pub user: Address,
    pub pool_state: Address,
    pub lp_mint: Address,
    pub user_token: Address,
    pub user_lp_token: Address,
    pub token0_vault: Address,
    pub token1_vault: Address,
    pub token_mint: Address,
    pub token_program: Address,
    pub output_side: u8,
    pub lp_token_amount: u64,
    pub minimum_amount_out: u64,
    pub user_token_state: Option<TokenAccountStateInput<'a>>,
    pub program_id: Option<Address>,
}

pub fn build_zap_out_ix(params: &ZapOutParams<'_>) -> Result<Instruction, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);

    let mut ix = ZapOut {
        user: params.user,
        pool_authority,
        pool_state: params.pool_state,
        lp_mint: params.lp_mint,
        user_token: params.user_token,
        user_lp_token: params.user_lp_token,
        token0_vault: params.token0_vault,
        token1_vault: params.token1_vault,
        token_mint: params.token_mint,
        token_program: params.token_program,
        lp_token_program: SPL_TOKEN_PROGRAM_ID,
        event_authority,
        program,
    }
    .instruction(ZapOutInstructionArgs {
        output_side: params.output_side,
        padding: [0; 6],
        lp_token_amount: params.lp_token_amount,
        minimum_amount_out: params.minimum_amount_out,
    });
    ix.program_id = program;
    append_memo_program_if_required(&mut ix, &[params.user_token_state])?;
    Ok(ix)
}

#[derive(Clone, Debug)]
pub struct LockLpParams {
    pub locker: Address,
    pub pool_state: Address,
    pub fee_key_mint: Address,
    pub fee_key_token_account: Address,
    pub user_lp_token: Address,
    pub lp_mint: Address,
    pub nft_token_program: Option<Address>,
    pub lock_mode: u8,
    pub lp_amount: u64,
    pub cliff_timestamp: i64,
    pub end_timestamp: i64,
    pub vesting_beneficiary: Address,
    pub clmm_position: Option<Address>,
    pub escrow_program_id: Option<Address>,
}

pub fn build_lock_lp_ix(params: &LockLpParams) -> Instruction {
    let escrow_program = params.escrow_program_id.unwrap_or(LP_ESCROW_ID);
    let (lp_escrow, _) =
        derive_lp_escrow_pda(&params.pool_state, &params.fee_key_mint, &escrow_program);
    let (escrow_lp_vault, _) = derive_escrow_lp_vault_pda(&lp_escrow, &escrow_program);
    let (event_authority, _) = derive_event_authority_pda(&escrow_program);

    let remaining: Vec<AccountMeta> = params
        .clmm_position
        .map(|pos| vec![AccountMeta::new_readonly(pos, false)])
        .unwrap_or_default();

    let mut ix = LockLp {
        locker: params.locker,
        pool_state: params.pool_state,
        lp_escrow,
        fee_key_mint: params.fee_key_mint,
        fee_key_token_account: params.fee_key_token_account,
        user_lp_token: params.user_lp_token,
        escrow_lp_vault,
        lp_mint: params.lp_mint,
        lp_token_program: SPL_TOKEN_PROGRAM_ID,
        nft_token_program: params.nft_token_program.unwrap_or(SPL_TOKEN_PROGRAM_ID),
        system_program: SYSTEM_PROGRAM_ID,
        event_authority,
        program: escrow_program,
    }
    .instruction_with_remaining_accounts(
        LockLpInstructionArgs {
            lock_mode: params.lock_mode,
            padding: [0; 6],
            lp_amount: params.lp_amount,
            cliff_timestamp: params.cliff_timestamp,
            end_timestamp: params.end_timestamp,
            vesting_beneficiary: params.vesting_beneficiary,
        },
        &remaining,
    );
    ix.program_id = escrow_program;
    ix
}

#[derive(Clone, Debug)]
pub struct ClaimLockedFeeParams<'a> {
    pub fee_key_holder: Address,
    pub fee_key_token_account: Address,
    pub pool_state: Address,
    pub lp_escrow: Address,
    pub escrow_lp_vault: Address,
    pub lp_mint: Address,
    pub recipient_token0: Address,
    pub recipient_token1: Address,
    pub token0_vault: Address,
    pub token1_vault: Address,
    pub token0_mint: Address,
    pub token1_mint: Address,
    pub token0_program: Address,
    pub token1_program: Address,
    pub max_lp_fee_shares: u64,
    pub hook0_extra_accounts: Vec<AccountMeta>,
    pub hook1_extra_accounts: Vec<AccountMeta>,
    pub recipient_token0_state: Option<TokenAccountStateInput<'a>>,
    pub recipient_token1_state: Option<TokenAccountStateInput<'a>>,
    pub universal_amm_program_id: Option<Address>,
    pub escrow_program_id: Option<Address>,
}

pub fn build_claim_locked_fee_ix(params: &ClaimLockedFeeParams<'_>) -> Result<Instruction, String> {
    let amm_program = params.universal_amm_program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let escrow_program = params.escrow_program_id.unwrap_or(LP_ESCROW_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &amm_program);
    let (event_authority, _) = derive_event_authority_pda(&amm_program);

    let mut remaining =
        Vec::with_capacity(params.hook0_extra_accounts.len() + params.hook1_extra_accounts.len());
    remaining.extend_from_slice(&params.hook0_extra_accounts);
    remaining.extend_from_slice(&params.hook1_extra_accounts);

    let mut ix = ClaimLockedFee {
        fee_key_holder: params.fee_key_holder,
        fee_key_token_account: params.fee_key_token_account,
        pool_authority,
        pool_state: params.pool_state,
        lp_escrow: params.lp_escrow,
        escrow_lp_vault: params.escrow_lp_vault,
        lp_mint: params.lp_mint,
        recipient_token0: params.recipient_token0,
        recipient_token1: params.recipient_token1,
        token0_vault: params.token0_vault,
        token1_vault: params.token1_vault,
        token0_mint: params.token0_mint,
        token1_mint: params.token1_mint,
        token0_program: params.token0_program,
        token1_program: params.token1_program,
        lp_token_program: SPL_TOKEN_PROGRAM_ID,
        event_authority,
        universal_amm_program: amm_program,
    }
    .instruction_with_remaining_accounts(
        ClaimLockedFeeInstructionArgs {
            hook0_accounts_len: params.hook0_extra_accounts.len() as u8,
            hook1_accounts_len: params.hook1_extra_accounts.len() as u8,
            padding: [0; 5],
            max_lp_fee_shares: params.max_lp_fee_shares,
        },
        &remaining,
    );
    ix.program_id = escrow_program;
    append_memo_program_if_required(
        &mut ix,
        &[params.recipient_token0_state, params.recipient_token1_state],
    )?;
    Ok(ix)
}

#[derive(Clone, Debug)]
pub struct UnlockVestedLpParams {
    pub vesting_beneficiary: Address,
    pub pool_state: Address,
    pub lp_escrow: Address,
    pub escrow_lp_vault: Address,
    pub beneficiary_lp_token: Address,
    pub lp_mint: Address,
    pub max_unlock_lp: u64,
    pub escrow_program_id: Option<Address>,
}

pub fn build_unlock_vested_lp_ix(params: &UnlockVestedLpParams) -> Instruction {
    let escrow_program = params.escrow_program_id.unwrap_or(LP_ESCROW_ID);
    let (event_authority, _) = derive_event_authority_pda(&escrow_program);
    let mut ix = UnlockVestedLp {
        vesting_beneficiary: params.vesting_beneficiary,
        pool_state: params.pool_state,
        lp_escrow: params.lp_escrow,
        escrow_lp_vault: params.escrow_lp_vault,
        beneficiary_lp_token: params.beneficiary_lp_token,
        lp_mint: params.lp_mint,
        lp_token_program: SPL_TOKEN_PROGRAM_ID,
        event_authority,
        program: escrow_program,
    }
    .instruction(UnlockVestedLpInstructionArgs {
        padding: [0; 7],
        max_unlock_lp: params.max_unlock_lp,
    });
    ix.program_id = escrow_program;
    ix
}

pub fn build_update_pool_status_ix(
    authority: Address,
    amm_config: Address,
    pool_state: Address,
    new_status: u8,
    program_id: Option<Address>,
) -> Instruction {
    let program = program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (event_authority, _) = derive_event_authority_pda(&program);
    let mut ix = UpdatePoolStatus {
        authority,
        amm_config,
        pool_state,
        event_authority,
        program,
    }
    .instruction(UpdatePoolStatusInstructionArgs {
        new_status,
        padding: [0; 6],
    });
    ix.program_id = program;
    ix
}

#[derive(Clone, Debug)]
pub struct CollectProtocolAndFundFeesParams<'a> {
    pub ops_authority: Address,
    pub amm_config: Address,
    pub pool_state: Address,
    pub token0_vault: Address,
    pub token1_vault: Address,
    pub protocol_recipient_token0: Address,
    pub protocol_recipient_token1: Address,
    pub fund_recipient_token0: Address,
    pub fund_recipient_token1: Address,
    pub token0_mint: Address,
    pub token1_mint: Address,
    pub token0_program: Address,
    pub token1_program: Address,
    pub claim_target: u8,
    pub max_amount0: u64,
    pub max_amount1: u64,
    pub hook0_extra_accounts: Vec<AccountMeta>,
    pub hook1_extra_accounts: Vec<AccountMeta>,
    pub protocol_recipient_token0_state: Option<TokenAccountStateInput<'a>>,
    pub protocol_recipient_token1_state: Option<TokenAccountStateInput<'a>>,
    pub fund_recipient_token0_state: Option<TokenAccountStateInput<'a>>,
    pub fund_recipient_token1_state: Option<TokenAccountStateInput<'a>>,
    pub program_id: Option<Address>,
}

pub fn build_collect_protocol_and_fund_fees_ix(
    params: &CollectProtocolAndFundFeesParams<'_>,
) -> Result<Instruction, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);

    let mut remaining =
        Vec::with_capacity(params.hook0_extra_accounts.len() + params.hook1_extra_accounts.len());
    remaining.extend_from_slice(&params.hook0_extra_accounts);
    remaining.extend_from_slice(&params.hook1_extra_accounts);

    let mut ix = CollectProtocolAndFundFees {
        ops_authority: params.ops_authority,
        amm_config: params.amm_config,
        pool_authority,
        pool_state: params.pool_state,
        token0_vault: params.token0_vault,
        token1_vault: params.token1_vault,
        protocol_recipient_token0: params.protocol_recipient_token0,
        protocol_recipient_token1: params.protocol_recipient_token1,
        fund_recipient_token0: params.fund_recipient_token0,
        fund_recipient_token1: params.fund_recipient_token1,
        token0_mint: params.token0_mint,
        token1_mint: params.token1_mint,
        token0_program: params.token0_program,
        token1_program: params.token1_program,
        event_authority,
        program,
    }
    .instruction_with_remaining_accounts(
        CollectProtocolAndFundFeesInstructionArgs {
            claim_target: params.claim_target,
            hook0_accounts_len: params.hook0_extra_accounts.len() as u8,
            hook1_accounts_len: params.hook1_extra_accounts.len() as u8,
            padding: [0; 4],
            max_amount0: params.max_amount0,
            max_amount1: params.max_amount1,
        },
        &remaining,
    );
    ix.program_id = program;
    append_memo_program_if_required(
        &mut ix,
        &[
            params.protocol_recipient_token0_state,
            params.protocol_recipient_token1_state,
            params.fund_recipient_token0_state,
            params.fund_recipient_token1_state,
        ],
    )?;
    Ok(ix)
}

#[derive(Clone, Debug)]
pub struct CollectCreatorFeeParams<'a> {
    pub crank: Address,
    pub pool_state: Address,
    pub token0_vault: Address,
    pub token1_vault: Address,
    pub creator_token0: Address,
    pub creator_token1: Address,
    pub token0_mint: Address,
    pub token1_mint: Address,
    pub token0_program: Address,
    pub token1_program: Address,
    pub hook0_extra_accounts: Vec<AccountMeta>,
    pub hook1_extra_accounts: Vec<AccountMeta>,
    pub creator_token0_state: Option<TokenAccountStateInput<'a>>,
    pub creator_token1_state: Option<TokenAccountStateInput<'a>>,
    pub program_id: Option<Address>,
}

pub fn build_collect_creator_fee_permissionless_ix(
    params: &CollectCreatorFeeParams<'_>,
) -> Result<Instruction, String> {
    let program = params.program_id.unwrap_or(UNIVERSAL_AMM_ID);
    let (pool_authority, _) = derive_pool_authority_pda(&params.pool_state, &program);
    let (event_authority, _) = derive_event_authority_pda(&program);

    let mut remaining =
        Vec::with_capacity(params.hook0_extra_accounts.len() + params.hook1_extra_accounts.len());
    remaining.extend_from_slice(&params.hook0_extra_accounts);
    remaining.extend_from_slice(&params.hook1_extra_accounts);

    let mut ix = CollectCreatorFeePermissionless {
        crank: params.crank,
        pool_authority,
        pool_state: params.pool_state,
        token0_vault: params.token0_vault,
        token1_vault: params.token1_vault,
        creator_token0: params.creator_token0,
        creator_token1: params.creator_token1,
        token0_mint: params.token0_mint,
        token1_mint: params.token1_mint,
        token0_program: params.token0_program,
        token1_program: params.token1_program,
        event_authority,
        program,
    }
    .instruction_with_remaining_accounts(
        CollectCreatorFeePermissionlessInstructionArgs {
            hook0_accounts_len: params.hook0_extra_accounts.len() as u8,
            hook1_accounts_len: params.hook1_extra_accounts.len() as u8,
            padding: [0; 5],
        },
        &remaining,
    );
    ix.program_id = program;
    append_memo_program_if_required(
        &mut ix,
        &[params.creator_token0_state, params.creator_token1_state],
    )?;
    Ok(ix)
}
