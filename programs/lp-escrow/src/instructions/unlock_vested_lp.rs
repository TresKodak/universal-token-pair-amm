//! `UnlockVestedLp` (`0x09`) instruction handler (`SPEC.md` §5.10, `AR-M1-006`).

use amm_abi::{
    instructions::ACCOUNTS_LEN_UNLOCK_VESTED_LP, FeeCollectionMode, LockMode, LpEscrowState,
    LpLockEvent, PoolState, PoolStatus, ProtocolError, U128Le, UnlockVestedLpIx, LP_ESCROW_SEED,
    UNIVERSAL_AMM_PROGRAM_ID,
};
use amm_math::effective_reserves;
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    program_error::ProgramError,
    pubkey::create_program_address,
    sysvars::{clock::Clock, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{
        read_mint_info, read_token_account_amount, read_token_account_state, spl_transfer_checked,
        verify_token_program,
    },
    error::{map_abi_error, map_math_error, to_program_error},
    events::{emit_lp_lock_event, LP_ESCROW_EVENT_AUTHORITY_PDA},
    vesting::{compute_unlock_vested_lp, crystallize_both_tokens_fees, UnlockVestedParams},
};

/// Executes `UnlockVestedLp` (`0x09`): unconditional sovereign exit (`PoolStatus::check_unlock_vested_lp`),
/// enforces `AR-M1-006` dual-actor vesting math, transfers `claimable_lp`, and emits `LpLockEvent` (`action = 1`).
#[inline(never)]
pub fn process_unlock_vested_lp(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if accounts.len() < ACCOUNTS_LEN_UNLOCK_VESTED_LP {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    let ix = UnlockVestedLpIx::decode(data).map_err(map_abi_error)?;

    let vesting_beneficiary = &accounts[0];
    let pool_state = &accounts[1];
    let lp_escrow = &accounts[2];
    let escrow_lp_vault = &accounts[3];
    let beneficiary_lp_token = &accounts[4];
    let lp_mint = &accounts[5];
    let lp_token_program = &accounts[6];
    let event_authority = &accounts[7];
    let lp_escrow_program = &accounts[8];

    if !vesting_beneficiary.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !lp_escrow.is_writable()
        || !escrow_lp_vault.is_writable()
        || !beneficiary_lp_token.is_writable()
    {
        return Err(ProgramError::InvalidArgument);
    }
    verify_token_program(lp_token_program)?;
    if event_authority.key() != &LP_ESCROW_EVENT_AUTHORITY_PDA {
        return Err(to_program_error(ProtocolError::UnauthorizedEventEmission));
    }
    if lp_escrow_program.key() != &crate::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !lp_escrow.is_owned_by(&crate::ID) || !pool_state.is_owned_by(&UNIVERSAL_AMM_PROGRAM_ID) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }

    // Read LpEscrowState and enforce Permanent (`6070`) + beneficiary checks.
    let (
        fee_key_mint,
        lock_mode,
        escrow_bump,
        initial_locked_lp,
        current_locked_lp,
        unlocked_vested_lp,
        start_timestamp,
        cliff_timestamp,
        end_timestamp,
        locked_sqrt_k_principal,
        has_pending_layout,
        pending_0,
        pending_1,
        cp0,
        cp1,
    ) = {
        let escrow_data = lp_escrow.try_borrow_data()?;
        let escrow = LpEscrowState::from_bytes(&escrow_data).map_err(map_abi_error)?;
        if &escrow.pool_state != pool_state.key()
            || &escrow.escrow_lp_vault != escrow_lp_vault.key()
        {
            return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
        }
        let bump_seed = [escrow.bump];
        let derived = create_program_address(
            &[
                LP_ESCROW_SEED,
                pool_state.key(),
                &escrow.fee_key_mint,
                &bump_seed,
            ],
            &crate::ID,
        )?;
        if &derived != lp_escrow.key() {
            return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
        }
        if escrow.lock_mode == LockMode::Permanent as u8 {
            return Err(to_program_error(ProtocolError::LockIsPermanent));
        }
        if escrow.lock_mode != LockMode::CliffLinearVesting as u8 {
            return Err(to_program_error(ProtocolError::InvalidVestingSchedule));
        }
        if &escrow.vesting_beneficiary != vesting_beneficiary.key() {
            return Err(to_program_error(ProtocolError::UnauthorizedAuthority));
        }
        let has_pending_layout = escrow.has_both_tokens_pending_fees_layout();
        let (pending_0, pending_1) = escrow.pending_both_tokens_fees();
        (
            escrow.fee_key_mint,
            escrow.lock_mode,
            escrow.bump,
            escrow.initial_locked_lp,
            escrow.current_locked_lp,
            escrow.unlocked_vested_lp,
            escrow.start_timestamp,
            escrow.cliff_timestamp,
            escrow.end_timestamp,
            escrow.locked_sqrt_k_principal.to_u128(),
            has_pending_layout,
            pending_0,
            pending_1,
            escrow.fee_growth_checkpoint_0_x64.to_u128(),
            escrow.fee_growth_checkpoint_1_x64.to_u128(),
        )
    };

    // Read PoolState ([READ]) — unconditional sovereign exit check (`check_unlock_vested_lp`).
    let (pool_lp_decimals, is_compounding, lp_supply, r0, r1, fg0, fg1) = {
        let pool_data = pool_state.try_borrow_data()?;
        let pool = PoolState::from_bytes(&pool_data).map_err(map_abi_error)?;
        if pool.reentrancy_lock != 0 {
            return Err(to_program_error(ProtocolError::ReentrancyDetected));
        }
        PoolStatus::from_raw(pool.status)
            .map_err(to_program_error)?
            .check_unlock_vested_lp()
            .map_err(to_program_error)?;
        let is_compounding = match FeeCollectionMode::from_u8(pool.fee_collection_mode) {
            Some(FeeCollectionMode::Compounding) => true,
            Some(FeeCollectionMode::BothTokens) => false,
            Some(FeeCollectionMode::QuoteOnlyToken0 | FeeCollectionMode::QuoteOnlyToken1)
            | None => return Err(to_program_error(ProtocolError::InvalidFeeRateConfiguration)),
        };
        if is_compounding && has_pending_layout {
            return Err(to_program_error(ProtocolError::InvariantViolation));
        }
        if lp_mint.key() != &pool.lp_mint {
            return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
        }
        let r0 = effective_reserves(
            pool.vault_0_amount,
            pool.protocol_fees_token_0,
            pool.fund_fees_token_0,
            pool.creator_fees_token_0,
        )
        .map_err(map_math_error)?;
        let r1 = effective_reserves(
            pool.vault_1_amount,
            pool.protocol_fees_token_1,
            pool.fund_fees_token_1,
            pool.creator_fees_token_1,
        )
        .map_err(map_math_error)?;
        (
            pool.lp_decimals,
            is_compounding,
            pool.lp_supply,
            r0,
            r1,
            pool.fee_growth_global_0_x64.to_u128(),
            pool.fee_growth_global_1_x64.to_u128(),
        )
    };

    let lp_mint_info = read_mint_info(lp_mint, lp_token_program.key())?;
    if lp_mint_info.decimals != pool_lp_decimals {
        return Err(ProgramError::InvalidAccountData);
    }

    if !beneficiary_lp_token.is_owned_by(lp_token_program.key()) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    let ben_token_info =
        read_token_account_state(beneficiary_lp_token)?.ok_or(ProgramError::InvalidAccountData)?;
    if &ben_token_info.mint != lp_mint.key() || ben_token_info.is_frozen {
        return Err(ProgramError::InvalidAccountData);
    }

    let pre_vault_lp = read_token_account_amount(escrow_lp_vault)?;
    if pre_vault_lp < current_locked_lp {
        return Err(to_program_error(ProtocolError::VaultSolvencyViolation));
    }

    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let slot = clock.slot;

    let plan = compute_unlock_vested_lp(UnlockVestedParams {
        lock_mode,
        is_compounding,
        now,
        start_timestamp,
        cliff_timestamp,
        end_timestamp,
        initial_locked_lp,
        current_locked_lp,
        unlocked_vested_lp,
        locked_sqrt_k_principal,
        max_unlock_lp: ix.max_unlock_lp,
        reserve_0: r0,
        reserve_1: r1,
        lp_supply,
    })
    .map_err(to_program_error)?;

    let both_crystallized = if !is_compounding {
        Some(
            crystallize_both_tokens_fees(
                current_locked_lp,
                plan.new_current_locked_lp,
                pending_0,
                pending_1,
                cp0,
                cp1,
                fg0,
                fg1,
            )
            .map_err(to_program_error)?,
        )
    } else {
        None
    };

    // Update LpEscrowState and drop mutable borrow BEFORE TransferChecked & Self-CPI.
    {
        let mut escrow_data = lp_escrow.try_borrow_mut_data()?;
        let escrow = LpEscrowState::from_bytes_mut(&mut escrow_data).map_err(map_abi_error)?;
        escrow.current_locked_lp = plan.new_current_locked_lp;
        escrow.unlocked_vested_lp = plan.new_unlocked_vested_lp;
        if let Some((new_p0, new_p1, new_cp0, new_cp1)) = both_crystallized {
            escrow.set_pending_both_tokens_fees(new_p0, new_p1);
            escrow.fee_growth_checkpoint_0_x64 = U128Le::from_u128(new_cp0);
            escrow.fee_growth_checkpoint_1_x64 = U128Le::from_u128(new_cp1);
        } else {
            escrow.locked_sqrt_k_principal = U128Le::from_u128(plan.new_locked_sqrt_k_principal);
        }
    }

    let bump_seed = [escrow_bump];
    let seeds = [
        Seed::from(LP_ESCROW_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&fee_key_mint),
        Seed::from(&bump_seed),
    ];
    let escrow_signer = Signer::from(&seeds);

    spl_transfer_checked(
        lp_token_program,
        escrow_lp_vault,
        lp_mint,
        beneficiary_lp_token,
        lp_escrow,
        plan.claimable_lp,
        pool_lp_decimals,
        &[escrow_signer],
    )?;

    let post_vault_lp = read_token_account_amount(escrow_lp_vault)?;
    let unlocked_from_vault = pre_vault_lp
        .checked_sub(post_vault_lp)
        .ok_or(to_program_error(ProtocolError::InvariantViolation))?;
    if unlocked_from_vault != plan.claimable_lp {
        return Err(to_program_error(ProtocolError::InvariantViolation));
    }
    if post_vault_lp < plan.new_current_locked_lp {
        return Err(to_program_error(ProtocolError::VaultSolvencyViolation));
    }

    let event = LpLockEvent {
        pool_state: *pool_state.key(),
        lp_escrow: *lp_escrow.key(),
        fee_key_mint,
        actor: *vesting_beneficiary.key(),
        lp_amount_delta: plan.claimable_lp,
        remaining_locked_lp: plan.new_current_locked_lp,
        start_timestamp,
        cliff_timestamp,
        end_timestamp,
        timestamp: now,
        slot,
        action: 1,
        lock_mode,
        reserved: [0u8; 6],
    };
    emit_lp_lock_event(event_authority, lp_escrow_program, &event)
}
