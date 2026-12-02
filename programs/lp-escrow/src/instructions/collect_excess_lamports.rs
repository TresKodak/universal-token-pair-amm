//! `CollectExcessLamports` (`0x0A`) Shape 0 handler for `LpEscrowState` (`SPEC.md` §5.11, §6).

use amm_abi::{
    instructions::ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS, AmmConfig, CollectExcessLamportsIx,
    ExcessLamportsAccountShape, ExcessLamportsSweptEvent, LpEscrowState, PoolState, PoolStatus,
    ProtocolError, UNIVERSAL_AMM_PROGRAM_ID,
};
use pinocchio::{
    account_info::AccountInfo,
    program_error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    ProgramResult,
};

use crate::{
    error::{map_abi_error, to_program_error},
    events::{emit_excess_lamports_swept_event, LP_ESCROW_EVENT_AUTHORITY_PDA},
};

/// Executes Shape 0 `CollectExcessLamports` (`0x0A`) on `LpEscrowState`, sweeping excess
/// lamports above dynamic `Rent::get()?.minimum_balance(256)` to `amm_config.fund_fee_recipient`.
#[inline(never)]
pub fn process_collect_excess_lamports(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if accounts.len() < ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    let ix = CollectExcessLamportsIx::decode(data).map_err(map_abi_error)?;
    if ix.account_shape != ExcessLamportsAccountShape::ProgramState as u8 {
        return Err(to_program_error(
            ProtocolError::InvalidInstructionDiscriminant,
        ));
    }

    let ops_authority = &accounts[0];
    let amm_config = &accounts[1];
    let recipient = &accounts[2];
    let pool_state = &accounts[3];
    let target_account = &accounts[5];
    let event_authority = &accounts[7];
    let lp_escrow_program = &accounts[8];

    if !ops_authority.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !recipient.is_writable() || !target_account.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if event_authority.key() != &LP_ESCROW_EVENT_AUTHORITY_PDA {
        return Err(to_program_error(ProtocolError::UnauthorizedEventEmission));
    }
    if lp_escrow_program.key() != &crate::ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    // Verify AmmConfig authority and recipient.
    if !amm_config.is_owned_by(&UNIVERSAL_AMM_PROGRAM_ID) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    {
        let cfg_data = amm_config.try_borrow_data()?;
        let cfg = AmmConfig::from_bytes(&cfg_data).map_err(map_abi_error)?;
        if &cfg.ops_authority != ops_authority.key() || &cfg.fund_fee_recipient != recipient.key() {
            return Err(to_program_error(ProtocolError::UnauthorizedAuthority));
        }
    }

    // Verify target_account is a valid LpEscrowState bound to pool_state.
    if !target_account.is_owned_by(&crate::ID) || !pool_state.is_owned_by(&UNIVERSAL_AMM_PROGRAM_ID)
    {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    {
        let target_data = target_account.try_borrow_data()?;
        let escrow = LpEscrowState::from_bytes(&target_data).map_err(map_abi_error)?;
        if &escrow.pool_state != pool_state.key() {
            return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
        }
    }
    {
        let pool_data = pool_state.try_borrow_data()?;
        let pool = PoolState::from_bytes(&pool_data).map_err(map_abi_error)?;
        if &pool.amm_config != amm_config.key() {
            return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
        }
        PoolStatus::from_raw(pool.status)
            .map_err(to_program_error)?
            .check_collect_excess_lamports()
            .map_err(to_program_error)?;
    }

    let min_rent = Rent::get()?.minimum_balance(LpEscrowState::LEN);
    let current_lamports = target_account.lamports();
    let excess = current_lamports
        .checked_sub(min_rent)
        .ok_or(to_program_error(
            ProtocolError::PostSweepRentInvariantFailed,
        ))?;

    if excess == 0 {
        return Ok(());
    }

    {
        let mut target_lamports = target_account.try_borrow_mut_lamports()?;
        *target_lamports = current_lamports
            .checked_sub(excess)
            .ok_or(to_program_error(
                ProtocolError::PostSweepRentInvariantFailed,
            ))?;
    }
    {
        let mut recipient_lamports = recipient.try_borrow_mut_lamports()?;
        *recipient_lamports = recipient_lamports
            .checked_add(excess)
            .ok_or(to_program_error(ProtocolError::MathOverflow))?;
    }

    if target_account.lamports() != min_rent {
        return Err(to_program_error(
            ProtocolError::PostSweepRentInvariantFailed,
        ));
    }

    let clock = Clock::get()?;
    let event = ExcessLamportsSweptEvent {
        target_account: *target_account.key(),
        pool_state: *pool_state.key(),
        recipient: *recipient.key(),
        lamports_swept: excess,
        post_rent_minimum: min_rent,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        account_shape: ExcessLamportsAccountShape::ProgramState as u8,
        reserved: [0u8; 7],
    };
    emit_excess_lamports_swept_event(event_authority, lp_escrow_program, &event)
}
