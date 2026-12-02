//! Pinocchio `InstructionContext` entrypoint and instruction router (`0x00`..=`0x0F` + Self-CPI).

use core::mem::MaybeUninit;

use amm_abi::{
    decode_instruction, AmmInstruction, ProtocolError, IX_CLAIM_LOCKED_FEE,
    IX_CLEANUP_UNACTIVATED_POOL, IX_COLLECT_CREATOR_FEE_PERMISSIONLESS, IX_COLLECT_EXCESS_LAMPORTS,
    IX_COLLECT_PROTOCOL_AND_FUND_FEES, IX_DEPOSIT, IX_INITIALIZE, IX_INITIALIZE_AMM_CONFIG,
    IX_LOCK_LP, IX_SWAP_BASE_IN, IX_SWAP_BASE_OUT, IX_UNLOCK_VESTED_LP, IX_UPDATE_POOL_STATUS,
    IX_WITHDRAW, IX_ZAP_IN, IX_ZAP_OUT,
};
use pinocchio::{
    account_info::AccountInfo,
    entrypoint::{InstructionContext, MaybeAccount},
    program_error::ProgramError,
    ProgramResult,
};

use crate::{
    error::to_program_error,
    events::process_event_cpi,
    instructions::{admin, deposit, initialize, reclaim_rent, swap, withdraw, zap},
};

/// Maximum accounts parsed onto stack per invocation (supports 18 fixed + badges/hooks/extra accounts).
const MAX_ACCOUNTS: usize = 48;

#[inline]
fn collect_accounts(
    context: &mut InstructionContext,
    storage: &mut [MaybeUninit<AccountInfo>; MAX_ACCOUNTS],
) -> Result<usize, ProgramError> {
    let mut count = 0usize;
    while context.remaining() > 0 {
        if count >= MAX_ACCOUNTS {
            return Err(ProgramError::InvalidArgument);
        }
        let next = context.next_account()?;
        let info = match next {
            MaybeAccount::Account(acc) => acc,
            MaybeAccount::Duplicated(orig_idx) => {
                let idx = usize::from(orig_idx);
                if idx >= count {
                    return Err(ProgramError::InvalidAccountData);
                }
                // SAFETY: All indices `< count` were written in earlier iterations.
                unsafe { storage[idx].assume_init_ref().clone() }
            }
        };
        storage[count].write(info);
        count += 1;
    }
    Ok(count)
}

/// Pinocchio lazy entrypoint.
pub fn process_instruction(mut context: InstructionContext) -> ProgramResult {
    const UNINIT: MaybeUninit<AccountInfo> = MaybeUninit::uninit();
    let mut account_storage = [UNINIT; MAX_ACCOUNTS];
    let account_count = collect_accounts(&mut context, &mut account_storage)?;

    let program_id = context.program_id()?;
    if program_id != &crate::ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    let data = context.instruction_data()?;
    // SAFETY: First `account_count` slots were initialized by `collect_accounts`.
    let accounts: &[AccountInfo] = unsafe {
        core::slice::from_raw_parts(
            account_storage.as_ptr() as *const AccountInfo,
            account_count,
        )
    };

    dispatch(accounts, data)
}

/// Validates wire framing via `amm_abi::decode_instruction` and dispatches to `#[inline(never)]` handlers.
pub fn dispatch(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let parsed = decode_instruction(data).map_err(|e| to_program_error(e.to_protocol_error()))?;
    match parsed {
        AmmInstruction::SelfCpiEvent(_) => process_event_cpi(accounts, data),
        AmmInstruction::Initialize(_) => initialize::process(accounts, data),
        AmmInstruction::Deposit(_) => deposit::process(accounts, data),
        AmmInstruction::Withdraw(_) => withdraw::process(accounts, data),
        AmmInstruction::SwapBaseIn(_) => swap::process_swap_base_in(accounts, data),
        AmmInstruction::SwapBaseOut(_) => swap::process_swap_base_out(accounts, data),
        AmmInstruction::ZapIn(_) => zap::process_zap_in(accounts, data),
        AmmInstruction::ZapOut(_) => zap::process_zap_out(accounts, data),
        AmmInstruction::ClaimLockedFee(_) => withdraw::process_claim_locked_fee(accounts, data),
        AmmInstruction::CollectExcessLamports(_) => reclaim_rent::process(accounts, data),
        AmmInstruction::UpdatePoolStatus(_) => admin::process_update_pool_status(accounts, data),
        AmmInstruction::InitializeAmmConfig(_) => {
            admin::process_initialize_amm_config(accounts, data)
        }
        AmmInstruction::CollectProtocolAndFundFees(_) => {
            admin::process_collect_protocol_and_fund_fees(accounts, data)
        }
        AmmInstruction::CollectCreatorFeePermissionless(_) => {
            admin::process_collect_creator_fee_permissionless(accounts, data)
        }
        AmmInstruction::CleanupUnactivatedPool(_) => {
            admin::process_cleanup_unactivated_pool(accounts, data)
        }
        // `LockLp` (`0x07`) & `UnlockVestedLp` (`0x09`) execute on `programs/lp-escrow`.
        AmmInstruction::LockLp(_) | AmmInstruction::UnlockVestedLp(_) => Err(to_program_error(
            ProtocolError::InvalidInstructionDiscriminant,
        )),
    }
}

/// Reference table ensuring all Phase 1 opcodes `0x00..=0x0F` stay wired.
pub const PHASE_1_OPCODES: [u8; 16] = [
    IX_INITIALIZE,
    IX_DEPOSIT,
    IX_WITHDRAW,
    IX_SWAP_BASE_IN,
    IX_SWAP_BASE_OUT,
    IX_ZAP_IN,
    IX_ZAP_OUT,
    IX_LOCK_LP,
    IX_CLAIM_LOCKED_FEE,
    IX_UNLOCK_VESTED_LP,
    IX_COLLECT_EXCESS_LAMPORTS,
    IX_UPDATE_POOL_STATUS,
    IX_INITIALIZE_AMM_CONFIG,
    IX_COLLECT_PROTOCOL_AND_FUND_FEES,
    IX_COLLECT_CREATOR_FEE_PERMISSIONLESS,
    IX_CLEANUP_UNACTIVATED_POOL,
];
