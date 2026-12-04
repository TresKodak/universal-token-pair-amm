//! `ClaimLockedFee` (`0x08`) instruction handler (`SPEC.md` §5.9).

use core::mem::MaybeUninit;

use amm_abi::{
    instructions::ACCOUNTS_LEN_CLAIM_LOCKED_FEE, ClaimLockedFeeIx, FeeCollectionMode,
    LpEscrowState, PoolState, PoolStatus, ProtocolError, LP_ESCROW_SEED, SPL_MEMO_PROGRAM_ID,
    UNIVERSAL_AMM_PROGRAM_ID,
};
use amm_math::effective_reserves;
use pinocchio::{
    account_info::{AccountInfo, BorrowState},
    cpi::invoke_signed_unchecked,
    instruction::{Account, AccountMeta, Instruction, Seed, Signer},
    program_error::ProgramError,
    pubkey::create_program_address,
    ProgramResult,
};

/// 18 fixed accounts + up to 34 TransferHook extra accounts (fits cleanly in 4 KB SBF stack).
const MAX_CLAIM_ACCOUNTS: usize = 52;

use crate::{
    cpi::{read_token_account_amount, read_token_account_state},
    error::{map_abi_error, map_math_error, to_program_error},
    vesting::{compute_claimable_both_tokens_fees, compute_claimable_fee_shares},
};

/// Executes `ClaimLockedFee` (`0x08`): validates Fee Key NFT holder (`amount == 1`),
/// computes excess compounding LP fee shares above `locked_sqrt_k_principal`, updates
/// `LpEscrowState`, and CPIs `UNIVERSAL_AMM_PROGRAM_ID` (`0x08`) with `lp_escrow` PDA signer.
#[inline(never)]
pub fn process_claim_locked_fee(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if accounts.len() < ACCOUNTS_LEN_CLAIM_LOCKED_FEE {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    let ix = ClaimLockedFeeIx::decode(data).map_err(map_abi_error)?;
    let total_accounts = ACCOUNTS_LEN_CLAIM_LOCKED_FEE
        .checked_add(ix.hook_0_accounts_len as usize)
        .and_then(|v| v.checked_add(ix.hook_1_accounts_len as usize))
        .ok_or(to_program_error(ProtocolError::MathOverflow))?;

    if total_accounts > MAX_CLAIM_ACCOUNTS {
        return Err(to_program_error(
            ProtocolError::InvalidTransferHookAccountOrder,
        ));
    }
    if accounts.len() < total_accounts {
        return Err(to_program_error(
            ProtocolError::MissingTransferHookExtraAccounts,
        ));
    }
    let has_memo = usize::from(
        accounts.len() > total_accounts && accounts[total_accounts].key() == &SPL_MEMO_PROGRAM_ID,
    );
    let cpi_count = total_accounts
        .checked_add(has_memo)
        .ok_or(to_program_error(ProtocolError::MathOverflow))?;
    if cpi_count > MAX_CLAIM_ACCOUNTS {
        return Err(to_program_error(
            ProtocolError::InvalidTransferHookAccountOrder,
        ));
    }

    let fee_key_holder = &accounts[0];
    let fee_key_token_account = &accounts[1];
    let pool_state = &accounts[3];
    let lp_escrow = &accounts[4];
    let escrow_lp_vault = &accounts[5];
    let lp_mint = &accounts[6];
    let token_0_vault = &accounts[9];
    let token_1_vault = &accounts[10];
    let token_0_mint = &accounts[11];
    let token_1_mint = &accounts[12];
    let universal_amm_program = &accounts[17];

    if !fee_key_holder.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if universal_amm_program.key() != &UNIVERSAL_AMM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !lp_escrow.is_owned_by(&crate::ID) || !pool_state.is_owned_by(&UNIVERSAL_AMM_PROGRAM_ID) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }

    // Read LpEscrowState and verify PDA derivation & bindings.
    let (
        fee_key_mint,
        escrow_bump,
        current_locked_lp,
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
        let has_pending_layout = escrow.has_both_tokens_pending_fees_layout();
        let (pending_0, pending_1) = escrow.pending_both_tokens_fees();
        (
            escrow.fee_key_mint,
            escrow.bump,
            escrow.current_locked_lp,
            escrow.locked_sqrt_k_principal.to_u128(),
            has_pending_layout,
            pending_0,
            pending_1,
            escrow.fee_growth_checkpoint_0_x64.to_u128(),
            escrow.fee_growth_checkpoint_1_x64.to_u128(),
        )
    };

    // Verify caller holds the 1-of-1 Fee Key NFT (`amount == 1`).
    let nft_account_ok = match read_token_account_state(fee_key_token_account) {
        Ok(Some(info)) => {
            info.mint == fee_key_mint && &info.owner == fee_key_holder.key() && info.amount == 1
        }
        _ => false,
    };
    if !nft_account_ok {
        return Err(to_program_error(ProtocolError::InvalidFeeKeyNftHolder));
    }

    // Read PoolState and enforce mode-aware emergency gate (`SPEC.md` §5.9).
    let (mode, pre_v0, pre_v1, pre_lp_supply, r0, r1, fg0, fg1) = {
        let pool_data = pool_state.try_borrow_data()?;
        let pool = PoolState::from_bytes(&pool_data).map_err(map_abi_error)?;
        if pool.reentrancy_lock != 0 {
            return Err(to_program_error(ProtocolError::ReentrancyDetected));
        }
        let mode = FeeCollectionMode::from_u8(pool.fee_collection_mode)
            .ok_or(to_program_error(ProtocolError::InvalidFeeRateConfiguration))?;
        let status = PoolStatus::from_raw(pool.status).map_err(to_program_error)?;
        match mode {
            FeeCollectionMode::Compounding => {
                status.check_claim_locked_fee().map_err(to_program_error)?;
            }
            FeeCollectionMode::BothTokens => {
                status
                    .check_claim_locked_fee_with_mode(false)
                    .map_err(to_program_error)?;
            }
            FeeCollectionMode::QuoteOnlyToken0 | FeeCollectionMode::QuoteOnlyToken1 => {
                return Err(to_program_error(ProtocolError::InvalidFeeRateConfiguration));
            }
        }

        if lp_mint.key() != &pool.lp_mint
            || token_0_vault.key() != &pool.token_0_vault
            || token_1_vault.key() != &pool.token_1_vault
            || token_0_mint.key() != &pool.token_0_mint
            || token_1_mint.key() != &pool.token_1_mint
        {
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
            mode,
            pool.vault_0_amount,
            pool.vault_1_amount,
            pool.lp_supply,
            r0,
            r1,
            pool.fee_growth_global_0_x64,
            pool.fee_growth_global_1_x64,
        )
    };

    let pre_vault_lp = read_token_account_amount(escrow_lp_vault)?;
    if pre_vault_lp < current_locked_lp {
        return Err(to_program_error(ProtocolError::VaultSolvencyViolation));
    }

    match mode {
        FeeCollectionMode::Compounding => {
            if has_pending_layout {
                return Err(to_program_error(ProtocolError::InvariantViolation));
            }
            let plan = compute_claimable_fee_shares(
                locked_sqrt_k_principal,
                current_locked_lp,
                ix.max_lp_fee_shares,
                r0,
                r1,
                pre_lp_supply,
            )
            .map_err(to_program_error)?;

            // Update LpEscrowState and drop mutable borrow BEFORE invoking universal-amm CPI.
            {
                let mut escrow_data = lp_escrow.try_borrow_mut_data()?;
                let escrow =
                    LpEscrowState::from_bytes_mut(&mut escrow_data).map_err(map_abi_error)?;
                escrow.current_locked_lp = plan.new_current_locked_lp;
                escrow.claimed_fees_token_0 = escrow
                    .claimed_fees_token_0
                    .checked_add(plan.gross_0)
                    .ok_or(to_program_error(ProtocolError::MathOverflow))?;
                escrow.claimed_fees_token_1 = escrow
                    .claimed_fees_token_1
                    .checked_add(plan.gross_1)
                    .ok_or(to_program_error(ProtocolError::MathOverflow))?;
                escrow.fee_growth_checkpoint_0_x64 = fg0;
                escrow.fee_growth_checkpoint_1_x64 = fg1;
            }

            // Forward all 18 fixed accounts (+ hook remaining accounts + optional memo) to universal-amm 0x08
            // with `lp_escrow` (index 4) elevated to writable signer.
            invoke_universal_amm_claim_locked_fee(
                &accounts[..cpi_count],
                pool_state.key(),
                &fee_key_mint,
                escrow_bump,
                plan.lp_fee_shares,
                ix.hook_0_accounts_len,
                ix.hook_1_accounts_len,
            )?;

            let post_vault_lp = read_token_account_amount(escrow_lp_vault)?;
            let burned_vault_lp = pre_vault_lp
                .checked_sub(post_vault_lp)
                .ok_or(to_program_error(ProtocolError::InvariantViolation))?;
            if burned_vault_lp != plan.lp_fee_shares {
                return Err(to_program_error(ProtocolError::InvariantViolation));
            }
            if post_vault_lp < plan.new_current_locked_lp {
                return Err(to_program_error(ProtocolError::VaultSolvencyViolation));
            }
        }
        FeeCollectionMode::BothTokens => {
            let plan = compute_claimable_both_tokens_fees(
                current_locked_lp,
                pending_0,
                pending_1,
                cp0,
                cp1,
                fg0.to_u128(),
                fg1.to_u128(),
            )
            .map_err(to_program_error)?;

            // Do NOT overwrite checkpoints or pending balances before CPI: universal-amm reads pre-claim state.
            invoke_universal_amm_claim_locked_fee(
                &accounts[..cpi_count],
                pool_state.key(),
                &fee_key_mint,
                escrow_bump,
                0,
                ix.hook_0_accounts_len,
                ix.hook_1_accounts_len,
            )?;

            let post_vault_lp = read_token_account_amount(escrow_lp_vault)?;
            if post_vault_lp != pre_vault_lp {
                return Err(to_program_error(ProtocolError::InvariantViolation));
            }
            if post_vault_lp < current_locked_lp {
                return Err(to_program_error(ProtocolError::VaultSolvencyViolation));
            }

            let (post_v0, post_v1, post_lp_supply) = {
                let pool_data = pool_state.try_borrow_data()?;
                let post_pool = PoolState::from_bytes(&pool_data).map_err(map_abi_error)?;
                (
                    post_pool.vault_0_amount,
                    post_pool.vault_1_amount,
                    post_pool.lp_supply,
                )
            };
            let delta_v0 = pre_v0
                .checked_sub(post_v0)
                .ok_or(to_program_error(ProtocolError::InvariantViolation))?;
            let delta_v1 = pre_v1
                .checked_sub(post_v1)
                .ok_or(to_program_error(ProtocolError::InvariantViolation))?;
            if delta_v0 != plan.gross_0
                || delta_v1 != plan.gross_1
                || post_lp_supply != pre_lp_supply
            {
                return Err(to_program_error(ProtocolError::InvariantViolation));
            }

            {
                let mut escrow_data = lp_escrow.try_borrow_mut_data()?;
                let escrow =
                    LpEscrowState::from_bytes_mut(&mut escrow_data).map_err(map_abi_error)?;
                escrow.claimed_fees_token_0 = escrow
                    .claimed_fees_token_0
                    .checked_add(plan.gross_0)
                    .ok_or(to_program_error(ProtocolError::MathOverflow))?;
                escrow.claimed_fees_token_1 = escrow
                    .claimed_fees_token_1
                    .checked_add(plan.gross_1)
                    .ok_or(to_program_error(ProtocolError::MathOverflow))?;
                escrow.set_pending_both_tokens_fees(0, 0);
                escrow.fee_growth_checkpoint_0_x64 = fg0;
                escrow.fee_growth_checkpoint_1_x64 = fg1;
            }
        }
        FeeCollectionMode::QuoteOnlyToken0 | FeeCollectionMode::QuoteOnlyToken1 => {
            return Err(to_program_error(ProtocolError::InvalidFeeRateConfiguration));
        }
    }

    Ok(())
}

#[inline(never)]
fn invoke_universal_amm_claim_locked_fee(
    accounts: &[AccountInfo],
    pool_state_key: &[u8; 32],
    fee_key_mint: &[u8; 32],
    escrow_bump: u8,
    lp_fee_shares: u64,
    hook_0_accounts_len: u8,
    hook_1_accounts_len: u8,
) -> ProgramResult {
    let count = accounts.len();
    const UNINIT_META: MaybeUninit<AccountMeta> = MaybeUninit::uninit();
    let mut metas = [UNINIT_META; MAX_CLAIM_ACCOUNTS];

    let mut i = 0;
    while i < count {
        let acc = &accounts[i];
        let meta = if i == 4 {
            AccountMeta::writable_signer(acc.key())
        } else {
            AccountMeta::new(acc.key(), acc.is_writable(), acc.is_signer())
        };
        metas[i].write(meta);
        i += 1;
    }

    // SAFETY: indices `0..count` were initialized in the loop above.
    let cpi_metas =
        unsafe { core::slice::from_raw_parts(metas.as_ptr() as *const AccountMeta, count) };

    let cpi_data =
        ClaimLockedFeeIx::new(lp_fee_shares, hook_0_accounts_len, hook_1_accounts_len).encode();
    let ix = Instruction {
        program_id: &UNIVERSAL_AMM_PROGRAM_ID,
        accounts: cpi_metas,
        data: &cpi_data,
    };

    let bump_seed = [escrow_bump];
    let seeds = [
        Seed::from(LP_ESCROW_SEED),
        Seed::from(pool_state_key),
        Seed::from(fee_key_mint),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);

    invoke_signed_claim_accounts(&ix, accounts, &[signer])
}

#[inline(never)]
fn invoke_signed_claim_accounts(
    instruction: &Instruction,
    account_infos: &[AccountInfo],
    signers_seeds: &[Signer],
) -> ProgramResult {
    let count = account_infos.len();
    if instruction.accounts.len() < count || count > MAX_CLAIM_ACCOUNTS {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    const UNINIT_ACC: MaybeUninit<Account> = MaybeUninit::uninit();
    let mut cpi_accounts = [UNINIT_ACC; MAX_CLAIM_ACCOUNTS];

    let mut i = 0;
    while i < count {
        let account_info = &account_infos[i];
        let account_meta = &instruction.accounts[i];
        if account_info.key() != account_meta.pubkey {
            return Err(ProgramError::InvalidArgument);
        }
        let state = if account_meta.is_writable {
            BorrowState::Borrowed
        } else {
            BorrowState::MutablyBorrowed
        };
        if account_info.is_borrowed(state) {
            return Err(ProgramError::AccountBorrowFailed);
        }
        cpi_accounts[i].write(Account::from(account_info));
        i += 1;
    }

    // SAFETY: indices `0..count` were initialized and borrow-checked above.
    unsafe {
        invoke_signed_unchecked(
            instruction,
            core::slice::from_raw_parts(cpi_accounts.as_ptr() as *const Account, count),
            signers_seeds,
        );
    }
    Ok(())
}
