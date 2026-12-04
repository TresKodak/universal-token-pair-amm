//! `0x02` `Withdraw` (`SPEC.md` §5.3) and `0x08` `ClaimLockedFee` pool-side CPI settlement (`SPEC.md` §5.9).

use amm_abi::{
    ClaimLockedFeeIx, FeeClaimEvent, FeeCollectionMode, LpEscrowState, PoolState, PoolStatus,
    ProtocolError, WithdrawEvent, WithdrawIx, LP_ESCROW_PROGRAM_ID, LP_ESCROW_SEED,
    POOL_AUTHORITY_SEED, SPL_TOKEN_PROGRAM_ID,
};
use amm_math::{mul_div_floor_u256, withdraw_liquidity_floor, Q64, U256};
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    pubkey::create_program_address,
    sysvars::{clock::Clock, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{
        find_memo_program, maybe_emit_transfer_memo, token_burn_checked, token_transfer_checked,
    },
    error::AmmResult,
    events::{emit_cpi_wire, verify_event_accounts},
    state::{pool_effective_reserves, read_token_amount, update_twap, verify_pool_authority},
};

/// `0x02` `Withdraw` (`SPEC.md` §5.3) — unconditionally allowed when `STATUS_EMERGENCY_WITHDRAW_ONLY` (`0x08`) is set.
#[inline(never)]
pub fn process(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    withdraw_inner(accounts, data).map_err(Into::into)
}

fn withdraw_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 16 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = WithdrawIx::decode(data)?;
    let hook_0_len = usize::from(ix.hook_0_accounts_len);
    let hook_1_len = usize::from(ix.hook_1_accounts_len);
    if accounts.len() < 16 + hook_0_len + hook_1_len {
        return Err(ProtocolError::MissingTransferHookExtraAccounts.into());
    }
    let extra_0 = &accounts[16..16 + hook_0_len];
    let extra_1 = &accounts[16 + hook_0_len..16 + hook_0_len + hook_1_len];
    let memo_opt = find_memo_program(&accounts[16 + hook_0_len + hook_1_len..]);

    let withdrawer = &accounts[0];
    let pool_authority = &accounts[1];
    let pool_state = &accounts[2];
    let lp_mint = &accounts[3];
    let user_token_0 = &accounts[4];
    let user_token_1 = &accounts[5];
    let user_lp_token = &accounts[6];
    let token_0_vault = &accounts[7];
    let token_1_vault = &accounts[8];
    let token_0_mint = &accounts[9];
    let token_1_mint = &accounts[10];
    let token_0_program = &accounts[11];
    let token_1_program = &accounts[12];
    let lp_token_program = &accounts[13];
    let event_authority = &accounts[14];
    let universal_amm_program = &accounts[15];

    if !withdrawer.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;
    if !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    if lp_token_program.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(ProtocolError::InvalidTokenProgram.into());
    }

    let (
        authority_bump,
        mint_0_decimals,
        mint_1_decimals,
        lp_decimals,
        gross_0,
        gross_1,
        new_lp_supply,
    ) = {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        if pool.reentrancy_lock != 0 {
            return Err(ProtocolError::ReentrancyDetected.into());
        }
        // Sovereign exit gate: always allowed under STATUS_EMERGENCY_WITHDRAW_ONLY (0x08).
        PoolStatus::from_raw(pool.status)?.check_withdraw()?;
        verify_pool_authority(pool_authority, pool_state.key(), pool.authority_bump)?;

        if lp_mint.key() != &pool.lp_mint
            || token_0_vault.key() != &pool.token_0_vault
            || token_1_vault.key() != &pool.token_1_vault
            || token_0_mint.key() != &pool.token_0_mint
            || token_1_mint.key() != &pool.token_1_mint
            || token_0_program.key() != &pool.token_0_program
            || token_1_program.key() != &pool.token_1_program
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        if user_token_0.key() == token_0_vault.key() || user_token_1.key() == token_1_vault.key() {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }

        let raw_v0 = read_token_amount(token_0_vault)?;
        let raw_v1 = read_token_amount(token_1_vault)?;
        if raw_v0 < pool.vault_0_amount || raw_v1 < pool.vault_1_amount {
            return Err(ProtocolError::VaultSolvencyViolation.into());
        }

        let (r0, r1) = pool_effective_reserves(pool)?;
        let w = withdraw_liquidity_floor(ix.lp_token_amount, r0, r1, pool.lp_supply)?;

        pool.lp_supply = w.new_lp_supply;
        pool.vault_0_amount = pool
            .vault_0_amount
            .checked_sub(w.token_0_amount)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.vault_1_amount = pool
            .vault_1_amount
            .checked_sub(w.token_1_amount)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.reentrancy_lock = 1;

        (
            pool.authority_bump,
            pool.mint_0_decimals,
            pool.mint_1_decimals,
            pool.lp_decimals,
            w.token_0_amount,
            w.token_1_amount,
            w.new_lp_supply,
        )
    };

    let pre_user_0 = read_token_amount(user_token_0)?;
    let pre_user_1 = read_token_amount(user_token_1)?;

    token_burn_checked(
        lp_token_program,
        user_lp_token,
        lp_mint,
        withdrawer,
        ix.lp_token_amount,
        lp_decimals,
        &[],
    )?;

    let auth_bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&auth_bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    if gross_0 > 0 {
        maybe_emit_transfer_memo(token_0_program, user_token_0, memo_opt)?;
        token_transfer_checked(
            token_0_program,
            token_0_vault,
            token_0_mint,
            user_token_0,
            pool_authority,
            gross_0,
            mint_0_decimals,
            core::slice::from_ref(&auth_signer),
            extra_0,
        )?;
    }
    if gross_1 > 0 {
        maybe_emit_transfer_memo(token_1_program, user_token_1, memo_opt)?;
        token_transfer_checked(
            token_1_program,
            token_1_vault,
            token_1_mint,
            user_token_1,
            pool_authority,
            gross_1,
            mint_1_decimals,
            &[auth_signer],
            extra_1,
        )?;
    }

    let post_user_0 = read_token_amount(user_token_0)?;
    let post_user_1 = read_token_amount(user_token_1)?;
    let net_0 = post_user_0
        .checked_sub(pre_user_0)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let net_1 = post_user_1
        .checked_sub(pre_user_1)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    if net_0 < ix.minimum_token_0_amount || net_1 < ix.minimum_token_1_amount {
        return Err(ProtocolError::SlippageExceeded.into());
    }

    let clock = Clock::get()?;
    let (post_reserve_0, post_reserve_1) = {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let (pool, twap_opt) = PoolState::from_bytes_with_twap_mut(&mut pool_data)?;
        pool.reentrancy_lock = 0;
        pool.last_update_slot = clock.slot;
        let (nr0, nr1) = pool_effective_reserves(pool)?;
        if let Some(twap) = twap_opt {
            update_twap(twap, nr0, nr1, clock.unix_timestamp, clock.slot)?;
        }
        (nr0, nr1)
    };

    let transfer_fee_0 = gross_0
        .checked_sub(net_0)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let transfer_fee_1 = gross_1
        .checked_sub(net_1)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    let ev = WithdrawEvent {
        pool_state: *pool_state.key(),
        withdrawer: *withdrawer.key(),
        lp_tokens_burned: ix.lp_token_amount,
        gross_amount_0_out: gross_0,
        gross_amount_1_out: gross_1,
        net_amount_0_received: net_0,
        net_amount_1_received: net_1,
        post_reserve_0,
        post_reserve_1,
        post_lp_supply: new_lp_supply,
        transfer_fee_0,
        transfer_fee_1,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())?;

    Ok(())
}

/// `0x08` `ClaimLockedFee` pool-side CPI settlement (`SPEC.md` §5.9, `AR-M1-003`).
#[inline(never)]
pub fn process_claim_locked_fee(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    claim_locked_fee_inner(accounts, data).map_err(Into::into)
}

fn claim_locked_fee_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 18 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = ClaimLockedFeeIx::decode(data)?;
    let hook_0_len = usize::from(ix.hook_0_accounts_len);
    let hook_1_len = usize::from(ix.hook_1_accounts_len);
    if accounts.len() < 18 + hook_0_len + hook_1_len {
        return Err(ProtocolError::MissingTransferHookExtraAccounts.into());
    }
    let extra_0 = &accounts[18..18 + hook_0_len];
    let extra_1 = &accounts[18 + hook_0_len..18 + hook_0_len + hook_1_len];
    let memo_opt = find_memo_program(&accounts[18 + hook_0_len + hook_1_len..]);

    let fee_key_holder = &accounts[0];
    let _fee_key_token_account = &accounts[1];
    let pool_authority = &accounts[2];
    let pool_state = &accounts[3];
    let lp_escrow = &accounts[4];
    let escrow_lp_vault = &accounts[5];
    let lp_mint = &accounts[6];
    let recipient_token_0 = &accounts[7];
    let recipient_token_1 = &accounts[8];
    let token_0_vault = &accounts[9];
    let token_1_vault = &accounts[10];
    let token_0_mint = &accounts[11];
    let token_1_mint = &accounts[12];
    let token_0_program = &accounts[13];
    let token_1_program = &accounts[14];
    let lp_token_program = &accounts[15];
    let event_authority = &accounts[16];
    let universal_amm_program = &accounts[17];

    // Pool-side CPI requires `lp_escrow` (Account 4) to sign via `invoke_signed` from `lp-escrow`.
    if !lp_escrow.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    if !lp_escrow.is_owned_by(&LP_ESCROW_PROGRAM_ID) || !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    if lp_token_program.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(ProtocolError::InvalidTokenProgram.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;

    // Verify `lp_escrow` PDA `[b"lp_escrow", pool_state, fee_key_mint]` under `LP_ESCROW_PROGRAM_ID`.
    let (
        fee_key_mint,
        escrow_locked_lp,
        escrow_has_pending_layout,
        escrow_pending_0,
        escrow_pending_1,
        escrow_cp0,
        escrow_cp1,
    ) = {
        let escrow_data = lp_escrow.try_borrow_data()?;
        let escrow = LpEscrowState::from_bytes(&escrow_data)?;
        if &escrow.pool_state != pool_state.key()
            || &escrow.escrow_lp_vault != escrow_lp_vault.key()
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        let bump_seed = [escrow.bump];
        let expected_escrow = create_program_address(
            &[
                LP_ESCROW_SEED,
                pool_state.key(),
                &escrow.fee_key_mint,
                &bump_seed,
            ],
            &LP_ESCROW_PROGRAM_ID,
        )
        .map_err(|_| ProtocolError::InvalidPdaDerivation)?;
        if lp_escrow.key() != &expected_escrow {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        let has_pending_layout = escrow.has_both_tokens_pending_fees_layout();
        let (pending_0, pending_1) = escrow.pending_both_tokens_fees();
        (
            escrow.fee_key_mint,
            escrow.current_locked_lp,
            has_pending_layout,
            pending_0,
            pending_1,
            escrow.fee_growth_checkpoint_0_x64.to_u128(),
            escrow.fee_growth_checkpoint_1_x64.to_u128(),
        )
    };

    let (
        is_compounding,
        authority_bump,
        mint_0_decimals,
        mint_1_decimals,
        lp_decimals,
        gross_0,
        gross_1,
    ) = {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        if pool.reentrancy_lock != 0 {
            return Err(ProtocolError::ReentrancyDetected.into());
        }
        verify_pool_authority(pool_authority, pool_state.key(), pool.authority_bump)?;

        if lp_mint.key() != &pool.lp_mint
            || token_0_vault.key() != &pool.token_0_vault
            || token_1_vault.key() != &pool.token_1_vault
            || token_0_mint.key() != &pool.token_0_mint
            || token_1_mint.key() != &pool.token_1_mint
            || token_0_program.key() != &pool.token_0_program
            || token_1_program.key() != &pool.token_1_program
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }

        let raw_v0 = read_token_amount(token_0_vault)?;
        let raw_v1 = read_token_amount(token_1_vault)?;
        if raw_v0 < pool.vault_0_amount || raw_v1 < pool.vault_1_amount {
            return Err(ProtocolError::VaultSolvencyViolation.into());
        }

        let status = PoolStatus::from_raw(pool.status)?;
        let mode = FeeCollectionMode::from_u8(pool.fee_collection_mode)
            .ok_or(ProtocolError::InvalidFeeRateConfiguration)?;

        let (is_compounding, gross_0, gross_1) = match mode {
            FeeCollectionMode::Compounding => {
                if escrow_has_pending_layout {
                    return Err(ProtocolError::InvariantViolation.into());
                }
                if ix.max_lp_fee_shares == 0 {
                    return Err(ProtocolError::ZeroClaimableLockedFees.into());
                }
                // `AR-M1-003`: allowed on `0x02` (DISABLE_WITHDRAW), blocked `6016` on `0x08` (EMERGENCY_WITHDRAW_ONLY).
                status.check_claim_locked_fee()?;

                let (r0, r1) = pool_effective_reserves(pool)?;
                let w = withdraw_liquidity_floor(ix.max_lp_fee_shares, r0, r1, pool.lp_supply)?;

                pool.lp_supply = pool
                    .lp_supply
                    .checked_sub(ix.max_lp_fee_shares)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                pool.vault_0_amount = pool
                    .vault_0_amount
                    .checked_sub(w.token_0_amount)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                pool.vault_1_amount = pool
                    .vault_1_amount
                    .checked_sub(w.token_1_amount)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                (true, w.token_0_amount, w.token_1_amount)
            }
            FeeCollectionMode::BothTokens => {
                if ix.max_lp_fee_shares != 0 {
                    return Err(ProtocolError::InvalidInstructionDiscriminant.into());
                }
                status.check_claim_locked_fee_with_mode(false)?;

                let delta_0 = pool
                    .fee_growth_global_0_x64
                    .to_u128()
                    .checked_sub(escrow_cp0)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                let delta_1 = pool
                    .fee_growth_global_1_x64
                    .to_u128()
                    .checked_sub(escrow_cp1)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;

                let (live_0, live_1) = if escrow_locked_lp > 0 {
                    let locked_u256 = U256::from_u64(escrow_locked_lp);
                    let q64_u256 = U256::from_u128(Q64);
                    let l0 = mul_div_floor_u256(U256::from_u128(delta_0), locked_u256, q64_u256)?
                        .as_u64()?;
                    let l1 = mul_div_floor_u256(U256::from_u128(delta_1), locked_u256, q64_u256)?
                        .as_u64()?;
                    (l0, l1)
                } else {
                    (0, 0)
                };

                let gross_0 = escrow_pending_0
                    .checked_add(live_0)
                    .ok_or(ProtocolError::MathOverflow)?;
                let gross_1 = escrow_pending_1
                    .checked_add(live_1)
                    .ok_or(ProtocolError::MathOverflow)?;

                if gross_0 == 0 && gross_1 == 0 {
                    return Err(ProtocolError::ZeroClaimableLockedFees.into());
                }

                pool.vault_0_amount = pool
                    .vault_0_amount
                    .checked_sub(gross_0)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                pool.vault_1_amount = pool
                    .vault_1_amount
                    .checked_sub(gross_1)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                let (nr0, nr1) = pool_effective_reserves(pool)?;
                if nr0 == 0 || nr1 == 0 {
                    return Err(ProtocolError::InsufficientReserves.into());
                }
                (false, gross_0, gross_1)
            }
            FeeCollectionMode::QuoteOnlyToken0 | FeeCollectionMode::QuoteOnlyToken1 => {
                return Err(ProtocolError::InvalidFeeRateConfiguration.into());
            }
        };

        pool.reentrancy_lock = 1;

        (
            is_compounding,
            pool.authority_bump,
            pool.mint_0_decimals,
            pool.mint_1_decimals,
            pool.lp_decimals,
            gross_0,
            gross_1,
        )
    };

    if is_compounding {
        // Burn excess LP fee shares from `escrow_lp_vault`, authorized by `lp_escrow` (already a signer).
        token_burn_checked(
            lp_token_program,
            escrow_lp_vault,
            lp_mint,
            lp_escrow,
            ix.max_lp_fee_shares,
            lp_decimals,
            &[],
        )?;
    }

    let auth_bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&auth_bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    if gross_0 > 0 {
        maybe_emit_transfer_memo(token_0_program, recipient_token_0, memo_opt)?;
        token_transfer_checked(
            token_0_program,
            token_0_vault,
            token_0_mint,
            recipient_token_0,
            pool_authority,
            gross_0,
            mint_0_decimals,
            core::slice::from_ref(&auth_signer),
            extra_0,
        )?;
    }
    if gross_1 > 0 {
        maybe_emit_transfer_memo(token_1_program, recipient_token_1, memo_opt)?;
        token_transfer_checked(
            token_1_program,
            token_1_vault,
            token_1_mint,
            recipient_token_1,
            pool_authority,
            gross_1,
            mint_1_decimals,
            &[auth_signer],
            extra_1,
        )?;
    }

    let clock = Clock::get()?;
    {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let (pool, twap_opt) = PoolState::from_bytes_with_twap_mut(&mut pool_data)?;
        pool.reentrancy_lock = 0;
        pool.last_update_slot = clock.slot;
        let (nr0, nr1) = pool_effective_reserves(pool)?;
        if let Some(twap) = twap_opt {
            update_twap(twap, nr0, nr1, clock.unix_timestamp, clock.slot)?;
        }
    }

    let lp_fee_shares_burned = if is_compounding {
        ix.max_lp_fee_shares
    } else {
        0
    };
    let ev = FeeClaimEvent {
        pool_state: *pool_state.key(),
        claim_context: *lp_escrow.key(),
        recipient: *fee_key_holder.key(),
        fee_key_mint,
        amount_0_claimed: gross_0,
        amount_1_claimed: gross_1,
        lp_fee_shares_burned,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        claim_kind: 0,
        reserved: [0; 7],
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())?;

    Ok(())
}
