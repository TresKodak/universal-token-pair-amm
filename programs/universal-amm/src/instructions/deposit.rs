//! `0x01` `Deposit` instruction (`SPEC.md` §5.2).

use amm_abi::{
    DepositEvent, DepositIx, PoolState, PoolStatus, ProtocolError, POOL_AUTHORITY_SEED,
    SPL_TOKEN_PROGRAM_ID,
};
use amm_math::{calculate_inverse_transfer_fee, deposit_tokens_for_lp_ceil, mul_div_floor};
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    sysvars::{clock::Clock, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{token_mint_to_checked, token_transfer_checked},
    error::{map_transfer_fee_error, AmmResult},
    events::{emit_cpi_wire, verify_event_accounts},
    firewall::extract_active_transfer_fee,
    state::{
        pool_effective_reserves, read_token_account_fields, read_token_amount, update_twap,
        verify_pool_authority,
    },
};

/// `0x01` `Deposit` (`SPEC.md` §5.2).
#[inline(never)]
pub fn process(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    deposit_inner(accounts, data).map_err(Into::into)
}

fn deposit_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 16 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = DepositIx::decode(data)?;
    let hook_0_len = usize::from(ix.hook_0_accounts_len);
    let hook_1_len = usize::from(ix.hook_1_accounts_len);
    if accounts.len() < 16 + hook_0_len + hook_1_len {
        return Err(ProtocolError::MissingTransferHookExtraAccounts.into());
    }
    let extra_0 = &accounts[16..16 + hook_0_len];
    let extra_1 = &accounts[16 + hook_0_len..16 + hook_0_len + hook_1_len];

    let depositor = &accounts[0];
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

    if !depositor.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;
    if !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    if lp_token_program.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(ProtocolError::InvalidTokenProgram.into());
    }

    let clock = Clock::get()?;

    let (
        authority_bump,
        mint_0_decimals,
        mint_1_decimals,
        lp_decimals,
        r0,
        r1,
        pre_lp_supply,
        req_net_0,
        req_net_1,
        gross_0,
        gross_1,
        pre_v0,
        pre_v1,
    ) = {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        if pool.reentrancy_lock != 0 {
            return Err(ProtocolError::ReentrancyDetected.into());
        }
        PoolStatus::from_raw(pool.status)?.check_deposit()?;
        if clock.unix_timestamp < pool.open_time && depositor.key() != &pool.pool_creator {
            return Err(ProtocolError::PoolNotYetOpen.into());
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
        if user_token_0.key() == token_0_vault.key() || user_token_1.key() == token_1_vault.key()
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        let (lp_ata_mint, _, _) =
            read_token_account_fields(user_lp_token, &SPL_TOKEN_PROGRAM_ID)?;
        if &lp_ata_mint != lp_mint.key() {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }

        let pre_v0 = read_token_amount(token_0_vault)?;
        let pre_v1 = read_token_amount(token_1_vault)?;
        if pre_v0 < pool.vault_0_amount || pre_v1 < pool.vault_1_amount {
            return Err(ProtocolError::VaultSolvencyViolation.into());
        }

        let (r0, r1) = pool_effective_reserves(pool)?;
        let dep = deposit_tokens_for_lp_ceil(ix.lp_token_amount, r0, r1, pool.lp_supply)?;

        let fee_cfg_0 = extract_active_transfer_fee(token_0_mint, clock.epoch)?;
        let fee_cfg_1 = extract_active_transfer_fee(token_1_mint, clock.epoch)?;
        let inv_0 = calculate_inverse_transfer_fee(dep.token_0_amount, &fee_cfg_0)
            .map_err(map_transfer_fee_error)?;
        let inv_1 = calculate_inverse_transfer_fee(dep.token_1_amount, &fee_cfg_1)
            .map_err(map_transfer_fee_error)?;

        if inv_0.gross_amount > ix.maximum_token_0_amount
            || inv_1.gross_amount > ix.maximum_token_1_amount
        {
            return Err(ProtocolError::SlippageExceeded.into());
        }

        pool.reentrancy_lock = 1;

        (
            pool.authority_bump,
            pool.mint_0_decimals,
            pool.mint_1_decimals,
            pool.lp_decimals,
            r0,
            r1,
            pool.lp_supply,
            dep.token_0_amount,
            dep.token_1_amount,
            inv_0.gross_amount,
            inv_1.gross_amount,
            pre_v0,
            pre_v1,
        )
    };

    token_transfer_checked(
        token_0_program,
        user_token_0,
        token_0_mint,
        token_0_vault,
        depositor,
        gross_0,
        mint_0_decimals,
        &[],
        extra_0,
    )?;
    token_transfer_checked(
        token_1_program,
        user_token_1,
        token_1_mint,
        token_1_vault,
        depositor,
        gross_1,
        mint_1_decimals,
        &[],
        extra_1,
    )?;

    let post_v0 = read_token_amount(token_0_vault)?;
    let post_v1 = read_token_amount(token_1_vault)?;
    let net_0 = post_v0
        .checked_sub(pre_v0)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let net_1 = post_v1
        .checked_sub(pre_v1)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if net_0 < req_net_0 || net_1 < req_net_1 {
        return Err(ProtocolError::InvariantViolation.into());
    }

    let minted_0 = mul_div_floor(net_0 as u128, pre_lp_supply as u128, r0 as u128)?;
    let minted_1 = mul_div_floor(net_1 as u128, pre_lp_supply as u128, r1 as u128)?;
    let minted_floor = u64::try_from(minted_0.min(minted_1)).map_err(|_| ProtocolError::MathOverflow)?;
    if minted_floor < ix.lp_token_amount {
        return Err(ProtocolError::InvariantViolation.into());
    }

    let auth_bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&auth_bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);
    token_mint_to_checked(
        lp_token_program,
        lp_mint,
        user_lp_token,
        pool_authority,
        ix.lp_token_amount,
        lp_decimals,
        &[auth_signer],
    )?;

    let (post_reserve_0, post_reserve_1, post_lp_supply) = {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let (pool, twap_opt) = PoolState::from_bytes_with_twap_mut(&mut pool_data)?;
        pool.vault_0_amount = pool
            .vault_0_amount
            .checked_add(net_0)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.vault_1_amount = pool
            .vault_1_amount
            .checked_add(net_1)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.lp_supply = pool
            .lp_supply
            .checked_add(ix.lp_token_amount)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.reentrancy_lock = 0;
        pool.last_update_slot = clock.slot;

        let (nr0, nr1) = pool_effective_reserves(pool)?;
        if let Some(twap) = twap_opt {
            update_twap(twap, nr0, nr1, clock.unix_timestamp, clock.slot)?;
        }
        (nr0, nr1, pool.lp_supply)
    };

    let transfer_fee_0 = gross_0
        .checked_sub(net_0)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let transfer_fee_1 = gross_1
        .checked_sub(net_1)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    let ev = DepositEvent {
        pool_state: *pool_state.key(),
        depositor: *depositor.key(),
        gross_amount_0_in: gross_0,
        gross_amount_1_in: gross_1,
        net_amount_0_received: net_0,
        net_amount_1_received: net_1,
        lp_tokens_minted: ix.lp_token_amount,
        post_reserve_0,
        post_reserve_1,
        post_lp_supply,
        transfer_fee_0,
        transfer_fee_1,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())?;

    Ok(())
}
