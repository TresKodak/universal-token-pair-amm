//! `0x03` `SwapBaseIn` (`SPEC.md` §5.4) and `0x04` `SwapBaseOut` (`SPEC.md` §5.5).

use amm_abi::{
    PoolState, PoolStatus, ProtocolError, SwapBaseInIx, SwapBaseOutIx, SwapEvent, U128Le,
    FEE_RATE_DENOMINATOR, POOL_AUTHORITY_SEED, ZERO_PUBKEY,
};
use amm_math::{
    calculate_inverse_transfer_fee, mul_div_floor, mul_div_floor_u64, swap_base_input,
    swap_base_output, Q64,
};
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    sysvars::{clock::Clock, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::token_transfer_checked,
    error::{map_transfer_fee_error, AmmResult},
    events::{emit_cpi_wire, verify_event_accounts},
    firewall::extract_active_transfer_fee,
    state::{
        pool_effective_reserves, pool_fee_config, read_token_account_fields, read_token_amount,
        update_twap, verify_pool_authority,
    },
};

/// `0x03` `SwapBaseIn` (`SPEC.md` §5.4).
#[inline(never)]
pub fn process_swap_base_in(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    swap_base_in_inner(accounts, data).map_err(Into::into)
}

/// `0x04` `SwapBaseOut` (`SPEC.md` §5.5).
#[inline(never)]
pub fn process_swap_base_out(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    swap_base_out_inner(accounts, data).map_err(Into::into)
}

struct SwapAccounts<'a> {
    payer: &'a AccountInfo,
    pool_authority: &'a AccountInfo,
    pool_state: &'a AccountInfo,
    user_input_token: &'a AccountInfo,
    user_output_token: &'a AccountInfo,
    input_vault: &'a AccountInfo,
    output_vault: &'a AccountInfo,
    input_token_program: &'a AccountInfo,
    output_token_program: &'a AccountInfo,
    input_token_mint: &'a AccountInfo,
    output_token_mint: &'a AccountInfo,
    event_authority: &'a AccountInfo,
    referral_opt: Option<&'a AccountInfo>,
    extra_in: &'a [AccountInfo],
    extra_out: &'a [AccountInfo],
    memo_program_opt: Option<&'a AccountInfo>,
}

fn parse_swap_accounts<'a>(
    accounts: &'a [AccountInfo],
    has_referral: u8,
    hook_in_len: u8,
    hook_out_len: u8,
) -> AmmResult<SwapAccounts<'a>> {
    let fixed_len = if has_referral == 1 { 14 } else { 13 };
    let h_in = usize::from(hook_in_len);
    let h_out = usize::from(hook_out_len);
    let extra_in_end = fixed_len + h_in;
    let extra_out_end = extra_in_end + h_out;
    if accounts.len() < extra_out_end {
        return Err(ProtocolError::MissingTransferHookExtraAccounts.into());
    }
    let payer = &accounts[0];
    let pool_authority = &accounts[1];
    let pool_state = &accounts[2];
    let user_input_token = &accounts[3];
    let user_output_token = &accounts[4];
    let input_vault = &accounts[5];
    let output_vault = &accounts[6];
    let input_token_program = &accounts[7];
    let output_token_program = &accounts[8];
    let input_token_mint = &accounts[9];
    let output_token_mint = &accounts[10];
    let event_authority = &accounts[11];
    let universal_amm_program = &accounts[12];
    let referral_opt = if has_referral == 1 {
        Some(&accounts[13])
    } else {
        None
    };

    if !payer.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;
    if !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }

    Ok(SwapAccounts {
        payer,
        pool_authority,
        pool_state,
        user_input_token,
        user_output_token,
        input_vault,
        output_vault,
        input_token_program,
        output_token_program,
        input_token_mint,
        output_token_mint,
        event_authority,
        referral_opt,
        extra_in: &accounts[fixed_len..extra_in_end],
        extra_out: &accounts[extra_in_end..extra_out_end],
        memo_program_opt: crate::cpi::find_memo_program(&accounts[extra_out_end..]),
    })
}

fn validate_swap_pool_setup(
    sa: &SwapAccounts,
    pool: &PoolState,
    now: i64,
) -> AmmResult<(u8, u8, u8, u64, u64)> {
    if pool.reentrancy_lock != 0 {
        return Err(ProtocolError::ReentrancyDetected.into());
    }
    PoolStatus::from_raw(pool.status)?.check_swap()?;
    if now < pool.open_time {
        return Err(ProtocolError::PoolNotYetOpen.into());
    }
    verify_pool_authority(sa.pool_authority, sa.pool_state.key(), pool.authority_bump)?;

    let in_key = sa.input_token_mint.key();
    let out_key = sa.output_token_mint.key();
    let (direction, dec_in, dec_out) =
        if in_key == &pool.token_0_mint && out_key == &pool.token_1_mint {
            if sa.input_vault.key() != &pool.token_0_vault
                || sa.output_vault.key() != &pool.token_1_vault
                || sa.input_token_program.key() != &pool.token_0_program
                || sa.output_token_program.key() != &pool.token_1_program
            {
                return Err(ProtocolError::InvalidPdaDerivation.into());
            }
            (0u8, pool.mint_0_decimals, pool.mint_1_decimals)
        } else if in_key == &pool.token_1_mint && out_key == &pool.token_0_mint {
            if sa.input_vault.key() != &pool.token_1_vault
                || sa.output_vault.key() != &pool.token_0_vault
                || sa.input_token_program.key() != &pool.token_1_program
                || sa.output_token_program.key() != &pool.token_0_program
            {
                return Err(ProtocolError::InvalidPdaDerivation.into());
            }
            (1u8, pool.mint_1_decimals, pool.mint_0_decimals)
        } else {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        };

    if sa.user_input_token.key() == sa.input_vault.key()
        || sa.user_output_token.key() == sa.output_vault.key()
    {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }

    if let Some(ref_acc) = sa.referral_opt {
        if ref_acc.key() == sa.input_vault.key() || ref_acc.key() == sa.user_input_token.key() {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        let (ref_mint, _, _) = read_token_account_fields(ref_acc, sa.input_token_program.key())?;
        if &ref_mint != in_key {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
    }

    let raw_in = read_token_amount(sa.input_vault)?;
    let raw_out = read_token_amount(sa.output_vault)?;
    let (tracked_in, tracked_out) = if direction == 0 {
        (pool.vault_0_amount, pool.vault_1_amount)
    } else {
        (pool.vault_1_amount, pool.vault_0_amount)
    };
    if raw_in < tracked_in || raw_out < tracked_out {
        return Err(ProtocolError::VaultSolvencyViolation.into());
    }

    let (r0, r1) = pool_effective_reserves(pool)?;
    let (r_in, r_out) = if direction == 0 { (r0, r1) } else { (r1, r0) };
    Ok((direction, dec_in, dec_out, r_in, r_out))
}

fn swap_base_in_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    let ix = SwapBaseInIx::decode(data)?;
    if ix.amount_in == 0 {
        return Err(ProtocolError::ZeroAmount.into());
    }
    let sa = parse_swap_accounts(
        accounts,
        ix.has_referral,
        ix.hook_in_accounts_len,
        ix.hook_out_accounts_len,
    )?;

    let clock = Clock::get()?;
    let (
        direction,
        authority_bump,
        dec_in,
        dec_out,
        r_in,
        r_out,
        fee_cfg,
        referral_carveout_rate,
        pre_vault_in,
    ) = {
        let mut pool_data = sa.pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        let (direction, dec_in, dec_out, r_in, r_out) =
            validate_swap_pool_setup(&sa, pool, clock.unix_timestamp)?;
        let fee_cfg = pool_fee_config(pool)?;
        let pre_vault_in = read_token_amount(sa.input_vault)?;
        pool.reentrancy_lock = 1;
        (
            direction,
            pool.authority_bump,
            dec_in,
            dec_out,
            r_in,
            r_out,
            fee_cfg,
            pool.referral_carveout_rate,
            pre_vault_in,
        )
    };

    // CPI 1: Transfer gross input from trader to input_vault.
    token_transfer_checked(
        sa.input_token_program,
        sa.user_input_token,
        sa.input_token_mint,
        sa.input_vault,
        sa.payer,
        ix.amount_in,
        dec_in,
        &[],
        sa.extra_in,
    )?;

    let post_vault_in = read_token_amount(sa.input_vault)?;
    let net_vault_in = post_vault_in
        .checked_sub(pre_vault_in)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if net_vault_in == 0 {
        return Err(ProtocolError::ZeroAmount.into());
    }
    let inbound_transfer_fee = ix
        .amount_in
        .checked_sub(net_vault_in)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    let swap = swap_base_input(net_vault_in, r_in, r_out, &fee_cfg)?;

    let referral_fee = if ix.has_referral == 1 {
        mul_div_floor_u64(
            swap.protocol_fee,
            u64::from(referral_carveout_rate),
            u64::from(FEE_RATE_DENOMINATOR),
        )?
    } else {
        0
    };
    let net_protocol_fee = swap
        .protocol_fee
        .checked_sub(referral_fee)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    let auth_bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(sa.pool_state.key()),
        Seed::from(&auth_bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    let pre_user_out = read_token_amount(sa.user_output_token)?;
    crate::cpi::maybe_emit_transfer_memo(
        sa.output_token_program,
        sa.user_output_token,
        sa.memo_program_opt,
    )?;
    token_transfer_checked(
        sa.output_token_program,
        sa.output_vault,
        sa.output_token_mint,
        sa.user_output_token,
        sa.pool_authority,
        swap.amount_out,
        dec_out,
        core::slice::from_ref(&auth_signer),
        sa.extra_out,
    )?;
    let post_user_out = read_token_amount(sa.user_output_token)?;
    let net_user_out = post_user_out
        .checked_sub(pre_user_out)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if net_user_out < ix.minimum_amount_out {
        return Err(ProtocolError::SlippageExceeded.into());
    }
    let outbound_transfer_fee = swap
        .amount_out
        .checked_sub(net_user_out)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    if let Some(ref_acc) = sa.referral_opt {
        if referral_fee > 0 {
            crate::cpi::maybe_emit_transfer_memo(
                sa.input_token_program,
                ref_acc,
                sa.memo_program_opt,
            )?;
            token_transfer_checked(
                sa.input_token_program,
                sa.input_vault,
                sa.input_token_mint,
                ref_acc,
                sa.pool_authority,
                referral_fee,
                dec_in,
                &[auth_signer],
                sa.extra_in,
            )?;
        }
    }

    let (post_reserve_0, post_reserve_1) = apply_swap_state_update(
        sa.pool_state,
        direction,
        ix.amount_in,
        net_vault_in,
        swap.amount_out,
        swap.trade_fee,
        net_protocol_fee,
        swap.fund_fee,
        swap.creator_fee,
        referral_fee,
        clock.unix_timestamp,
        clock.slot,
    )?;

    let total_trade_fee_event = swap
        .trade_fee
        .checked_add(swap.protocol_fee)
        .and_then(|v| v.checked_add(swap.fund_fee))
        .ok_or(ProtocolError::MathOverflow)?;

    let ev = SwapEvent {
        pool_state: *sa.pool_state.key(),
        trader: *sa.payer.key(),
        referral_host: sa.referral_opt.map(|a| *a.key()).unwrap_or(ZERO_PUBKEY),
        gross_amount_in: ix.amount_in,
        net_amount_in: net_vault_in,
        gross_amount_out: swap.amount_out,
        net_amount_out: net_user_out,
        trade_fee: total_trade_fee_event,
        protocol_fee: net_protocol_fee,
        fund_fee: swap.fund_fee,
        creator_fee: swap.creator_fee,
        referral_fee,
        inbound_transfer_fee,
        outbound_transfer_fee,
        post_reserve_0,
        post_reserve_1,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        direction,
        exact_mode: 0,
        fee_token_side: direction,
        reserved: [0; 5],
    };
    emit_cpi_wire(sa.event_authority, &ev.encode_wire())?;

    Ok(())
}

fn swap_base_out_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    let ix = SwapBaseOutIx::decode(data)?;
    if ix.amount_out == 0 {
        return Err(ProtocolError::ZeroAmount.into());
    }
    let sa = parse_swap_accounts(
        accounts,
        ix.has_referral,
        ix.hook_in_accounts_len,
        ix.hook_out_accounts_len,
    )?;

    let clock = Clock::get()?;
    let (
        direction,
        authority_bump,
        dec_in,
        dec_out,
        r_in,
        r_out,
        fee_cfg,
        referral_carveout_rate,
        pre_vault_in,
    ) = {
        let mut pool_data = sa.pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        let (direction, dec_in, dec_out, r_in, r_out) =
            validate_swap_pool_setup(&sa, pool, clock.unix_timestamp)?;
        let fee_cfg = pool_fee_config(pool)?;
        let pre_vault_in = read_token_amount(sa.input_vault)?;
        pool.reentrancy_lock = 1;
        (
            direction,
            pool.authority_bump,
            dec_in,
            dec_out,
            r_in,
            r_out,
            fee_cfg,
            pool.referral_carveout_rate,
            pre_vault_in,
        )
    };

    let inbound_tax = extract_active_transfer_fee(sa.input_token_mint, clock.epoch)?;
    let outbound_tax = extract_active_transfer_fee(sa.output_token_mint, clock.epoch)?;

    let inv_out = calculate_inverse_transfer_fee(ix.amount_out, &outbound_tax)
        .map_err(map_transfer_fee_error)?;
    let swap = swap_base_output(inv_out.gross_amount, r_in, r_out, &fee_cfg)?;
    let inv_in = calculate_inverse_transfer_fee(swap.amount_in, &inbound_tax)
        .map_err(map_transfer_fee_error)?;

    if inv_in.gross_amount > ix.maximum_amount_in {
        return Err(ProtocolError::SlippageExceeded.into());
    }

    let referral_fee = if ix.has_referral == 1 {
        mul_div_floor_u64(
            swap.protocol_fee,
            u64::from(referral_carveout_rate),
            u64::from(FEE_RATE_DENOMINATOR),
        )?
    } else {
        0
    };
    let net_protocol_fee = swap
        .protocol_fee
        .checked_sub(referral_fee)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    token_transfer_checked(
        sa.input_token_program,
        sa.user_input_token,
        sa.input_token_mint,
        sa.input_vault,
        sa.payer,
        inv_in.gross_amount,
        dec_in,
        &[],
        sa.extra_in,
    )?;

    let post_vault_in = read_token_amount(sa.input_vault)?;
    let net_vault_in = post_vault_in
        .checked_sub(pre_vault_in)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if net_vault_in < swap.amount_in {
        return Err(ProtocolError::InvariantViolation.into());
    }
    let inbound_transfer_fee = inv_in
        .gross_amount
        .checked_sub(net_vault_in)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let extra_in_dust = net_vault_in
        .checked_sub(swap.amount_in)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    let effective_lp_trade_fee = swap
        .trade_fee
        .checked_add(extra_in_dust)
        .ok_or(ProtocolError::MathOverflow)?;

    let auth_bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(sa.pool_state.key()),
        Seed::from(&auth_bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    let pre_user_out = read_token_amount(sa.user_output_token)?;
    crate::cpi::maybe_emit_transfer_memo(
        sa.output_token_program,
        sa.user_output_token,
        sa.memo_program_opt,
    )?;
    token_transfer_checked(
        sa.output_token_program,
        sa.output_vault,
        sa.output_token_mint,
        sa.user_output_token,
        sa.pool_authority,
        swap.amount_out,
        dec_out,
        core::slice::from_ref(&auth_signer),
        sa.extra_out,
    )?;
    let post_user_out = read_token_amount(sa.user_output_token)?;
    let net_user_out = post_user_out
        .checked_sub(pre_user_out)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if net_user_out < ix.amount_out {
        return Err(ProtocolError::SlippageExceeded.into());
    }
    let outbound_transfer_fee = swap
        .amount_out
        .checked_sub(net_user_out)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;

    if let Some(ref_acc) = sa.referral_opt {
        if referral_fee > 0 {
            crate::cpi::maybe_emit_transfer_memo(
                sa.input_token_program,
                ref_acc,
                sa.memo_program_opt,
            )?;
            token_transfer_checked(
                sa.input_token_program,
                sa.input_vault,
                sa.input_token_mint,
                ref_acc,
                sa.pool_authority,
                referral_fee,
                dec_in,
                &[auth_signer],
                sa.extra_in,
            )?;
        }
    }

    let (post_reserve_0, post_reserve_1) = apply_swap_state_update(
        sa.pool_state,
        direction,
        inv_in.gross_amount,
        net_vault_in,
        swap.amount_out,
        effective_lp_trade_fee,
        net_protocol_fee,
        swap.fund_fee,
        swap.creator_fee,
        referral_fee,
        clock.unix_timestamp,
        clock.slot,
    )?;

    let total_trade_fee_event = swap
        .trade_fee
        .checked_add(swap.protocol_fee)
        .and_then(|v| v.checked_add(swap.fund_fee))
        .ok_or(ProtocolError::MathOverflow)?;

    let ev = SwapEvent {
        pool_state: *sa.pool_state.key(),
        trader: *sa.payer.key(),
        referral_host: sa.referral_opt.map(|a| *a.key()).unwrap_or(ZERO_PUBKEY),
        gross_amount_in: inv_in.gross_amount,
        net_amount_in: net_vault_in,
        gross_amount_out: swap.amount_out,
        net_amount_out: net_user_out,
        trade_fee: total_trade_fee_event,
        protocol_fee: net_protocol_fee,
        fund_fee: swap.fund_fee,
        creator_fee: swap.creator_fee,
        referral_fee,
        inbound_transfer_fee,
        outbound_transfer_fee,
        post_reserve_0,
        post_reserve_1,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        direction,
        exact_mode: 1,
        fee_token_side: direction,
        reserved: [0; 5],
    };
    emit_cpi_wire(sa.event_authority, &ev.encode_wire())?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_swap_state_update(
    pool_state: &AccountInfo,
    direction: u8,
    gross_amount_in: u64,
    net_vault_in: u64,
    gross_amount_out: u64,
    lp_trade_fee: u64,
    net_protocol_fee: u64,
    fund_fee: u64,
    creator_fee: u64,
    referral_fee: u64,
    unix_timestamp: i64,
    slot: u64,
) -> AmmResult<(u64, u64)> {
    let mut pool_data = pool_state.try_borrow_mut_data()?;
    let (pool, twap_opt) = PoolState::from_bytes_with_twap_mut(&mut pool_data)?;

    let fee_growth_delta = if pool.lp_supply > 0 && lp_trade_fee > 0 {
        mul_div_floor(lp_trade_fee as u128, Q64, pool.lp_supply as u128)?
    } else {
        0
    };

    if direction == 0 {
        pool.vault_0_amount = pool
            .vault_0_amount
            .checked_add(net_vault_in)
            .and_then(|v| v.checked_sub(referral_fee))
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.vault_1_amount = pool
            .vault_1_amount
            .checked_sub(gross_amount_out)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.protocol_fees_token_0 = pool
            .protocol_fees_token_0
            .checked_add(net_protocol_fee)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.fund_fees_token_0 = pool
            .fund_fees_token_0
            .checked_add(fund_fee)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.creator_fees_token_0 = pool
            .creator_fees_token_0
            .checked_add(creator_fee)
            .ok_or(ProtocolError::MathOverflow)?;
        let fg = pool
            .fee_growth_global_0_x64
            .to_u128()
            .checked_add(fee_growth_delta)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.fee_growth_global_0_x64 = U128Le::from_u128(fg);
        let vol = pool
            .cumulative_volume_0
            .to_u128()
            .checked_add(gross_amount_in as u128)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.cumulative_volume_0 = U128Le::from_u128(vol);
    } else {
        pool.vault_1_amount = pool
            .vault_1_amount
            .checked_add(net_vault_in)
            .and_then(|v| v.checked_sub(referral_fee))
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.vault_0_amount = pool
            .vault_0_amount
            .checked_sub(gross_amount_out)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.protocol_fees_token_1 = pool
            .protocol_fees_token_1
            .checked_add(net_protocol_fee)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.fund_fees_token_1 = pool
            .fund_fees_token_1
            .checked_add(fund_fee)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.creator_fees_token_1 = pool
            .creator_fees_token_1
            .checked_add(creator_fee)
            .ok_or(ProtocolError::MathOverflow)?;
        let fg = pool
            .fee_growth_global_1_x64
            .to_u128()
            .checked_add(fee_growth_delta)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.fee_growth_global_1_x64 = U128Le::from_u128(fg);
        let vol = pool
            .cumulative_volume_1
            .to_u128()
            .checked_add(gross_amount_in as u128)
            .ok_or(ProtocolError::MathOverflow)?;
        pool.cumulative_volume_1 = U128Le::from_u128(vol);
    }

    pool.reentrancy_lock = 0;
    pool.last_update_slot = slot;

    let (nr0, nr1) = pool_effective_reserves(pool)?;
    if let Some(twap) = twap_opt {
        update_twap(twap, nr0, nr1, unix_timestamp, slot)?;
    }

    Ok((nr0, nr1))
}
