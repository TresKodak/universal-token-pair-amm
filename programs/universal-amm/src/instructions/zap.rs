//! `0x05` `ZapIn` (`SPEC.md` §5.6) and `0x06` `ZapOut` (`SPEC.md` §5.7) —
//! Native Single-Transfer Atomic Zap-In & Zap-Out.

use amm_abi::{
    instructions::ACCOUNTS_LEN_ZAP, token_program_flags, PoolState, PoolStatus, ProtocolError,
    U128Le, ZapEvent, ZapInIx, ZapOutIx, MINIMUM_LIQUIDITY, POOL_AUTHORITY_SEED,
    SPL_TOKEN_PROGRAM_ID,
};
use amm_math::{calculate_transfer_fee, mul_div_floor, solve_zap_in, solve_zap_out, Q64};
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    sysvars::{clock::Clock, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{
        find_memo_program, maybe_emit_transfer_memo, token_burn_checked, token_mint_to_checked,
        token_transfer_checked,
    },
    error::{map_transfer_fee_error, AmmResult},
    events::{emit_cpi_wire, verify_event_accounts},
    firewall::extract_active_transfer_fee,
    state::{
        pool_effective_reserves, pool_fee_config, read_token_account_fields, read_token_amount,
        read_u64_le, update_twap, verify_pool_authority,
    },
};

/// `0x05` `ZapIn` (`SPEC.md` §5.6).
#[inline(never)]
pub fn process_zap_in(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    zap_in_inner(accounts, data).map_err(Into::into)
}

/// `0x06` `ZapOut` (`SPEC.md` §5.7).
#[inline(never)]
pub fn process_zap_out(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    zap_out_inner(accounts, data).map_err(Into::into)
}

struct ZapAccounts<'a> {
    user: &'a AccountInfo,
    pool_authority: &'a AccountInfo,
    pool_state: &'a AccountInfo,
    lp_mint: &'a AccountInfo,
    user_token: &'a AccountInfo,
    user_lp_token: &'a AccountInfo,
    token_0_vault: &'a AccountInfo,
    token_1_vault: &'a AccountInfo,
    token_mint: &'a AccountInfo,
    token_program: &'a AccountInfo,
    lp_token_program: &'a AccountInfo,
    event_authority: &'a AccountInfo,
    memo_program_opt: Option<&'a AccountInfo>,
}

fn parse_zap_accounts<'a>(accounts: &'a [AccountInfo]) -> AmmResult<ZapAccounts<'a>> {
    let user = &accounts[0];
    let pool_authority = &accounts[1];
    let pool_state = &accounts[2];
    let lp_mint = &accounts[3];
    let user_token = &accounts[4];
    let user_lp_token = &accounts[5];
    let token_0_vault = &accounts[6];
    let token_1_vault = &accounts[7];
    let token_mint = &accounts[8];
    let token_program = &accounts[9];
    let lp_token_program = &accounts[10];
    let event_authority = &accounts[11];
    let universal_amm_program = &accounts[12];
    let memo_program_opt = find_memo_program(&accounts[ACCOUNTS_LEN_ZAP..]);

    if !user.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;
    if !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    if lp_token_program.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(ProtocolError::InvalidTokenProgram.into());
    }

    Ok(ZapAccounts {
        user,
        pool_authority,
        pool_state,
        lp_mint,
        user_token,
        user_lp_token,
        token_0_vault,
        token_1_vault,
        token_mint,
        token_program,
        lp_token_program,
        event_authority,
        memo_program_opt,
    })
}

struct ZapSetup<'a> {
    dec_side: u8,
    lp_decimals: u8,
    r_side: u64,
    r_other: u64,
    vault_side: &'a AccountInfo,
    vault_other: &'a AccountInfo,
    pre_vault_side: u64,
    pre_vault_other: u64,
}

/// Validates common pool invariants, verifies accounts for `side` (`0` or `1`), checks
/// vault solvency, and returns validated reserves and vault snapshots.
fn validate_zap_pool_setup<'a>(
    za: &ZapAccounts<'a>,
    pool: &PoolState,
    side: u8,
    is_zap_in: bool,
    now: i64,
) -> AmmResult<ZapSetup<'a>> {
    if pool.reentrancy_lock != 0 {
        return Err(ProtocolError::ReentrancyDetected.into());
    }
    if is_zap_in {
        PoolStatus::from_raw(pool.status)?.check_zap_in()?;
    } else {
        PoolStatus::from_raw(pool.status)?.check_zap_out()?;
    }
    if now < pool.open_time {
        return Err(ProtocolError::PoolNotYetOpen.into());
    }
    // Tier-2 active TransferHook pools cannot use virtual Zap (`TOKEN_2022_MATRIX.md` §5: 6052).
    if (pool.token_program_flags & token_program_flags::ANY_ACTIVE_HOOK_MASK) != 0 {
        return Err(ProtocolError::VirtualZapDisabledOnHookPool.into());
    }
    verify_pool_authority(za.pool_authority, za.pool_state.key(), pool.authority_bump)?;

    if za.lp_mint.key() != &pool.lp_mint
        || za.token_0_vault.key() != &pool.token_0_vault
        || za.token_1_vault.key() != &pool.token_1_vault
    {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }

    let (dec_side, vault_side, vault_other) = if side == 0 {
        if za.token_mint.key() != &pool.token_0_mint
            || za.token_program.key() != &pool.token_0_program
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        (pool.mint_0_decimals, za.token_0_vault, za.token_1_vault)
    } else {
        if za.token_mint.key() != &pool.token_1_mint
            || za.token_program.key() != &pool.token_1_program
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        (pool.mint_1_decimals, za.token_1_vault, za.token_0_vault)
    };

    if za.user_token.key() == vault_side.key() || za.user_token.key() == vault_other.key() {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }

    let (user_tok_mint, _, _) = read_token_account_fields(za.user_token, za.token_program.key())?;
    if &user_tok_mint != za.token_mint.key() {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    let (lp_ata_mint, _, _) = read_token_account_fields(za.user_lp_token, &SPL_TOKEN_PROGRAM_ID)?;
    if &lp_ata_mint != za.lp_mint.key() {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }

    let raw_v0 = read_token_amount(za.token_0_vault)?;
    let raw_v1 = read_token_amount(za.token_1_vault)?;
    if raw_v0 < pool.vault_0_amount || raw_v1 < pool.vault_1_amount {
        return Err(ProtocolError::VaultSolvencyViolation.into());
    }

    let (pre_vault_side, pre_vault_other) = if side == 0 {
        (raw_v0, raw_v1)
    } else {
        (raw_v1, raw_v0)
    };
    let (r0, r1) = pool_effective_reserves(pool)?;
    let (r_side, r_other) = if side == 0 { (r0, r1) } else { (r1, r0) };

    Ok(ZapSetup {
        dec_side,
        lp_decimals: pool.lp_decimals,
        r_side,
        r_other,
        vault_side,
        vault_other,
        pre_vault_side,
        pre_vault_other,
    })
}

#[inline]
fn read_mint_supply(mint: &AccountInfo) -> AmmResult<u64> {
    let data = mint.try_borrow_data()?;
    if data.len() < 44 {
        return Err(ProtocolError::InvalidAccountDiscriminator.into());
    }
    Ok(read_u64_le(&data[36..44]))
}

/// Reads `lp_mint.supply` and verifies `mint_supply + MINIMUM_LIQUIDITY <= tracked_pool_lp_supply`,
/// allowing legitimate pre-existing supply reductions (e.g. direct holder burns).
#[inline]
fn read_and_verify_lp_supply_bound(
    lp_mint: &AccountInfo,
    tracked_pool_lp_supply: u64,
) -> AmmResult<u64> {
    let mint_supply = read_mint_supply(lp_mint)?;
    let min_tracked = mint_supply
        .checked_add(MINIMUM_LIQUIDITY)
        .ok_or(ProtocolError::InvariantViolation)?;
    if min_tracked > tracked_pool_lp_supply {
        return Err(ProtocolError::InvariantViolation.into());
    }
    Ok(mint_supply)
}

/// Verifies exact per-instruction LP mint supply delta (`is_mint` = true for `ZapIn`, false for
/// `ZapOut`) and that `post_mint_supply + MINIMUM_LIQUIDITY <= post_pool_lp_supply`.
#[inline]
fn verify_post_lp_supply_delta(
    lp_mint: &AccountInfo,
    pre_mint_supply: u64,
    expected_delta: u64,
    post_pool_lp_supply: u64,
    is_mint: bool,
) -> AmmResult {
    let post_mint_supply = read_and_verify_lp_supply_bound(lp_mint, post_pool_lp_supply)?;
    let actual_delta = if is_mint {
        post_mint_supply.checked_sub(pre_mint_supply)
    } else {
        pre_mint_supply.checked_sub(post_mint_supply)
    }
    .ok_or(ProtocolError::InvariantViolation)?;
    if actual_delta != expected_delta {
        return Err(ProtocolError::InvariantViolation.into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_side_fees_and_volume(
    pool: &mut PoolState,
    side: u8,
    trade_fee: u64,
    protocol_fee: u64,
    fund_fee: u64,
    creator_fee: u64,
    volume_delta: u64,
    fee_growth_lp_supply: u64,
) -> AmmResult {
    let fee_growth_delta = if fee_growth_lp_supply > 0 && trade_fee > 0 {
        mul_div_floor(trade_fee as u128, Q64, fee_growth_lp_supply as u128)?
    } else {
        0
    };

    if side == 0 {
        pool.protocol_fees_token_0 = pool
            .protocol_fees_token_0
            .checked_add(protocol_fee)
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
            .checked_add(u128::from(volume_delta))
            .ok_or(ProtocolError::MathOverflow)?;
        pool.cumulative_volume_0 = U128Le::from_u128(vol);
    } else {
        pool.protocol_fees_token_1 = pool
            .protocol_fees_token_1
            .checked_add(protocol_fee)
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
            .checked_add(u128::from(volume_delta))
            .ok_or(ProtocolError::MathOverflow)?;
        pool.cumulative_volume_1 = U128Le::from_u128(vol);
    }
    Ok(())
}

fn zap_in_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < ACCOUNTS_LEN_ZAP {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = ZapInIx::decode(data)?;
    if ix.amount_in == 0 {
        return Err(ProtocolError::ZeroAmount.into());
    }
    let za = parse_zap_accounts(accounts)?;
    let clock = Clock::get()?;

    let (
        authority_bump,
        dec_in,
        lp_decimals,
        pre_lp_supply,
        vault_in,
        vault_out,
        pre_vault_in,
        pre_vault_out,
        zap_res,
    ) = {
        let mut pool_data = za.pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        let setup = validate_zap_pool_setup(&za, pool, ix.input_side, true, clock.unix_timestamp)?;

        let fee_config = pool_fee_config(pool)?;
        let inbound_tax = extract_active_transfer_fee(za.token_mint, clock.epoch)?;
        let _ =
            calculate_transfer_fee(ix.amount_in, &inbound_tax).map_err(map_transfer_fee_error)?;
        let zap_res = solve_zap_in(
            ix.amount_in,
            setup.r_side,
            setup.r_other,
            pool.lp_supply,
            &fee_config,
            &inbound_tax,
        )?;
        if zap_res.lp_minted < ix.minimum_lp_out {
            return Err(ProtocolError::SlippageExceeded.into());
        }

        let pre_lp_supply = pool.lp_supply;
        let authority_bump = pool.authority_bump;
        pool.reentrancy_lock = 1;

        (
            authority_bump,
            setup.dec_side,
            setup.lp_decimals,
            pre_lp_supply,
            setup.vault_side,
            setup.vault_other,
            setup.pre_vault_side,
            setup.pre_vault_other,
            zap_res,
        )
    };

    // Single inbound TransferChecked into vault_in; counterparty vault_out is never transferred.
    token_transfer_checked(
        za.token_program,
        za.user_token,
        za.token_mint,
        vault_in,
        za.user,
        ix.amount_in,
        dec_in,
        &[],
        &[],
    )?;

    let post_vault_in = read_token_amount(vault_in)?;
    let post_vault_out = read_token_amount(vault_out)?;
    if post_vault_out != pre_vault_out {
        return Err(ProtocolError::InvariantViolation.into());
    }
    let actual_net_in = post_vault_in
        .checked_sub(pre_vault_in)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if actual_net_in != zap_res.net_amount_in {
        return Err(ProtocolError::InvariantViolation.into());
    }
    if zap_res.lp_minted < ix.minimum_lp_out {
        return Err(ProtocolError::SlippageExceeded.into());
    }

    let auth_bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(za.pool_state.key()),
        Seed::from(&auth_bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    let pre_mint_supply = read_and_verify_lp_supply_bound(za.lp_mint, pre_lp_supply)?;

    token_mint_to_checked(
        za.lp_token_program,
        za.lp_mint,
        za.user_lp_token,
        za.pool_authority,
        zap_res.lp_minted,
        lp_decimals,
        &[auth_signer],
    )?;

    verify_post_lp_supply_delta(
        za.lp_mint,
        pre_mint_supply,
        zap_res.lp_minted,
        zap_res.new_lp_supply,
        true,
    )?;

    let (post_reserve_0, post_reserve_1) = {
        let mut pool_data = za.pool_state.try_borrow_mut_data()?;
        let (pool, twap_opt) = PoolState::from_bytes_with_twap_mut(&mut pool_data)?;

        if ix.input_side == 0 {
            pool.vault_0_amount = pool
                .vault_0_amount
                .checked_add(actual_net_in)
                .ok_or(ProtocolError::MathOverflow)?;
        } else {
            pool.vault_1_amount = pool
                .vault_1_amount
                .checked_add(actual_net_in)
                .ok_or(ProtocolError::MathOverflow)?;
        }

        add_side_fees_and_volume(
            pool,
            ix.input_side,
            zap_res.virtual_swap.trade_fee,
            zap_res.virtual_swap.protocol_fee,
            zap_res.virtual_swap.fund_fee,
            zap_res.virtual_swap.creator_fee,
            zap_res.swap_amount,
            pre_lp_supply,
        )?;

        pool.lp_supply = zap_res.new_lp_supply;
        pool.reentrancy_lock = 0;
        pool.last_update_slot = clock.slot;

        let (nr0, nr1) = pool_effective_reserves(pool)?;
        let (nr_in, nr_out) = if ix.input_side == 0 {
            (nr0, nr1)
        } else {
            (nr1, nr0)
        };
        if nr_in != zap_res.new_reserve_in || nr_out != zap_res.new_reserve_out {
            return Err(ProtocolError::InvariantViolation.into());
        }

        if let Some(twap) = twap_opt {
            update_twap(twap, nr0, nr1, clock.unix_timestamp, clock.slot)?;
        }
        (nr0, nr1)
    };

    let protocol_and_fund_fee = zap_res
        .virtual_swap
        .protocol_fee
        .checked_add(zap_res.virtual_swap.fund_fee)
        .ok_or(ProtocolError::MathOverflow)?;
    let swap_fee_charged = zap_res
        .virtual_swap
        .trade_fee
        .checked_add(protocol_and_fund_fee)
        .ok_or(ProtocolError::MathOverflow)?;

    let ev = ZapEvent {
        pool_state: *za.pool_state.key(),
        user: *za.user.key(),
        gross_token_amount: ix.amount_in,
        net_token_amount: actual_net_in,
        virtual_swap_amount: zap_res.swap_amount,
        virtual_counterparty_amount: zap_res.virtual_paired_out,
        lp_tokens_delta: zap_res.lp_minted,
        swap_fee_charged,
        protocol_and_fund_fee,
        creator_fee: zap_res.virtual_swap.creator_fee,
        transfer_fee: zap_res.inbound_transfer_fee,
        post_reserve_0,
        post_reserve_1,
        post_lp_supply: zap_res.new_lp_supply,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        zap_direction: 0,
        token_side: ix.input_side,
        reserved: [0; 6],
    };
    emit_cpi_wire(za.event_authority, &ev.encode_wire())?;

    Ok(())
}

fn zap_out_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < ACCOUNTS_LEN_ZAP {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = ZapOutIx::decode(data)?;
    if ix.lp_token_amount == 0 {
        return Err(ProtocolError::ZeroAmount.into());
    }
    let za = parse_zap_accounts(accounts)?;
    let clock = Clock::get()?;

    let (
        authority_bump,
        dec_desired,
        lp_decimals,
        pre_lp_supply,
        vault_desired,
        vault_paired,
        pre_vault_paired,
        zap_res,
    ) = {
        let mut pool_data = za.pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        let setup =
            validate_zap_pool_setup(&za, pool, ix.output_side, false, clock.unix_timestamp)?;

        let fee_config = pool_fee_config(pool)?;
        let outbound_tax = extract_active_transfer_fee(za.token_mint, clock.epoch)?;
        let zap_res = solve_zap_out(
            ix.lp_token_amount,
            setup.r_side,
            setup.r_other,
            pool.lp_supply,
            &fee_config,
            &outbound_tax,
        )?;
        let _ = calculate_transfer_fee(zap_res.gross_amount_out, &outbound_tax)
            .map_err(map_transfer_fee_error)?;
        if zap_res.net_amount_out < ix.minimum_amount_out {
            return Err(ProtocolError::SlippageExceeded.into());
        }

        let pre_lp_supply = pool.lp_supply;
        let authority_bump = pool.authority_bump;
        pool.reentrancy_lock = 1;

        (
            authority_bump,
            setup.dec_side,
            setup.lp_decimals,
            pre_lp_supply,
            setup.vault_side,
            setup.vault_other,
            setup.pre_vault_other,
            zap_res,
        )
    };

    let pre_user_out = read_token_amount(za.user_token)?;
    let pre_mint_supply = read_and_verify_lp_supply_bound(za.lp_mint, pre_lp_supply)?;

    token_burn_checked(
        za.lp_token_program,
        za.user_lp_token,
        za.lp_mint,
        za.user,
        ix.lp_token_amount,
        lp_decimals,
        &[],
    )?;

    verify_post_lp_supply_delta(
        za.lp_mint,
        pre_mint_supply,
        ix.lp_token_amount,
        zap_res.new_lp_supply,
        false,
    )?;

    let auth_bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(za.pool_state.key()),
        Seed::from(&auth_bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    maybe_emit_transfer_memo(za.token_program, za.user_token, za.memo_program_opt)?;

    // Single outbound TransferChecked from vault_desired; vault_paired is untouched.
    token_transfer_checked(
        za.token_program,
        vault_desired,
        za.token_mint,
        za.user_token,
        za.pool_authority,
        zap_res.gross_amount_out,
        dec_desired,
        &[auth_signer],
        &[],
    )?;

    let post_user_out = read_token_amount(za.user_token)?;
    let actual_net_out = post_user_out
        .checked_sub(pre_user_out)
        .ok_or(ProtocolError::FeeAccountingUnderflow)?;
    if actual_net_out < ix.minimum_amount_out {
        return Err(ProtocolError::SlippageExceeded.into());
    }
    if actual_net_out != zap_res.net_amount_out {
        return Err(ProtocolError::InvariantViolation.into());
    }
    if read_token_amount(vault_paired)? != pre_vault_paired {
        return Err(ProtocolError::InvariantViolation.into());
    }

    let paired_side = 1 - ix.output_side;
    let (post_reserve_0, post_reserve_1) = {
        let mut pool_data = za.pool_state.try_borrow_mut_data()?;
        let (pool, twap_opt) = PoolState::from_bytes_with_twap_mut(&mut pool_data)?;

        // Desired vault decrements by gross_amount_out; paired vault saw 0 token movement so its
        // tracked gross balance is unchanged while paired non-LP fee buckets accrue from effective reserve.
        if ix.output_side == 0 {
            pool.vault_0_amount = pool
                .vault_0_amount
                .checked_sub(zap_res.gross_amount_out)
                .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        } else {
            pool.vault_1_amount = pool
                .vault_1_amount
                .checked_sub(zap_res.gross_amount_out)
                .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        }

        add_side_fees_and_volume(
            pool,
            paired_side,
            zap_res.trade_fee_paired,
            zap_res.protocol_fee_paired,
            zap_res.fund_fee_paired,
            zap_res.creator_fee_paired,
            zap_res.withdrawn_paired,
            zap_res.new_lp_supply,
        )?;

        pool.lp_supply = zap_res.new_lp_supply;
        pool.reentrancy_lock = 0;
        pool.last_update_slot = clock.slot;

        let (nr0, nr1) = pool_effective_reserves(pool)?;
        let (nr_desired, nr_paired) = if ix.output_side == 0 {
            (nr0, nr1)
        } else {
            (nr1, nr0)
        };
        if nr_desired != zap_res.new_reserve_desired || nr_paired != zap_res.new_reserve_paired {
            return Err(ProtocolError::InvariantViolation.into());
        }

        if let Some(twap) = twap_opt {
            update_twap(twap, nr0, nr1, clock.unix_timestamp, clock.slot)?;
        }
        (nr0, nr1)
    };

    let protocol_and_fund_fee = zap_res
        .protocol_fee_paired
        .checked_add(zap_res.fund_fee_paired)
        .ok_or(ProtocolError::MathOverflow)?;
    let swap_fee_charged = zap_res
        .trade_fee_paired
        .checked_add(protocol_and_fund_fee)
        .ok_or(ProtocolError::MathOverflow)?;

    let ev = ZapEvent {
        pool_state: *za.pool_state.key(),
        user: *za.user.key(),
        gross_token_amount: zap_res.gross_amount_out,
        net_token_amount: actual_net_out,
        virtual_swap_amount: zap_res.withdrawn_paired,
        virtual_counterparty_amount: zap_res.swapped_desired,
        lp_tokens_delta: ix.lp_token_amount,
        swap_fee_charged,
        protocol_and_fund_fee,
        creator_fee: zap_res.creator_fee_paired,
        transfer_fee: zap_res.outbound_transfer_fee,
        post_reserve_0,
        post_reserve_1,
        post_lp_supply: zap_res.new_lp_supply,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        zap_direction: 1,
        token_side: ix.output_side,
        reserved: [0; 6],
    };
    emit_cpi_wire(za.event_authority, &ev.encode_wire())?;

    Ok(())
}
