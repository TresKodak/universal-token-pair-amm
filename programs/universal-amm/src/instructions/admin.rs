//! Administrative, governance, fee-claim, and unactivated-pool cleanup instructions (`0x0B`..=`0x0F`).

use amm_abi::{
    seeds::{
        MAX_CREATOR_FEE_RATE, MAX_FIXED_TRADE_FEE_RATE, MAX_FUND_FEE_RATE, MAX_PROTOCOL_FEE_RATE,
        MAX_PROTOCOL_PLUS_FUND_FEE_RATE, MIN_FIXED_TRADE_FEE_RATE,
    },
    AmmConfig, CleanupUnactivatedPoolIx, CollectCreatorFeePermissionlessIx,
    CollectProtocolAndFundFeesIx, FeeClaimEvent, InitializeAmmConfigIx, PoolState, PoolStatus,
    ProtocolAndFundClaimTarget, ProtocolError, UpdatePoolStatusIx, AMM_CONFIG_SEED,
    FEE_RATE_DENOMINATOR, POOL_AUTHORITY_SEED, SYSTEM_PROGRAM_ID,
    UNACTIVATED_POOL_CLEANUP_GRACE_SECONDS, ZERO_PUBKEY,
};
use amm_math::FeeConfig;
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    pubkey::find_program_address,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{
        system_create_account, token_close_account, token_transfer_checked, verify_canonical_ata,
    },
    error::AmmResult,
    events::{emit_cpi_wire, verify_event_accounts},
    state::{pool_effective_reserves, read_token_amount, verify_pool_authority},
};

/// `0x0C` `InitializeAmmConfig` (`SPEC.md` §2.4, §5.13).
#[inline(never)]
pub fn process_initialize_amm_config(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    initialize_amm_config_inner(accounts, data).map_err(Into::into)
}

fn initialize_amm_config_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 6 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = InitializeAmmConfigIx::decode(data)?;

    let ops_authority = &accounts[0];
    let amm_config = &accounts[1];
    let protocol_fee_recipient = &accounts[2];
    let fund_fee_recipient = &accounts[3];
    let emergency_pause_authority = &accounts[4];
    let system_program = &accounts[5];

    if !ops_authority.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    if ops_authority.key() == &ZERO_PUBKEY
        || protocol_fee_recipient.key() == &ZERO_PUBKEY
        || fund_fee_recipient.key() == &ZERO_PUBKEY
        || emergency_pause_authority.key() == &ZERO_PUBKEY
    {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    if system_program.key() != &SYSTEM_PROGRAM_ID {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }

    let index_le = ix.index.to_le_bytes();
    let (expected_pda, bump) =
        find_program_address(&[AMM_CONFIG_SEED, &index_le], &crate::ID);
    if amm_config.key() != &expected_pda {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    if !amm_config.data_is_empty() || !amm_config.is_owned_by(&SYSTEM_PROGRAM_ID) {
        return Err(ProtocolError::InvalidAccountDiscriminator.into());
    }

    // Validate fee bounds (`SPEC.md` §2.4, `6017` InvalidFeeRateConfiguration).
    if ix.trade_fee_rate < MIN_FIXED_TRADE_FEE_RATE
        || ix.trade_fee_rate > MAX_FIXED_TRADE_FEE_RATE
        || ix.protocol_fee_rate > MAX_PROTOCOL_FEE_RATE
        || ix.fund_fee_rate > MAX_FUND_FEE_RATE
        || ix.default_creator_fee_rate > MAX_CREATOR_FEE_RATE
        || ix.referral_carveout_rate > FEE_RATE_DENOMINATOR
        || ix.create_pool_fee_lamports != 0
    {
        return Err(ProtocolError::InvalidFeeRateConfiguration.into());
    }
    let combined_share = ix
        .protocol_fee_rate
        .checked_add(ix.fund_fee_rate)
        .ok_or(ProtocolError::InvalidFeeRateConfiguration)?;
    if combined_share > MAX_PROTOCOL_PLUS_FUND_FEE_RATE {
        return Err(ProtocolError::InvalidFeeRateConfiguration.into());
    }
    let _ = FeeConfig::with_protocol_split(
        u64::from(ix.trade_fee_rate),
        u64::from(ix.protocol_fee_rate),
        u64::from(ix.fund_fee_rate),
        u64::from(ix.default_creator_fee_rate),
    )?;

    let rent = Rent::get()?.minimum_balance(AmmConfig::LEN);
    let bump_seed = [bump];
    let seeds = [
        Seed::from(AMM_CONFIG_SEED),
        Seed::from(&index_le),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);

    system_create_account(
        ops_authority,
        amm_config,
        system_program,
        rent,
        AmmConfig::LEN as u64,
        &crate::ID,
        &[signer],
    )?;

    let mut cfg_data = amm_config.try_borrow_mut_data()?;
    let cfg = AmmConfig::init_uninitialized_mut(&mut cfg_data)?;
    cfg.index = ix.index;
    cfg.bump = bump;
    cfg.disable_create_pool = ix.disable_create_pool;
    cfg.trade_fee_rate = ix.trade_fee_rate;
    cfg.protocol_fee_rate = ix.protocol_fee_rate;
    cfg.fund_fee_rate = ix.fund_fee_rate;
    cfg.default_creator_fee_rate = ix.default_creator_fee_rate;
    cfg.referral_carveout_rate = ix.referral_carveout_rate;
    cfg.curve_support_mask = ix.curve_support_mask;
    cfg.create_pool_fee_lamports = ix.create_pool_fee_lamports;
    cfg.ops_authority = *ops_authority.key();
    cfg.protocol_fee_recipient = *protocol_fee_recipient.key();
    cfg.fund_fee_recipient = *fund_fee_recipient.key();
    cfg.emergency_pause_authority = *emergency_pause_authority.key();
    cfg.reserved = [0; 10];

    Ok(())
}

/// `0x0B` `UpdatePoolStatus` (`SPEC.md` §3.2, §5.12).
#[inline(never)]
pub fn process_update_pool_status(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    update_pool_status_inner(accounts, data).map_err(Into::into)
}

fn update_pool_status_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 5 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = UpdatePoolStatusIx::decode(data)?;

    let authority = &accounts[0];
    let amm_config = &accounts[1];
    let pool_state = &accounts[2];
    let event_authority = &accounts[3];
    let universal_amm_program = &accounts[4];

    if !authority.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;

    if !amm_config.is_owned_by(&crate::ID) || !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }

    {
        let cfg_data = amm_config.try_borrow_data()?;
        let cfg = AmmConfig::from_bytes(&cfg_data)?;
        if authority.key() != &cfg.ops_authority
            && authority.key() != &cfg.emergency_pause_authority
        {
            return Err(ProtocolError::UnauthorizedAuthority.into());
        }
    }

    let validated_status = PoolStatus::validate_ops_transition(ix.new_status)?;
    let clock = Clock::get()?;

    let mut pool_data = pool_state.try_borrow_mut_data()?;
    let pool = PoolState::from_bytes_mut(&mut pool_data)?;
    if &pool.amm_config != amm_config.key() {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    pool.status = validated_status.bits();
    pool.last_update_slot = clock.slot;

    Ok(())
}

/// `0x0D` `CollectProtocolAndFundFees` (`SPEC.md` §5.13).
#[inline(never)]
pub fn process_collect_protocol_and_fund_fees(
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    collect_protocol_and_fund_fees_inner(accounts, data).map_err(Into::into)
}

fn collect_protocol_and_fund_fees_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 16 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = CollectProtocolAndFundFeesIx::decode(data)?;
    let hook_0_len = usize::from(ix.hook_0_accounts_len);
    let hook_1_len = usize::from(ix.hook_1_accounts_len);
    if accounts.len() < 16 + hook_0_len + hook_1_len {
        return Err(ProtocolError::MissingTransferHookExtraAccounts.into());
    }
    let extra_0 = &accounts[16..16 + hook_0_len];
    let extra_1 = &accounts[16 + hook_0_len..16 + hook_0_len + hook_1_len];

    let ops_authority = &accounts[0];
    let amm_config = &accounts[1];
    let pool_authority = &accounts[2];
    let pool_state = &accounts[3];
    let token_0_vault = &accounts[4];
    let token_1_vault = &accounts[5];
    let protocol_recipient_token_0 = &accounts[6];
    let protocol_recipient_token_1 = &accounts[7];
    let fund_recipient_token_0 = &accounts[8];
    let fund_recipient_token_1 = &accounts[9];
    let token_0_mint = &accounts[10];
    let token_1_mint = &accounts[11];
    let token_0_program = &accounts[12];
    let token_1_program = &accounts[13];
    let event_authority = &accounts[14];
    let universal_amm_program = &accounts[15];

    if !ops_authority.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;

    if !amm_config.is_owned_by(&crate::ID) || !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }

    let (protocol_owner, fund_owner) = {
        let cfg_data = amm_config.try_borrow_data()?;
        let cfg = AmmConfig::from_bytes(&cfg_data)?;
        if ops_authority.key() != &cfg.ops_authority {
            return Err(ProtocolError::UnauthorizedAuthority.into());
        }
        (cfg.protocol_fee_recipient, cfg.fund_fee_recipient)
    };

    let (
        authority_bump,
        mint_0_decimals,
        mint_1_decimals,
        p0,
        p1,
        f0,
        f1,
    ) = {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        if pool.reentrancy_lock != 0 {
            return Err(ProtocolError::ReentrancyDetected.into());
        }
        if &pool.amm_config != amm_config.key() {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        verify_pool_authority(pool_authority, pool_state.key(), pool.authority_bump)?;

        if token_0_vault.key() != &pool.token_0_vault
            || token_1_vault.key() != &pool.token_1_vault
            || token_0_mint.key() != &pool.token_0_mint
            || token_1_mint.key() != &pool.token_1_mint
            || token_0_program.key() != &pool.token_0_program
            || token_1_program.key() != &pool.token_1_program
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }

        verify_canonical_ata(
            protocol_recipient_token_0,
            &protocol_owner,
            &pool.token_0_mint,
            &pool.token_0_program,
        )?;
        verify_canonical_ata(
            protocol_recipient_token_1,
            &protocol_owner,
            &pool.token_1_mint,
            &pool.token_1_program,
        )?;
        verify_canonical_ata(
            fund_recipient_token_0,
            &fund_owner,
            &pool.token_0_mint,
            &pool.token_0_program,
        )?;
        verify_canonical_ata(
            fund_recipient_token_1,
            &fund_owner,
            &pool.token_1_mint,
            &pool.token_1_program,
        )?;

        let raw_v0 = read_token_amount(token_0_vault)?;
        let raw_v1 = read_token_amount(token_1_vault)?;
        if raw_v0 < pool.vault_0_amount || raw_v1 < pool.vault_1_amount {
            return Err(ProtocolError::VaultSolvencyViolation.into());
        }

        let target = ProtocolAndFundClaimTarget::from_u8(ix.claim_target)
            .ok_or(ProtocolError::InvalidInstructionDiscriminant)?;
        let (p0, f0) = match target {
            ProtocolAndFundClaimTarget::Both => {
                let p = pool.protocol_fees_token_0.min(ix.max_amount_0);
                let rem = ix
                    .max_amount_0
                    .checked_sub(p)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                let f = pool.fund_fees_token_0.min(rem);
                (p, f)
            }
            ProtocolAndFundClaimTarget::ProtocolOnly => {
                (pool.protocol_fees_token_0.min(ix.max_amount_0), 0)
            }
            ProtocolAndFundClaimTarget::FundOnly => {
                (0, pool.fund_fees_token_0.min(ix.max_amount_0))
            }
        };
        let (p1, f1) = match target {
            ProtocolAndFundClaimTarget::Both => {
                let p = pool.protocol_fees_token_1.min(ix.max_amount_1);
                let rem = ix
                    .max_amount_1
                    .checked_sub(p)
                    .ok_or(ProtocolError::FeeAccountingUnderflow)?;
                let f = pool.fund_fees_token_1.min(rem);
                (p, f)
            }
            ProtocolAndFundClaimTarget::ProtocolOnly => {
                (pool.protocol_fees_token_1.min(ix.max_amount_1), 0)
            }
            ProtocolAndFundClaimTarget::FundOnly => {
                (0, pool.fund_fees_token_1.min(ix.max_amount_1))
            }
        };

        let total_0 = p0.checked_add(f0).ok_or(ProtocolError::MathOverflow)?;
        let total_1 = p1.checked_add(f1).ok_or(ProtocolError::MathOverflow)?;
        if total_0 == 0 && total_1 == 0 {
            return Err(ProtocolError::ZeroAmount.into());
        }

        pool.protocol_fees_token_0 = pool
            .protocol_fees_token_0
            .checked_sub(p0)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.fund_fees_token_0 = pool
            .fund_fees_token_0
            .checked_sub(f0)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.vault_0_amount = pool
            .vault_0_amount
            .checked_sub(total_0)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;

        pool.protocol_fees_token_1 = pool
            .protocol_fees_token_1
            .checked_sub(p1)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.fund_fees_token_1 = pool
            .fund_fees_token_1
            .checked_sub(f1)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.vault_1_amount = pool
            .vault_1_amount
            .checked_sub(total_1)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;

        let _ = pool_effective_reserves(pool)?;
        pool.reentrancy_lock = 1;

        (
            pool.authority_bump,
            pool.mint_0_decimals,
            pool.mint_1_decimals,
            p0,
            p1,
            f0,
            f1,
        )
    };

    let bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    if p0 > 0 {
        token_transfer_checked(
            token_0_program,
            token_0_vault,
            token_0_mint,
            protocol_recipient_token_0,
            pool_authority,
            p0,
            mint_0_decimals,
            core::slice::from_ref(&auth_signer),
            extra_0,
        )?;
    }
    if p1 > 0 {
        token_transfer_checked(
            token_1_program,
            token_1_vault,
            token_1_mint,
            protocol_recipient_token_1,
            pool_authority,
            p1,
            mint_1_decimals,
            core::slice::from_ref(&auth_signer),
            extra_1,
        )?;
    }
    if f0 > 0 {
        token_transfer_checked(
            token_0_program,
            token_0_vault,
            token_0_mint,
            fund_recipient_token_0,
            pool_authority,
            f0,
            mint_0_decimals,
            core::slice::from_ref(&auth_signer),
            extra_0,
        )?;
    }
    if f1 > 0 {
        token_transfer_checked(
            token_1_program,
            token_1_vault,
            token_1_mint,
            fund_recipient_token_1,
            pool_authority,
            f1,
            mint_1_decimals,
            &[auth_signer],
            extra_1,
        )?;
    }

    let clock = Clock::get()?;
    {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        pool.reentrancy_lock = 0;
        pool.last_update_slot = clock.slot;
    }

    if p0 > 0 || p1 > 0 {
        let ev = FeeClaimEvent {
            pool_state: *pool_state.key(),
            claim_context: *amm_config.key(),
            recipient: protocol_owner,
            fee_key_mint: ZERO_PUBKEY,
            amount_0_claimed: p0,
            amount_1_claimed: p1,
            lp_fee_shares_burned: 0,
            timestamp: clock.unix_timestamp,
            slot: clock.slot,
            claim_kind: 2,
            reserved: [0; 7],
        };
        emit_cpi_wire(event_authority, &ev.encode_wire())?;
    }
    if f0 > 0 || f1 > 0 {
        let ev = FeeClaimEvent {
            pool_state: *pool_state.key(),
            claim_context: *amm_config.key(),
            recipient: fund_owner,
            fee_key_mint: ZERO_PUBKEY,
            amount_0_claimed: f0,
            amount_1_claimed: f1,
            lp_fee_shares_burned: 0,
            timestamp: clock.unix_timestamp,
            slot: clock.slot,
            claim_kind: 3,
            reserved: [0; 7],
        };
        emit_cpi_wire(event_authority, &ev.encode_wire())?;
    }

    Ok(())
}

/// `0x0E` `CollectCreatorFeePermissionless` (`SPEC.md` §5.13).
#[inline(never)]
pub fn process_collect_creator_fee_permissionless(
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    collect_creator_fee_permissionless_inner(accounts, data).map_err(Into::into)
}

fn collect_creator_fee_permissionless_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 13 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = CollectCreatorFeePermissionlessIx::decode(data)?;
    let hook_0_len = usize::from(ix.hook_0_accounts_len);
    let hook_1_len = usize::from(ix.hook_1_accounts_len);
    if accounts.len() < 13 + hook_0_len + hook_1_len {
        return Err(ProtocolError::MissingTransferHookExtraAccounts.into());
    }
    let extra_0 = &accounts[13..13 + hook_0_len];
    let extra_1 = &accounts[13 + hook_0_len..13 + hook_0_len + hook_1_len];

    let crank = &accounts[0];
    let pool_authority = &accounts[1];
    let pool_state = &accounts[2];
    let token_0_vault = &accounts[3];
    let token_1_vault = &accounts[4];
    let creator_token_0 = &accounts[5];
    let creator_token_1 = &accounts[6];
    let token_0_mint = &accounts[7];
    let token_1_mint = &accounts[8];
    let token_0_program = &accounts[9];
    let token_1_program = &accounts[10];
    let event_authority = &accounts[11];
    let universal_amm_program = &accounts[12];

    if !crank.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;

    if !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }

    let (pool_creator, authority_bump, mint_0_decimals, mint_1_decimals, c0, c1) = {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        if pool.reentrancy_lock != 0 {
            return Err(ProtocolError::ReentrancyDetected.into());
        }
        verify_pool_authority(pool_authority, pool_state.key(), pool.authority_bump)?;

        if token_0_vault.key() != &pool.token_0_vault
            || token_1_vault.key() != &pool.token_1_vault
            || token_0_mint.key() != &pool.token_0_mint
            || token_1_mint.key() != &pool.token_1_mint
            || token_0_program.key() != &pool.token_0_program
            || token_1_program.key() != &pool.token_1_program
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }

        verify_canonical_ata(
            creator_token_0,
            &pool.pool_creator,
            &pool.token_0_mint,
            &pool.token_0_program,
        )?;
        verify_canonical_ata(
            creator_token_1,
            &pool.pool_creator,
            &pool.token_1_mint,
            &pool.token_1_program,
        )?;

        let raw_v0 = read_token_amount(token_0_vault)?;
        let raw_v1 = read_token_amount(token_1_vault)?;
        if raw_v0 < pool.vault_0_amount || raw_v1 < pool.vault_1_amount {
            return Err(ProtocolError::VaultSolvencyViolation.into());
        }

        let c0 = pool.creator_fees_token_0;
        let c1 = pool.creator_fees_token_1;
        if c0 == 0 && c1 == 0 {
            return Err(ProtocolError::ZeroAmount.into());
        }

        pool.creator_fees_token_0 = 0;
        pool.creator_fees_token_1 = 0;
        pool.vault_0_amount = pool
            .vault_0_amount
            .checked_sub(c0)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        pool.vault_1_amount = pool
            .vault_1_amount
            .checked_sub(c1)
            .ok_or(ProtocolError::FeeAccountingUnderflow)?;
        let _ = pool_effective_reserves(pool)?;
        pool.reentrancy_lock = 1;

        (
            pool.pool_creator,
            pool.authority_bump,
            pool.mint_0_decimals,
            pool.mint_1_decimals,
            c0,
            c1,
        )
    };

    let bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    if c0 > 0 {
        token_transfer_checked(
            token_0_program,
            token_0_vault,
            token_0_mint,
            creator_token_0,
            pool_authority,
            c0,
            mint_0_decimals,
            core::slice::from_ref(&auth_signer),
            extra_0,
        )?;
    }
    if c1 > 0 {
        token_transfer_checked(
            token_1_program,
            token_1_vault,
            token_1_mint,
            creator_token_1,
            pool_authority,
            c1,
            mint_1_decimals,
            &[auth_signer],
            extra_1,
        )?;
    }

    let clock = Clock::get()?;
    {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let pool = PoolState::from_bytes_mut(&mut pool_data)?;
        pool.reentrancy_lock = 0;
        pool.last_update_slot = clock.slot;
    }

    let ev = FeeClaimEvent {
        pool_state: *pool_state.key(),
        claim_context: pool_creator,
        recipient: pool_creator,
        fee_key_mint: ZERO_PUBKEY,
        amount_0_claimed: c0,
        amount_1_claimed: c1,
        lp_fee_shares_burned: 0,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        claim_kind: 1,
        reserved: [0; 7],
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())?;

    Ok(())
}

/// `0x0F` `CleanupUnactivatedPool` (`SPEC.md` §4.4, §5.13).
#[inline(never)]
pub fn process_cleanup_unactivated_pool(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    cleanup_unactivated_pool_inner(accounts, data).map_err(Into::into)
}

fn cleanup_unactivated_pool_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 8 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let _ix = CleanupUnactivatedPoolIx::decode(data)?;

    let caller = &accounts[0];
    let pool_authority = &accounts[1];
    let pool_state = &accounts[2];
    let pool_creator_recipient = &accounts[3];
    let token_0_vault = &accounts[4];
    let token_1_vault = &accounts[5];
    let token_0_program = &accounts[6];
    let token_1_program = &accounts[7];

    if !caller.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    if !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }

    let clock = Clock::get()?;
    let now = clock.unix_timestamp;

    let authority_bump = {
        let pool_data = pool_state.try_borrow_data()?;
        let pool = PoolState::from_bytes(&pool_data)?;
        if pool.reentrancy_lock != 0 {
            return Err(ProtocolError::ReentrancyDetected.into());
        }
        if pool_creator_recipient.key() != &pool.pool_creator {
            return Err(ProtocolError::UnauthorizedAuthority.into());
        }
        verify_pool_authority(pool_authority, pool_state.key(), pool.authority_bump)?;

        if token_0_vault.key() != &pool.token_0_vault
            || token_1_vault.key() != &pool.token_1_vault
            || token_0_program.key() != &pool.token_0_program
            || token_1_program.key() != &pool.token_1_program
        {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }

        let raw_v0 = read_token_amount(token_0_vault)?;
        let raw_v1 = read_token_amount(token_1_vault)?;

        let zero_liquidity_and_fees = pool.lp_supply == 0
            && pool.vault_0_amount == 0
            && pool.vault_1_amount == 0
            && raw_v0 == 0
            && raw_v1 == 0
            && pool.protocol_fees_token_0 == 0
            && pool.protocol_fees_token_1 == 0
            && pool.fund_fees_token_0 == 0
            && pool.fund_fees_token_1 == 0
            && pool.creator_fees_token_0 == 0
            && pool.creator_fees_token_1 == 0;

        if !zero_liquidity_and_fees {
            return Err(ProtocolError::PoolNotEmptyForCleanup.into());
        }

        let creator_pre_open = caller.key() == &pool.pool_creator && now < pool.open_time;
        let grace_deadline = pool
            .open_time
            .max(pool.created_at)
            .checked_add(UNACTIVATED_POOL_CLEANUP_GRACE_SECONDS)
            .ok_or(ProtocolError::MathOverflow)?;
        let grace_expired = now > grace_deadline;

        if !creator_pre_open && !grace_expired {
            return Err(ProtocolError::PoolNotEmptyForCleanup.into());
        }

        pool.authority_bump
    };

    let bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    token_close_account(
        token_0_program,
        token_0_vault,
        pool_creator_recipient,
        pool_authority,
        core::slice::from_ref(&auth_signer),
    )?;
    token_close_account(
        token_1_program,
        token_1_vault,
        pool_creator_recipient,
        pool_authority,
        &[auth_signer],
    )?;

    {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        pool_data.fill(0);
    }
    let pool_lamports = pool_state.lamports();
    {
        let mut src_lamports = pool_state.try_borrow_mut_lamports()?;
        let mut dst_lamports = pool_creator_recipient.try_borrow_mut_lamports()?;
        *src_lamports = 0;
        *dst_lamports = dst_lamports
            .checked_add(pool_lamports)
            .ok_or(ProtocolError::MathOverflow)?;
    }
    pool_state.close()?;

    Ok(())
}
