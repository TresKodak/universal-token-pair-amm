//! `LockLp` (`0x07`) instruction handler (`SPEC.md` §5.8).

use amm_abi::{
    instructions::ACCOUNTS_LEN_LOCK_LP, CurveType, FeeCollectionMode, LockLpIx, LpEscrowState,
    LpLockEvent, PoolState, PoolStatus, ProtocolError, U128Le, IX_LOCK_LP, LP_ESCROW_SEED,
    LP_ESCROW_VAULT_SEED, SPL_TOKEN_2022_PROGRAM_ID, SYSTEM_PROGRAM_ID, UNIVERSAL_AMM_PROGRAM_ID,
};
use amm_math::effective_reserves;
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    program_error::ProgramError,
    pubkey::find_program_address,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{
        query_vault_account_size, read_mint_info, read_token_account_amount,
        read_token_account_state, spl_initialize_account3, spl_initialize_immutable_owner,
        spl_initialize_mint2, spl_mint_to_checked, spl_revoke_mint_authority, spl_transfer_checked,
        system_create_account, verify_token_program, SPL_ACCOUNT_LEN, SPL_MINT_LEN,
        T22_IMMUTABLE_OWNER_ACCOUNT_LEN,
    },
    error::{map_abi_error, map_math_error, to_program_error},
    events::{emit_lp_lock_event, LP_ESCROW_EVENT_AUTHORITY_PDA},
    vesting::{
        compute_locked_sqrt_k_principal, validate_clmm_full_range_position, validate_lock_schedule,
    },
};

/// Decodes `LockLp` (`64` B) while mapping `lock_mode >= 2` to `InvalidVestingSchedule` (`6072`) per `AR-M1-004`.
#[inline]
pub(crate) fn decode_lock_lp_ix(data: &[u8]) -> Result<LockLpIx, ProgramError> {
    if data.len() != LockLpIx::LEN || data[0] != IX_LOCK_LP {
        return Err(to_program_error(
            ProtocolError::InvalidInstructionDiscriminant,
        ));
    }
    if data[2..8] != [0u8; 6] {
        return Err(to_program_error(
            ProtocolError::InvalidInstructionDiscriminant,
        ));
    }
    let lock_mode = data[1];
    if lock_mode >= 2 {
        return Err(to_program_error(ProtocolError::InvalidVestingSchedule));
    }
    LockLpIx::decode(data).map_err(map_abi_error)
}

/// Executes `LockLp` (`0x07`): creates `LpEscrowState` + `escrow_lp_vault` (`ImmutableOwner`),
/// mints `1`-of-`1` transferable `FeeKeyNft`, transfers `lp_amount`, and emits `LpLockEvent` (`action = 0`).
#[inline(never)]
pub fn process_lock_lp(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if accounts.len() < ACCOUNTS_LEN_LOCK_LP {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    let ix = decode_lock_lp_ix(data)?;
    if ix.lp_amount == 0 {
        return Err(to_program_error(ProtocolError::ZeroAmount));
    }

    let locker = &accounts[0];
    let pool_state = &accounts[1];
    let lp_escrow = &accounts[2];
    let fee_key_mint = &accounts[3];
    let fee_key_token_account = &accounts[4];
    let user_lp_token = &accounts[5];
    let escrow_lp_vault = &accounts[6];
    let lp_mint = &accounts[7];
    let lp_token_program = &accounts[8];
    let nft_token_program = &accounts[9];
    let system_program = &accounts[10];
    let event_authority = &accounts[11];
    let lp_escrow_program = &accounts[12];

    if !locker.is_signer() || !fee_key_mint.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !locker.is_writable()
        || !lp_escrow.is_writable()
        || !fee_key_mint.is_writable()
        || !fee_key_token_account.is_writable()
        || !user_lp_token.is_writable()
        || !escrow_lp_vault.is_writable()
    {
        return Err(ProgramError::InvalidArgument);
    }

    verify_token_program(lp_token_program)?;
    verify_token_program(nft_token_program)?;
    if system_program.key() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if event_authority.key() != &LP_ESCROW_EVENT_AUTHORITY_PDA {
        return Err(to_program_error(ProtocolError::UnauthorizedEventEmission));
    }
    if lp_escrow_program.key() != &crate::ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    // Validate PoolState ([READ]) and snapshot reserves + checkpoints inside a scoped borrow.
    if !pool_state.is_owned_by(&UNIVERSAL_AMM_PROGRAM_ID) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    let (
        curve_type,
        fee_collection_mode,
        pool_lp_mint,
        pool_lp_decimals,
        pool_lp_supply,
        r0,
        r1,
        fee_growth_0,
        fee_growth_1,
    ) = {
        let pool_data = pool_state.try_borrow_data()?;
        let pool = PoolState::from_bytes(&pool_data).map_err(map_abi_error)?;
        if pool.reentrancy_lock != 0 {
            return Err(to_program_error(ProtocolError::ReentrancyDetected));
        }
        PoolStatus::from_raw(pool.status)
            .map_err(to_program_error)?
            .check_lock_lp()
            .map_err(to_program_error)?;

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
            pool.curve_type,
            pool.fee_collection_mode,
            pool.lp_mint,
            pool.lp_decimals,
            pool.lp_supply,
            r0,
            r1,
            pool.fee_growth_global_0_x64,
            pool.fee_growth_global_1_x64,
        )
    };

    if lp_mint.key() != &pool_lp_mint {
        return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
    }

    // CLMM permanent-lock full-range guard (`TightRangePermanentLockForbidden = 6074`).
    if curve_type == CurveType::BoundedClmm as u8 && ix.lock_mode == 0 {
        if accounts.len() < ACCOUNTS_LEN_LOCK_LP + 1 {
            return Err(to_program_error(
                ProtocolError::TightRangePermanentLockForbidden,
            ));
        }
        let clmm_pos = &accounts[13];
        if !clmm_pos.is_owned_by(&UNIVERSAL_AMM_PROGRAM_ID) {
            return Err(to_program_error(
                ProtocolError::TightRangePermanentLockForbidden,
            ));
        }
        let pos_data = clmm_pos.try_borrow_data()?;
        validate_clmm_full_range_position(&pos_data, pool_state.key(), lp_mint.key())
            .map_err(to_program_error)?;
    }

    // Validate clock & vesting schedule.
    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let slot = clock.slot;
    let (stored_cliff, stored_end) = validate_lock_schedule(
        ix.lock_mode,
        now,
        ix.cliff_timestamp,
        ix.end_timestamp,
        &ix.vesting_beneficiary,
    )
    .map_err(to_program_error)?;

    // Validate PDAs.
    let (expected_escrow, escrow_bump) = find_program_address(
        &[LP_ESCROW_SEED, pool_state.key(), fee_key_mint.key()],
        &crate::ID,
    );
    if lp_escrow.key() != &expected_escrow {
        return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
    }
    if !lp_escrow.data_is_empty() {
        return Err(to_program_error(ProtocolError::InvalidAccountDiscriminator));
    }

    let (expected_vault, vault_bump) =
        find_program_address(&[LP_ESCROW_VAULT_SEED, lp_escrow.key()], &crate::ID);
    if escrow_lp_vault.key() != &expected_vault {
        return Err(to_program_error(ProtocolError::InvalidPdaDerivation));
    }
    if !escrow_lp_vault.data_is_empty() {
        return Err(to_program_error(ProtocolError::InvalidAccountDiscriminator));
    }

    // Validate lp_mint & user_lp_token before CPIs.
    let lp_mint_info = read_mint_info(lp_mint, lp_token_program.key())?;
    if lp_mint_info.decimals != pool_lp_decimals {
        return Err(ProgramError::InvalidAccountData);
    }
    let user_lp_info =
        read_token_account_state(user_lp_token)?.ok_or(ProgramError::InvalidAccountData)?;
    if !user_lp_token.is_owned_by(lp_token_program.key()) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    if &user_lp_info.mint != lp_mint.key() || user_lp_info.is_frozen {
        return Err(ProgramError::InvalidAccountData);
    }

    // Validate fee_key_mint state (empty to allocate, OR pre-initialized with supply=0 & authority=lp_escrow).
    let fee_key_mint_is_empty = fee_key_mint.data_is_empty();
    if !fee_key_mint_is_empty {
        let nft_mint_info = read_mint_info(fee_key_mint, nft_token_program.key())?;
        if nft_mint_info.decimals != 0
            || nft_mint_info.supply != 0
            || nft_mint_info.mint_authority != Some(*lp_escrow.key())
            || nft_mint_info.freeze_authority.is_some()
        {
            return Err(ProgramError::InvalidAccountData);
        }
    }

    // Validate fee_key_token_account state before CPIs.
    if !fee_key_token_account.is_owned_by(nft_token_program.key()) {
        return Err(to_program_error(ProtocolError::InvalidAccountOwner));
    }
    if fee_key_token_account.data_len() < SPL_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let fee_key_acct_state = read_token_account_state(fee_key_token_account)?;
    if let Some(info) = fee_key_acct_state {
        if &info.mint != fee_key_mint.key() || info.amount != 0 || info.is_frozen {
            return Err(ProgramError::InvalidAccountData);
        }
    }

    let fee_mode = FeeCollectionMode::from_u8(fee_collection_mode)
        .ok_or(to_program_error(ProtocolError::InvalidFeeRateConfiguration))?;
    let locked_sqrt_k_principal = match fee_mode {
        FeeCollectionMode::Compounding => {
            compute_locked_sqrt_k_principal(ix.lp_amount, r0, r1, pool_lp_supply)
                .map_err(to_program_error)?
        }
        FeeCollectionMode::BothTokens => 0,
        FeeCollectionMode::QuoteOnlyToken0 | FeeCollectionMode::QuoteOnlyToken1 => {
            return Err(to_program_error(ProtocolError::InvalidFeeRateConfiguration));
        }
    };

    // Determine dynamic vault size and rent floors.
    let vault_space = query_vault_account_size(lp_token_program, lp_mint)?;
    let rent = Rent::get()?;
    let escrow_rent = rent.minimum_balance(LpEscrowState::LEN);
    let vault_rent = rent.minimum_balance(vault_space);

    let escrow_bump_seed = [escrow_bump];
    let escrow_seeds = [
        Seed::from(LP_ESCROW_SEED),
        Seed::from(pool_state.key()),
        Seed::from(fee_key_mint.key()),
        Seed::from(&escrow_bump_seed),
    ];
    let escrow_signer = Signer::from(&escrow_seeds);

    let vault_bump_seed = [vault_bump];
    let vault_seeds = [
        Seed::from(LP_ESCROW_VAULT_SEED),
        Seed::from(lp_escrow.key()),
        Seed::from(&vault_bump_seed),
    ];
    let vault_signer = Signer::from(&vault_seeds);

    // 1. Allocate LpEscrowState (256 B).
    system_create_account(
        locker,
        lp_escrow,
        escrow_rent,
        LpEscrowState::LEN as u64,
        &crate::ID,
        core::slice::from_ref(&escrow_signer),
    )?;

    // 2. Allocate and initialize escrow_lp_vault (with ImmutableOwner when Token-2022).
    system_create_account(
        locker,
        escrow_lp_vault,
        vault_rent,
        vault_space as u64,
        lp_token_program.key(),
        core::slice::from_ref(&vault_signer),
    )?;
    if lp_token_program.key() == &SPL_TOKEN_2022_PROGRAM_ID {
        spl_initialize_immutable_owner(lp_token_program, escrow_lp_vault)?;
    }
    spl_initialize_account3(lp_token_program, escrow_lp_vault, lp_mint, lp_escrow.key())?;

    // 3. Allocate & initialize 1-of-1 FeeKeyNft mint if not pre-created by caller.
    if fee_key_mint_is_empty {
        let mint_rent = rent.minimum_balance(SPL_MINT_LEN);
        system_create_account(
            locker,
            fee_key_mint,
            mint_rent,
            SPL_MINT_LEN as u64,
            nft_token_program.key(),
            &[],
        )?;
        spl_initialize_mint2(nft_token_program, fee_key_mint, 0, lp_escrow.key())?;
    }

    // 4. Initialize fee_key_token_account if caller supplied pre-allocated uninitialized token account.
    if fee_key_acct_state.is_none() {
        if nft_token_program.key() == &SPL_TOKEN_2022_PROGRAM_ID
            && fee_key_token_account.data_len() >= T22_IMMUTABLE_OWNER_ACCOUNT_LEN
        {
            spl_initialize_immutable_owner(nft_token_program, fee_key_token_account)?;
        }
        spl_initialize_account3(
            nft_token_program,
            fee_key_token_account,
            fee_key_mint,
            locker.key(),
        )?;
    }

    // 5. Mint 1 Fee Key NFT to locker's token account and immediately revoke MintTokens authority.
    spl_mint_to_checked(
        nft_token_program,
        fee_key_mint,
        fee_key_token_account,
        lp_escrow,
        1,
        0,
        core::slice::from_ref(&escrow_signer),
    )?;
    spl_revoke_mint_authority(
        nft_token_program,
        fee_key_mint,
        lp_escrow,
        core::slice::from_ref(&escrow_signer),
    )?;

    // 6. Transfer lp_amount from user_lp_token into escrow_lp_vault.
    spl_transfer_checked(
        lp_token_program,
        user_lp_token,
        lp_mint,
        escrow_lp_vault,
        locker,
        ix.lp_amount,
        pool_lp_decimals,
        &[],
    )?;

    let received_lp = read_token_account_amount(escrow_lp_vault)?;
    if received_lp == 0 {
        return Err(to_program_error(ProtocolError::ZeroAmount));
    }
    if received_lp != ix.lp_amount {
        return Err(to_program_error(ProtocolError::VaultSolvencyViolation));
    }

    // 7. Populate LpEscrowState and drop mutable borrow before Self-CPI.
    {
        let mut escrow_data = lp_escrow.try_borrow_mut_data()?;
        let escrow =
            LpEscrowState::init_uninitialized_mut(&mut escrow_data).map_err(map_abi_error)?;
        escrow.pool_state = *pool_state.key();
        escrow.fee_key_mint = *fee_key_mint.key();
        escrow.escrow_lp_vault = *escrow_lp_vault.key();
        escrow.vesting_beneficiary = ix.vesting_beneficiary;
        escrow.lock_mode = ix.lock_mode;
        escrow.bump = escrow_bump;
        escrow.vault_bump = vault_bump;
        escrow.version = LpEscrowState::VERSION;
        escrow.initial_locked_lp = received_lp;
        escrow.current_locked_lp = received_lp;
        escrow.unlocked_vested_lp = 0;
        escrow.start_timestamp = now;
        escrow.cliff_timestamp = stored_cliff;
        escrow.end_timestamp = stored_end;
        if fee_mode == FeeCollectionMode::BothTokens {
            escrow.flags = 0;
            escrow.set_pending_both_tokens_fees(0, 0);
        } else {
            escrow.flags = 0;
            escrow.locked_sqrt_k_principal = U128Le::from_u128(locked_sqrt_k_principal);
        }
        escrow.fee_growth_checkpoint_0_x64 = fee_growth_0;
        escrow.fee_growth_checkpoint_1_x64 = fee_growth_1;
        escrow.claimed_fees_token_0 = 0;
        escrow.claimed_fees_token_1 = 0;
    }

    // 8. Emit LpLockEvent (`action = 0`) via lp-escrow Self-CPI.
    let event = LpLockEvent {
        pool_state: *pool_state.key(),
        lp_escrow: *lp_escrow.key(),
        fee_key_mint: *fee_key_mint.key(),
        actor: *locker.key(),
        lp_amount_delta: received_lp,
        remaining_locked_lp: received_lp,
        start_timestamp: now,
        cliff_timestamp: stored_cliff,
        end_timestamp: stored_end,
        timestamp: now,
        slot,
        action: 0,
        lock_mode: ix.lock_mode,
        reserved: [0u8; 6],
    };
    emit_lp_lock_event(event_authority, lp_escrow_program, &event)
}
