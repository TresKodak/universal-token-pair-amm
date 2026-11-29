//! `0x00` `Initialize` instruction (`SPEC.md` §4.1–§4.3, §5.1).

use amm_abi::{
    seeds::{DEFAULT_LP_DECIMALS, FULL_COMPOUNDING_RATE},
    token_program_flags, AmmConfig, AddressingMode, CurveType, FeeCollectionMode, FeeMode,
    InitializeEvent, InitializeIx, PoolState, PoolStatus, ProtocolError, SupportMintBadge,
    VerifiedHookRegistryEntry, EXTENDED_POOL_STATE_SIZE, MAX_OPEN_TIME_FUTURE_SECONDS,
    POOL_AUTHORITY_SEED, POOL_LP_MINT_SEED, POOL_SEED, POOL_STATE_SIZE, POOL_VAULT_SEED,
    SPL_TOKEN_PROGRAM_ID, SUPPORT_MINT_SEED, SYSTEM_PROGRAM_ID, VERIFIED_HOOK_SEED,
};
use amm_math::calculate_initial_liquidity;
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    pubkey::{find_program_address, Pubkey},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{
        ata_create_idempotent, system_create_account, system_transfer, token_initialize_account3,
        token_initialize_immutable_owner, token_initialize_mint2, token_mint_to_checked,
        token_transfer_checked, verify_canonical_ata, ASSOCIATED_TOKEN_PROGRAM_ID,
    },
    error::AmmResult,
    events::{emit_cpi_wire, verify_event_accounts},
    firewall::{inspect_mint, verify_vault_guards},
    state::{init_twap, read_token_account_fields, read_token_amount},
};

/// `0x00` `Initialize` (`SPEC.md` §5.1).
#[inline(never)]
pub fn process(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    initialize_inner(accounts, data).map_err(Into::into)
}

fn initialize_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < 18 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = InitializeIx::decode(data)?;
    let hook_0_len = usize::from(ix.hook_0_accounts_len);
    let hook_1_len = usize::from(ix.hook_1_accounts_len);
    let hook_total = hook_0_len
        .checked_add(hook_1_len)
        .ok_or(ProtocolError::InvalidInstructionDiscriminant)?;
    if accounts.len() < 18 + hook_total {
        return Err(ProtocolError::MissingTransferHookExtraAccounts.into());
    }
    let prefix_len = accounts.len() - 18 - hook_total;
    let meta_accounts = &accounts[18..18 + prefix_len];
    let extra_0 = &accounts[18 + prefix_len..18 + prefix_len + hook_0_len];
    let extra_1 = &accounts[18 + prefix_len + hook_0_len..];

    let creator = &accounts[0];
    let amm_config = &accounts[1];
    let pool_authority = &accounts[2];
    let pool_state = &accounts[3];
    let token_0_mint = &accounts[4];
    let token_1_mint = &accounts[5];
    let lp_mint = &accounts[6];
    let creator_token_0 = &accounts[7];
    let creator_token_1 = &accounts[8];
    let creator_lp_ata = &accounts[9];
    let token_0_vault = &accounts[10];
    let token_1_vault = &accounts[11];
    let token_0_program = &accounts[12];
    let token_1_program = &accounts[13];
    let lp_token_program = &accounts[14];
    let system_program = &accounts[15];
    let event_authority = &accounts[16];
    let universal_amm_program = &accounts[17];

    if !creator.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    if system_program.key() != &SYSTEM_PROGRAM_ID {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    if lp_token_program.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(ProtocolError::InvalidTokenProgram.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;

    // Canonical byte-order mint sorting (`SPEC.md` §4.1: 6004 identical / 6005 inverted).
    amm_abi::validate_canonical_mint_order(token_0_mint.key(), token_1_mint.key())?;

    if ix.init_amount_0 == 0 || ix.init_amount_1 == 0 {
        return Err(ProtocolError::InitLpAmountTooLess.into());
    }

    // Load & validate AmmConfig.
    if !amm_config.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let cfg_snapshot = {
        let cfg_data = amm_config.try_borrow_data()?;
        *AmmConfig::from_bytes(&cfg_data)?
    };
    if cfg_snapshot.disable_create_pool != 0 {
        return Err(ProtocolError::PoolCreationDisabledOnConfig.into());
    }
    if ix.curve_type != CurveType::Cpmm as u8 {
        return Err(ProtocolError::PoolCreationDisabledOnConfig.into());
    }
    let curve_bit = 1u32 << ix.curve_type;
    if (cfg_snapshot.curve_support_mask & curve_bit) == 0 {
        return Err(ProtocolError::PoolCreationDisabledOnConfig.into());
    }
    if ix.creator_fee_rate > cfg_snapshot.default_creator_fee_rate {
        return Err(ProtocolError::InvalidFeeRateConfiguration.into());
    }

    // `AR-M1-008`: accept BothTokens (0, compounding_rate=0) or Compounding (3, 1_000_000);
    // reject QuoteOnlyToken0 (1) and QuoteOnlyToken1 (2) with 6017 in Phase 1.
    let compounding_rate = match FeeCollectionMode::from_u8(ix.fee_collection_mode) {
        Some(FeeCollectionMode::BothTokens) => 0u32,
        Some(FeeCollectionMode::Compounding) => FULL_COMPOUNDING_RATE,
        Some(FeeCollectionMode::QuoteOnlyToken0) | Some(FeeCollectionMode::QuoteOnlyToken1) | None => {
            return Err(ProtocolError::InvalidFeeRateConfiguration.into());
        }
    };

    let clock = Clock::get()?;
    let now = clock.unix_timestamp;
    let max_open = now
        .checked_add(MAX_OPEN_TIME_FUTURE_SECONDS)
        .ok_or(ProtocolError::MathOverflow)?;
    if ix.open_time > max_open {
        return Err(ProtocolError::OpenTimeTooFarInFuture.into());
    }
    let effective_open_time = if ix.open_time <= now {
        now
    } else {
        ix.open_time
    };

    // Dual pool addressing (`SPEC.md` §4.2).
    let nonce_le = ix.pool_nonce.to_le_bytes();
    let pool_bump = match AddressingMode::from_u8(ix.addressing_mode) {
        Some(AddressingMode::CanonicalPda) => {
            let (expected_pool, bump) = find_program_address(
                &[
                    POOL_SEED,
                    &[ix.curve_type],
                    amm_config.key(),
                    token_0_mint.key(),
                    token_1_mint.key(),
                    &nonce_le,
                ],
                &crate::ID,
            );
            if pool_state.key() != &expected_pool {
                return Err(ProtocolError::InvalidPdaDerivation.into());
            }
            bump
        }
        Some(AddressingMode::RandomKeypair) => {
            if ix.pool_nonce != 0 {
                return Err(ProtocolError::InvalidInstructionDiscriminant.into());
            }
            if !pool_state.is_signer() {
                return Err(ProtocolError::MissingPoolKeypairSignature.into());
            }
            0u8
        }
        None => return Err(ProtocolError::InvalidInstructionDiscriminant.into()),
    };

    // Derive & verify pool_authority, lp_mint, and vault PDAs.
    let (expected_auth, authority_bump) =
        find_program_address(&[POOL_AUTHORITY_SEED, pool_state.key()], &crate::ID);
    if pool_authority.key() != &expected_auth {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    let (expected_lp_mint, lp_mint_bump) =
        find_program_address(&[POOL_LP_MINT_SEED, pool_state.key()], &crate::ID);
    if lp_mint.key() != &expected_lp_mint {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    let (expected_v0, v0_bump) = find_program_address(
        &[POOL_VAULT_SEED, pool_state.key(), token_0_mint.key()],
        &crate::ID,
    );
    if token_0_vault.key() != &expected_v0 {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    let (expected_v1, v1_bump) = find_program_address(
        &[POOL_VAULT_SEED, pool_state.key(), token_1_mint.key()],
        &crate::ID,
    );
    if token_1_vault.key() != &expected_v1 {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }

    // Match optional badges / hook registry entries from meta_accounts.
    let badge_0 = find_badge_account(meta_accounts, token_0_mint.key());
    let badge_1 = find_badge_account(meta_accounts, token_1_mint.key());
    let hook_0_reg = find_any_hook_registry(meta_accounts, 0);
    let hook_1_reg = find_any_hook_registry(meta_accounts, 1);

    let sandboxed = ix.sandboxed_hook_opt_in == 1;
    let insp0 = inspect_mint(
        token_0_mint,
        token_0_program,
        badge_0,
        hook_0_reg,
        sandboxed,
        now,
    )?;
    let insp1 = inspect_mint(
        token_1_mint,
        token_1_program,
        badge_1,
        hook_1_reg,
        sandboxed,
        now,
    )?;

    let rent = Rent::get()?;
    let pool_space = if ix.enable_twap == 1 {
        EXTENDED_POOL_STATE_SIZE
    } else {
        POOL_STATE_SIZE
    };
    let pool_rent = rent.minimum_balance(pool_space);

    if pool_state.data_is_empty() {
        if !pool_state.is_owned_by(&SYSTEM_PROGRAM_ID) {
            return Err(ProtocolError::InvalidAccountOwner.into());
        }
        if ix.addressing_mode == AddressingMode::CanonicalPda as u8 {
            let curve_seed = [ix.curve_type];
            let bump_seed = [pool_bump];
            let seeds = [
                Seed::from(POOL_SEED),
                Seed::from(&curve_seed),
                Seed::from(amm_config.key()),
                Seed::from(token_0_mint.key()),
                Seed::from(token_1_mint.key()),
                Seed::from(&nonce_le),
                Seed::from(&bump_seed),
            ];
            let signer = Signer::from(&seeds);
            system_create_account(
                creator,
                pool_state,
                system_program,
                pool_rent,
                pool_space as u64,
                &crate::ID,
                &[signer],
            )?;
        } else {
            system_create_account(
                creator,
                pool_state,
                system_program,
                pool_rent,
                pool_space as u64,
                &crate::ID,
                &[],
            )?;
        }
    } else {
        if !pool_state.is_owned_by(&crate::ID) || pool_state.data_len() != pool_space {
            return Err(ProtocolError::InvalidAccountOwner.into());
        }
        if pool_state.lamports() < pool_rent {
            return Err(ProtocolError::PostSweepRentInvariantFailed.into());
        }
        let existing = pool_state.try_borrow_data()?;
        if existing[0..8] != [0u8; 8] {
            return Err(ProtocolError::InvalidAccountDiscriminator.into());
        }
    }

    // `AR-M1-005`: Create `lp_mint` if empty, OR safely reuse existing 82B zero-supply
    // legacy SPL `lp_mint` PDA if all 7 canonical predicates hold.
    let lp_mint_rent = rent.minimum_balance(82);
    if lp_mint.data_is_empty() {
        if !lp_mint.is_owned_by(&SYSTEM_PROGRAM_ID) {
            return Err(ProtocolError::InvalidAccountOwner.into());
        }
        let bump_seed = [lp_mint_bump];
        let seeds = [
            Seed::from(POOL_LP_MINT_SEED),
            Seed::from(pool_state.key()),
            Seed::from(&bump_seed),
        ];
        let signer = Signer::from(&seeds);
        system_create_account(
            creator,
            lp_mint,
            system_program,
            lp_mint_rent,
            82,
            &SPL_TOKEN_PROGRAM_ID,
            &[signer],
        )?;
        token_initialize_mint2(
            lp_token_program,
            lp_mint,
            DEFAULT_LP_DECIMALS,
            pool_authority.key(),
        )?;
    } else {
        verify_reusable_lp_mint(lp_mint, pool_authority.key())?;
        if lp_mint.lamports() < lp_mint_rent {
            let deficit = lp_mint_rent
                .checked_sub(lp_mint.lamports())
                .ok_or(ProtocolError::MathOverflow)?;
            system_transfer(creator, lp_mint, system_program, deficit)?;
        }
    }

    // Create and initialize token_0_vault & token_1_vault with dynamic Rent::get().
    create_and_init_vault(
        creator,
        pool_state.key(),
        pool_authority.key(),
        token_0_vault,
        token_0_mint,
        token_0_program,
        system_program,
        v0_bump,
        insp0.is_token_2022,
        insp0.required_vault_space,
        &rent,
    )?;
    create_and_init_vault(
        creator,
        pool_state.key(),
        pool_authority.key(),
        token_1_vault,
        token_1_mint,
        token_1_program,
        system_program,
        v1_bump,
        insp1.is_token_2022,
        insp1.required_vault_space,
        &rent,
    )?;

    // Initialize creator_lp_ata if empty (keypair signer OR canonical ATA via ATokenGPv in meta_accounts),
    // or verify an already-existing LP token account owned by creator.
    if creator_lp_ata.data_is_empty() {
        if creator_lp_ata.is_signer() {
            if !creator_lp_ata.is_owned_by(&SYSTEM_PROGRAM_ID) {
                return Err(ProtocolError::InvalidAccountOwner.into());
            }
            let ata_rent = rent.minimum_balance(165);
            system_create_account(
                creator,
                creator_lp_ata,
                system_program,
                ata_rent,
                165,
                &SPL_TOKEN_PROGRAM_ID,
                &[],
            )?;
            token_initialize_account3(
                lp_token_program,
                creator_lp_ata,
                lp_mint,
                creator.key(),
            )?;
        } else {
            verify_canonical_ata(
                creator_lp_ata,
                creator.key(),
                lp_mint.key(),
                &SPL_TOKEN_PROGRAM_ID,
            )?;
            let ata_prog = find_associated_token_program(meta_accounts)
                .ok_or(ProtocolError::InvalidAccountOwner)?;
            ata_create_idempotent(
                creator,
                creator_lp_ata,
                creator,
                lp_mint,
                system_program,
                lp_token_program,
                ata_prog,
            )?;
        }
    } else {
        let (lp_ata_mint, lp_ata_owner, _) =
            read_token_account_fields(creator_lp_ata, &SPL_TOKEN_PROGRAM_ID)?;
        if &lp_ata_mint != lp_mint.key() || &lp_ata_owner != creator.key() {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
    }
    if creator_token_0.key() == token_0_vault.key() || creator_token_1.key() == token_1_vault.key()
    {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }

    // Transfer initial deposits & measure exact net post-TransferFee receipts.
    let pre_v0 = read_token_amount(token_0_vault)?;
    let pre_v1 = read_token_amount(token_1_vault)?;

    token_transfer_checked(
        token_0_program,
        creator_token_0,
        token_0_mint,
        token_0_vault,
        creator,
        ix.init_amount_0,
        insp0.decimals,
        &[],
        extra_0,
    )?;
    token_transfer_checked(
        token_1_program,
        creator_token_1,
        token_1_mint,
        token_1_vault,
        creator,
        ix.init_amount_1,
        insp1.decimals,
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

    // First-depositor anti-inflation lock (`MINIMUM_LIQUIDITY = 1_000`, `6020` on failure).
    let init_liq = calculate_initial_liquidity(net_0, net_1)?;

    // Mint `L_init - 1_000` LP tokens to creator_lp_ata.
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
        creator_lp_ata,
        pool_authority,
        init_liq.user_lp,
        DEFAULT_LP_DECIMALS,
        &[auth_signer],
    )?;

    // Assemble token_program_flags (`SPEC.md` §2.2).
    let mut tp_flags = 0u8;
    if insp0.is_token_2022 {
        tp_flags |= token_program_flags::TOKEN_0_IS_2022;
    }
    if insp1.is_token_2022 {
        tp_flags |= token_program_flags::TOKEN_1_IS_2022;
    }
    if insp0.has_transfer_fee {
        tp_flags |= token_program_flags::TOKEN_0_HAS_TRANSFER_FEE;
    }
    if insp1.has_transfer_fee {
        tp_flags |= token_program_flags::TOKEN_1_HAS_TRANSFER_FEE;
    }
    if insp0.has_active_hook {
        tp_flags |= token_program_flags::TOKEN_0_HAS_ACTIVE_HOOK;
    }
    if insp1.has_active_hook {
        tp_flags |= token_program_flags::TOKEN_1_HAS_ACTIVE_HOOK;
    }
    if insp0.has_badge {
        tp_flags |= token_program_flags::TOKEN_0_HAS_BADGE;
    }
    if insp1.has_badge {
        tp_flags |= token_program_flags::TOKEN_1_HAS_BADGE;
    }

    // Write PoolState & optional TwapExtension.
    {
        let mut pool_data = pool_state.try_borrow_mut_data()?;
        let (pool, twap_opt) = PoolState::init_uninitialized_mut(&mut pool_data)?;
        pool.amm_config = *amm_config.key();
        pool.pool_creator = *creator.key();
        pool.token_0_mint = *token_0_mint.key();
        pool.token_1_mint = *token_1_mint.key();
        pool.token_0_vault = *token_0_vault.key();
        pool.token_1_vault = *token_1_vault.key();
        pool.lp_mint = *lp_mint.key();
        pool.token_0_program = *token_0_program.key();
        pool.token_1_program = *token_1_program.key();

        pool.status = PoolStatus::NORMAL.bits();
        pool.curve_type = ix.curve_type;
        pool.addressing_mode = ix.addressing_mode;
        pool.pool_bump = pool_bump;
        pool.authority_bump = authority_bump;
        pool.mint_0_decimals = insp0.decimals;
        pool.mint_1_decimals = insp1.decimals;
        pool.lp_decimals = DEFAULT_LP_DECIMALS;
        pool.token_program_flags = tp_flags;
        pool.fee_mode = FeeMode::Fixed as u8;
        pool.fee_collection_mode = ix.fee_collection_mode;
        pool.reentrancy_lock = 0;
        pool.pool_nonce = ix.pool_nonce;

        pool.trade_fee_rate = cfg_snapshot.trade_fee_rate;
        pool.protocol_fee_rate = cfg_snapshot.protocol_fee_rate;
        pool.fund_fee_rate = cfg_snapshot.fund_fee_rate;
        pool.creator_fee_rate = ix.creator_fee_rate;
        pool.referral_carveout_rate = cfg_snapshot.referral_carveout_rate;
        pool.compounding_rate = compounding_rate;

        pool.lp_supply = init_liq.total_lp_supply;
        pool.vault_0_amount = net_0;
        pool.vault_1_amount = net_1;
        pool.open_time = effective_open_time;
        pool.created_at = now;
        pool.last_update_slot = clock.slot;

        if let Some(twap) = twap_opt {
            init_twap(twap, net_0, net_1, now, clock.slot)?;
        }
    }

    let ev = InitializeEvent {
        pool_state: *pool_state.key(),
        amm_config: *amm_config.key(),
        pool_creator: *creator.key(),
        token_0_mint: *token_0_mint.key(),
        token_1_mint: *token_1_mint.key(),
        lp_mint: *lp_mint.key(),
        init_amount_0: net_0,
        init_amount_1: net_1,
        lp_minted_to_creator: init_liq.user_lp,
        locked_minimum_lp: init_liq.locked_lp,
        open_time: effective_open_time,
        timestamp: now,
        slot: clock.slot,
        trade_fee_rate: cfg_snapshot.trade_fee_rate,
        protocol_fee_rate: cfg_snapshot.protocol_fee_rate,
        fund_fee_rate: cfg_snapshot.fund_fee_rate,
        creator_fee_rate: ix.creator_fee_rate,
        curve_type: ix.curve_type,
        addressing_mode: ix.addressing_mode,
        mint_0_decimals: insp0.decimals,
        mint_1_decimals: insp1.decimals,
        token_program_flags: tp_flags,
        fee_mode: FeeMode::Fixed as u8,
        fee_collection_mode: ix.fee_collection_mode,
        has_twap: ix.enable_twap,
        pool_nonce: ix.pool_nonce,
        reserved: [0; 6],
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())?;

    Ok(())
}

/// `AR-M1-005` 7-predicate check for safely reusing an existing zero-supply legacy SPL `lp_mint` PDA.
fn verify_reusable_lp_mint(lp_mint: &AccountInfo, pool_authority: &Pubkey) -> AmmResult {
    if !lp_mint.is_owned_by(&SPL_TOKEN_PROGRAM_ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    if lp_mint.data_len() != 82 {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let data = lp_mint.try_borrow_data()?;
    let mint_auth_opt = &data[0..4];
    let mint_auth_key = &data[4..36];
    let supply_bytes = &data[36..44];
    let decimals = data[44];
    let is_initialized = data[45];
    let freeze_auth_opt = &data[46..50];

    if mint_auth_opt != [1, 0, 0, 0]
        || mint_auth_key != pool_authority
        || supply_bytes != [0u8; 8]
        || decimals != DEFAULT_LP_DECIMALS
        || is_initialized != 1
        || freeze_auth_opt != [0u8; 4]
    {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn create_and_init_vault(
    creator: &AccountInfo,
    pool_state_key: &Pubkey,
    pool_authority_key: &Pubkey,
    vault: &AccountInfo,
    mint: &AccountInfo,
    token_program: &AccountInfo,
    system_program: &AccountInfo,
    vault_bump: u8,
    is_token_2022: bool,
    vault_space: usize,
    rent: &Rent,
) -> AmmResult {
    if !vault.data_is_empty() || !vault.is_owned_by(&SYSTEM_PROGRAM_ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let vault_rent = rent.minimum_balance(vault_space);
    let bump_seed = [vault_bump];
    let seeds = [
        Seed::from(POOL_VAULT_SEED),
        Seed::from(pool_state_key),
        Seed::from(mint.key()),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);

    system_create_account(
        creator,
        vault,
        system_program,
        vault_rent,
        vault_space as u64,
        token_program.key(),
        &[signer],
    )?;

    if is_token_2022 {
        token_initialize_immutable_owner(token_program, vault)?;
    }
    token_initialize_account3(token_program, vault, mint, pool_authority_key)?;
    verify_vault_guards(vault, mint, token_program, pool_authority_key, is_token_2022)?;
    Ok(())
}

fn find_badge_account<'a>(
    meta_accounts: &'a [AccountInfo],
    mint_key: &Pubkey,
) -> Option<&'a AccountInfo> {
    if !meta_accounts.iter().any(|a| a.is_owned_by(&crate::ID)) {
        return None;
    }
    let (expected_pda, _) = find_program_address(&[SUPPORT_MINT_SEED, mint_key], &crate::ID);
    for acc in meta_accounts {
        if acc.key() == &expected_pda && acc.is_owned_by(&crate::ID) {
            if let Ok(data) = acc.try_borrow_data() {
                if let Ok(badge) = SupportMintBadge::from_bytes(&data) {
                    if &badge.mint == mint_key {
                        return Some(acc);
                    }
                }
            }
        }
    }
    None
}

fn find_associated_token_program(meta_accounts: &[AccountInfo]) -> Option<&AccountInfo> {
    meta_accounts
        .iter()
        .find(|acc| acc.key() == &ASSOCIATED_TOKEN_PROGRAM_ID)
}

fn find_any_hook_registry(
    meta_accounts: &[AccountInfo],
    nth: usize,
) -> Option<&AccountInfo> {
    let mut seen = 0usize;
    for acc in meta_accounts {
        if acc.is_owned_by(&crate::ID) {
            if let Ok(data) = acc.try_borrow_data() {
                if let Ok(entry) = VerifiedHookRegistryEntry::from_bytes(&data) {
                    let (expected_pda, _) = find_program_address(
                        &[VERIFIED_HOOK_SEED, &entry.hook_program_id],
                        &crate::ID,
                    );
                    if acc.key() == &expected_pda {
                        if seen == nth {
                            return Some(acc);
                        }
                        seen += 1;
                    }
                }
            }
        }
    }
    None
}
