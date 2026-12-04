use amm_abi::{
    AmmConfig, AmmEvent, ClaimLockedFeeIx, CollectExcessLamportsIx, CollectProtocolAndFundFeesIx,
    DepositIx, ExcessLamportsSweptEvent, FeeClaimEvent, InitializeAmmConfigIx, InitializeIx,
    LockLpIx, LpEscrowState, LpLockEvent, PoolState, ProtocolError, SwapBaseInIx, SwapBaseOutIx,
    UnlockVestedLpIx, WithdrawIx, ZapEvent, ZapInIx, ZapOutIx,
    CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED, EVENT_AUTHORITY_SEED,
    LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES, LP_ESCROW_SEED, LP_ESCROW_VAULT_SEED,
    MINIMUM_LIQUIDITY, STATUS_DISABLE_DEPOSIT, STATUS_DISABLE_SWAP, STATUS_DISABLE_WITHDRAW,
    STATUS_EMERGENCY_WITHDRAW_ONLY, ZERO_PUBKEY,
};
use amm_math::{
    calculate_initial_liquidity, calculate_net_received, effective_reserves, isqrt_u256,
    mul_div_floor_u256, solve_zap_in, solve_zap_out, swap_base_input_with_transfer_fees,
    swap_base_output_with_transfer_fees, FeeConfig, TransferFeeConfig, Q64, U256,
};
use litesvm::{
    types::{FailedTransactionMetadata, TransactionMetadata},
    LiteSVM,
};
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_system_interface::instruction as system_ix;
use solana_transaction_error::TransactionError;
use universal_amm_litesvm_tests::{
    build_collect_creator_fee_permissionless_ix, build_collect_protocol_and_fund_fees_ix,
    build_deposit_ix, build_initialize_amm_config_ix, build_initialize_amm_config_ix_with_proof,
    build_initialize_ix, build_swap_base_in_ix, build_swap_base_in_ix_with_extra,
    build_swap_base_out_ix, build_swap_base_out_ix_with_extra, build_update_pool_status_ix,
    build_update_pool_status_ix_with_program_data, build_withdraw_ix, create_account_ix,
    create_ata_and_fund, create_spl_account, create_spl_mint, create_t22_account,
    create_t22_mint_with_transfer_fee, decode_events_from_meta, derive_amm_config_pda, derive_ata,
    derive_canonical_pool_pda, derive_event_authority_pda, derive_lp_mint_pda,
    derive_pool_authority_pda, ix_initialize_account3, ix_initialize_immutable_owner,
    ix_transfer_checked, read_amm_config, read_extended_pool_state, read_mint_supply,
    read_pool_state, read_token_amount, seed_spl_native_mint, seed_token_2022_native_mint,
    seed_universal_amm_program_data, send_tx, send_tx_expect_err, setup_svm_with_both_programs,
    ACCOUNT_IMMUTABLE_OWNER_LEN, ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN, BASE_ACCOUNT_LEN,
    NATIVE_MINT_ID, SPL_MEMO_ID, SPL_TOKEN_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_ID,
    TOKEN_2022_NATIVE_MINT_ID,
};

// ── Shared Test Helpers ──────────────────────────────────────────────────────

fn assert_custom_err(err: FailedTransactionMetadata, expected: ProtocolError) {
    match err.err {
        TransactionError::InstructionError(_, InstructionError::Custom(code)) => {
            assert_eq!(
                code,
                expected.code(),
                "expected {} ({}), got Custom({code}); logs: {:?}",
                expected.name(),
                expected.code(),
                err.meta.logs
            );
        }
        other => panic!(
            "expected Custom({} / {}), got {other:?}; logs: {:?}",
            expected.name(),
            expected.code(),
            err.meta.logs
        ),
    }
}

fn pool_effective_reserves(pool: &PoolState) -> (u64, u64) {
    let r0 = effective_reserves(
        pool.vault_0_amount,
        pool.protocol_fees_token_0,
        pool.fund_fees_token_0,
        pool.creator_fees_token_0,
    )
    .expect("effective_reserves token 0 must not underflow");
    let r1 = effective_reserves(
        pool.vault_1_amount,
        pool.protocol_fees_token_1,
        pool.fund_fees_token_1,
        pool.creator_fees_token_1,
    )
    .expect("effective_reserves token 1 must not underflow");
    (r0, r1)
}

fn pool_fee_config(pool: &PoolState) -> FeeConfig {
    FeeConfig::with_protocol_split(
        pool.trade_fee_rate as u64,
        pool.protocol_fee_rate as u64,
        pool.fund_fee_rate as u64,
        pool.creator_fee_rate as u64,
    )
    .expect("valid FeeConfig from PoolState")
}

fn pool_sqrt_k(pool: &PoolState) -> u128 {
    let (r0, r1) = pool_effective_reserves(pool);
    let prod = (r0 as u128)
        .checked_mul(r1 as u128)
        .expect("reserve product fits u128");
    isqrt_u256(U256::from_u128(prod))
        .as_u128()
        .expect("sqrt_k fits u128")
}

fn set_clock_timestamp(svm: &mut LiteSVM, unix_timestamp: i64) {
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = unix_timestamp;
    clock.slot = clock.slot.saturating_add(1);
    svm.set_sysvar::<Clock>(&clock);
}

fn advance_clock(svm: &mut LiteSVM, delta_sec: i64, delta_slot: u64) {
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp += delta_sec;
    clock.slot = clock.slot.saturating_add(delta_slot);
    svm.set_sysvar::<Clock>(&clock);
}

fn derive_lp_escrow_pda(pool_state: &Address, fee_key_mint: &Address) -> (Address, u8) {
    let program_id = Address::new_from_array(lp_escrow::ID);
    Address::find_program_address(
        &[LP_ESCROW_SEED, pool_state.as_ref(), fee_key_mint.as_ref()],
        &program_id,
    )
}

fn derive_escrow_lp_vault_pda(lp_escrow: &Address) -> (Address, u8) {
    let program_id = Address::new_from_array(lp_escrow::ID);
    Address::find_program_address(&[LP_ESCROW_VAULT_SEED, lp_escrow.as_ref()], &program_id)
}

fn derive_lp_escrow_event_authority_pda() -> (Address, u8) {
    let program_id = Address::new_from_array(lp_escrow::ID);
    Address::find_program_address(&[EVENT_AUTHORITY_SEED], &program_id)
}

fn read_lp_escrow_state(svm: &LiteSVM, lp_escrow: &Address) -> LpEscrowState {
    let acc = svm
        .get_account(lp_escrow)
        .expect("LpEscrowState account must exist");
    *LpEscrowState::from_bytes(&acc.data).expect("valid LpEscrowState bytes")
}

// ── Instruction Builders (Zap, Lock & Earn, CollectExcessLamports) ───────────

fn build_zap_in_ix(
    user: &Address,
    pool_state: &Address,
    user_input_token: &Address,
    user_lp_token: &Address,
    pool: &PoolState,
    args: ZapInIx,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    let (input_mint, input_program) = if args.input_side == 0 {
        (pool.token_0_mint, pool.token_0_program)
    } else {
        (pool.token_1_mint, pool.token_1_program)
    };

    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*user, true),
            AccountMeta::new_readonly(pool_authority, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new(Address::new_from_array(pool.lp_mint), false),
            AccountMeta::new(*user_input_token, false),
            AccountMeta::new(*user_lp_token, false),
            AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
            AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
            AccountMeta::new_readonly(Address::new_from_array(input_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(input_program), false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: args.encode().to_vec(),
    }
}

fn build_zap_out_ix(
    user: &Address,
    pool_state: &Address,
    user_output_token: &Address,
    user_lp_token: &Address,
    pool: &PoolState,
    args: ZapOutIx,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    let (output_mint, output_program) = if args.output_side == 0 {
        (pool.token_0_mint, pool.token_0_program)
    } else {
        (pool.token_1_mint, pool.token_1_program)
    };

    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*user, true),
            AccountMeta::new_readonly(pool_authority, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new(Address::new_from_array(pool.lp_mint), false),
            AccountMeta::new(*user_output_token, false),
            AccountMeta::new(*user_lp_token, false),
            AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
            AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
            AccountMeta::new_readonly(Address::new_from_array(output_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(output_program), false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: args.encode().to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_lock_lp_ix(
    locker: &Address,
    pool_state: &Address,
    fee_key_mint: &Address,
    fee_key_token_account: &Address,
    user_lp_token: &Address,
    lp_mint: &Address,
    nft_token_program: &Address,
    args: LockLpIx,
) -> Instruction {
    let (lp_escrow, _) = derive_lp_escrow_pda(pool_state, fee_key_mint);
    let (escrow_lp_vault, _) = derive_escrow_lp_vault_pda(&lp_escrow);
    let (event_authority, _) = derive_lp_escrow_event_authority_pda();
    let program_id = Address::new_from_array(lp_escrow::ID);

    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(*locker, true),
            AccountMeta::new_readonly(*pool_state, false),
            AccountMeta::new(lp_escrow, false),
            AccountMeta::new(*fee_key_mint, true),
            AccountMeta::new(*fee_key_token_account, false),
            AccountMeta::new(*user_lp_token, false),
            AccountMeta::new(escrow_lp_vault, false),
            AccountMeta::new_readonly(*lp_mint, false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(*nft_token_program, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: args.encode().to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_claim_locked_fee_ix(
    fee_key_holder: &Address,
    fee_key_token_account: &Address,
    pool_state: &Address,
    lp_escrow: &Address,
    escrow_lp_vault: &Address,
    pool: &PoolState,
    recipient_token_0: &Address,
    recipient_token_1: &Address,
    max_lp_fee_shares: u64,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (amm_event_authority, _) = derive_event_authority_pda();
    let amm_program_id = Address::new_from_array(universal_amm::ID);
    let escrow_program_id = Address::new_from_array(lp_escrow::ID);

    Instruction {
        program_id: escrow_program_id,
        accounts: vec![
            AccountMeta::new_readonly(*fee_key_holder, true),
            AccountMeta::new_readonly(*fee_key_token_account, false),
            AccountMeta::new_readonly(pool_authority, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new(*lp_escrow, false),
            AccountMeta::new(*escrow_lp_vault, false),
            AccountMeta::new(Address::new_from_array(pool.lp_mint), false),
            AccountMeta::new(*recipient_token_0, false),
            AccountMeta::new(*recipient_token_1, false),
            AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
            AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_program), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_program), false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(amm_event_authority, false),
            AccountMeta::new_readonly(amm_program_id, false),
        ],
        data: ClaimLockedFeeIx::new(max_lp_fee_shares, 0, 0)
            .encode()
            .to_vec(),
    }
}

fn build_unlock_vested_lp_ix(
    vesting_beneficiary: &Address,
    pool_state: &Address,
    lp_escrow: &Address,
    escrow_lp_vault: &Address,
    beneficiary_lp_token: &Address,
    lp_mint: &Address,
    max_unlock_lp: u64,
) -> Instruction {
    let (event_authority, _) = derive_lp_escrow_event_authority_pda();
    let program_id = Address::new_from_array(lp_escrow::ID);

    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*vesting_beneficiary, true),
            AccountMeta::new_readonly(*pool_state, false),
            AccountMeta::new(*lp_escrow, false),
            AccountMeta::new(*escrow_lp_vault, false),
            AccountMeta::new(*beneficiary_lp_token, false),
            AccountMeta::new_readonly(*lp_mint, false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: UnlockVestedLpIx::new(max_unlock_lp).encode().to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_collect_excess_lamports_ix(
    program_id: &Address,
    ops_authority: &Address,
    amm_config: &Address,
    amm_config_writable: bool,
    recipient: &Address,
    pool_state: &Address,
    pool_state_writable: bool,
    target_account: &Address,
    token_program: &Address,
    event_authority: &Address,
    account_shape: u8,
    scratch_and_mint: Option<(&Address, &Address)>,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let config_meta = if amm_config_writable {
        AccountMeta::new(*amm_config, false)
    } else {
        AccountMeta::new_readonly(*amm_config, false)
    };
    let pool_meta = if pool_state_writable {
        AccountMeta::new(*pool_state, false)
    } else {
        AccountMeta::new_readonly(*pool_state, false)
    };

    let mut accounts = vec![
        AccountMeta::new_readonly(*ops_authority, true),
        config_meta,
        AccountMeta::new(*recipient, false),
        pool_meta,
        AccountMeta::new_readonly(pool_authority, false),
        AccountMeta::new(*target_account, false),
        AccountMeta::new_readonly(*token_program, false),
        AccountMeta::new_readonly(*event_authority, false),
        AccountMeta::new_readonly(*program_id, false),
    ];
    if let Some((scratch, native_mint)) = scratch_and_mint {
        accounts.push(AccountMeta::new(*scratch, false));
        accounts.push(AccountMeta::new_readonly(*native_mint, false));
    }

    Instruction {
        program_id: *program_id,
        accounts,
        data: CollectExcessLamportsIx::new(account_shape)
            .encode()
            .to_vec(),
    }
}

fn ix_t22_enable_memo_transfer(account: &Address, owner: &Address) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![30, 0], // MemoTransferExtension::Enable
    }
}

fn create_t22_memo_transfer_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    owner: &Keypair,
    with_transfer_fee: bool,
) -> Keypair {
    let dst = Keypair::new();
    let base_len = if with_transfer_fee {
        ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN
    } else {
        ACCOUNT_IMMUTABLE_OWNER_LEN
    };
    let len = base_len + 5; // + 4B TLV header + 1B MemoTransfer
    let rent = svm.get_sysvar::<Rent>().minimum_balance(len);
    send_tx(
        svm,
        payer,
        &[&dst, owner],
        &[
            create_account_ix(
                &payer.pubkey(),
                &dst.pubkey(),
                rent,
                len as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &dst.pubkey()),
            ix_initialize_account3(&TOKEN_2022_ID, &dst.pubkey(), mint, &owner.pubkey()),
            ix_t22_enable_memo_transfer(&dst.pubkey(), &owner.pubkey()),
        ],
    );
    dst
}

// ── Unified Pool Fixture Builder ─────────────────────────────────────────────

struct M2PoolFixture {
    svm: LiteSVM,
    universal_amm_id: Address,
    lp_escrow_id: Address,
    payer: Keypair,
    upgrade_authority: Keypair,
    ops_authority: Keypair,
    emergency_pause_authority: Keypair,
    protocol_owner: Keypair,
    fund_owner: Keypair,
    program_data: Address,
    amm_config: Address,
    mint_0: Address,
    mint_1: Address,
    prog_0: Address,
    prog_1: Address,
    pool_state: Address,
    lp_mint: Address,
    creator_0: Address,
    creator_1: Address,
    creator_lp: Address,
}

impl M2PoolFixture {
    #[allow(clippy::too_many_arguments)]
    fn new_token_pair(
        t22_0_fee: Option<(u16, u64)>,
        t22_1_fee: Option<(u16, u64)>,
        trade_fee_rate: u32,
        protocol_fee_rate: u32,
        fund_fee_rate: u32,
        creator_fee_rate: u32,
        fee_collection_mode: u8,
        enable_twap: u8,
        init_0: u64,
        init_1: u64,
    ) -> Self {
        let (mut svm, universal_amm_id, lp_escrow_id) = setup_svm_with_both_programs();
        let payer = Keypair::new();
        let upgrade_authority = Keypair::new();
        let ops_authority = Keypair::new();
        let emergency_pause_authority = Keypair::new();
        let protocol_owner = Keypair::new();
        let fund_owner = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&upgrade_authority.pubkey(), 10 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&ops_authority.pubkey(), 10 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&emergency_pause_authority.pubkey(), 10 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&fund_owner.pubkey(), LAMPORTS_PER_SOL).unwrap();
        set_clock_timestamp(&mut svm, 1_785_000_000);

        let program_data =
            seed_universal_amm_program_data(&mut svm, Some(&upgrade_authority.pubkey()));
        let (amm_config, _) = derive_amm_config_pda(0);
        let cfg_meta = send_tx(
            &mut svm,
            &upgrade_authority,
            &[],
            &[build_initialize_amm_config_ix_with_proof(
                &upgrade_authority.pubkey(),
                &ops_authority.pubkey(),
                &program_data,
                &amm_config,
                &protocol_owner.pubkey(),
                &fund_owner.pubkey(),
                &emergency_pause_authority.pubkey(),
                InitializeAmmConfigIx::new(
                    0,
                    0,
                    trade_fee_rate,
                    protocol_fee_rate,
                    fund_fee_rate,
                    creator_fee_rate,
                    200_000,
                    1,
                    0,
                ),
            )],
        );
        let cfg_events = decode_events_from_meta(&cfg_meta);
        assert_eq!(cfg_events.len(), 1);
        match cfg_events[0] {
            AmmEvent::AmmConfigInitialized(ev) => {
                assert_eq!(ev.amm_config, amm_config.to_bytes());
                assert_eq!(ev.authority, upgrade_authority.pubkey().to_bytes());
                assert_eq!(ev.ops_authority, ops_authority.pubkey().to_bytes());
                assert_eq!(
                    ev.protocol_fee_recipient,
                    protocol_owner.pubkey().to_bytes()
                );
                assert_eq!(ev.fund_fee_recipient, fund_owner.pubkey().to_bytes());
                assert_eq!(
                    ev.emergency_pause_authority,
                    emergency_pause_authority.pubkey().to_bytes()
                );
                assert_eq!(ev.trade_fee_rate, trade_fee_rate);
                assert_eq!(ev.index, 0);
                assert_eq!(ev.authority_class, 1);
            }
            other => panic!("expected AmmConfigInitializedEvent, got {other:?}"),
        }

        let make_mint = |svm: &mut LiteSVM, fee: Option<(u16, u64)>| -> (Keypair, Address) {
            match fee {
                Some((bps, cap)) => (
                    create_t22_mint_with_transfer_fee(svm, &payer, &payer.pubkey(), 6, bps, cap),
                    TOKEN_2022_ID,
                ),
                None => (
                    create_spl_mint(svm, &payer, &payer.pubkey(), 6),
                    SPL_TOKEN_ID,
                ),
            }
        };

        let (m0_kp, p0, m1_kp, p1) = loop {
            let (ka, pa) = make_mint(&mut svm, t22_0_fee);
            let (kb, pb) = make_mint(&mut svm, t22_1_fee);
            if ka.pubkey().to_bytes() < kb.pubkey().to_bytes() {
                break (ka, pa, kb, pb);
            }
            if t22_0_fee == t22_1_fee && kb.pubkey().to_bytes() < ka.pubkey().to_bytes() {
                break (kb, pb, ka, pa);
            }
        };

        let mint_0 = m0_kp.pubkey();
        let mint_1 = m1_kp.pubkey();
        let (pool_state, _) = derive_canonical_pool_pda(0, &amm_config, &mint_0, &mint_1, 0);
        let (lp_mint, _) = derive_lp_mint_pda(&pool_state);

        let fund_amount = init_0.max(init_1).saturating_mul(10_000);
        let creator_0 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &mint_0,
            &p0,
            Some(&payer),
            fund_amount,
            6,
        );
        let creator_1 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &mint_1,
            &p1,
            Some(&payer),
            fund_amount,
            6,
        );
        let creator_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);

        send_tx(
            &mut svm,
            &payer,
            &[],
            &[build_initialize_ix(
                &payer.pubkey(),
                &amm_config,
                &pool_state,
                false,
                &mint_0,
                &mint_1,
                &creator_0,
                &creator_1,
                &creator_lp,
                &p0,
                &p1,
                InitializeIx::new(
                    0,
                    0,
                    fee_collection_mode,
                    enable_twap,
                    0,
                    0,
                    0,
                    0,
                    creator_fee_rate,
                    init_0,
                    init_1,
                    0,
                ),
            )],
        );

        Self {
            svm,
            universal_amm_id,
            lp_escrow_id,
            payer,
            upgrade_authority,
            ops_authority,
            emergency_pause_authority,
            protocol_owner,
            fund_owner,
            program_data,
            amm_config,
            mint_0,
            mint_1,
            prog_0: p0,
            prog_1: p1,
            pool_state,
            lp_mint,
            creator_0,
            creator_1,
            creator_lp,
        }
    }

    fn setup_user(&mut self, amount_0: u64, amount_1: u64) -> (Keypair, Address, Address, Address) {
        let user = Keypair::new();
        self.svm
            .airdrop(&user.pubkey(), 5 * LAMPORTS_PER_SOL)
            .unwrap();
        let u0 = create_ata_and_fund(
            &mut self.svm,
            &self.payer,
            &user.pubkey(),
            &self.mint_0,
            &self.prog_0,
            if amount_0 > 0 {
                Some(&self.payer)
            } else {
                None
            },
            amount_0,
            6,
        );
        let u1 = create_ata_and_fund(
            &mut self.svm,
            &self.payer,
            &user.pubkey(),
            &self.mint_1,
            &self.prog_1,
            if amount_1 > 0 {
                Some(&self.payer)
            } else {
                None
            },
            amount_1,
            6,
        );
        let ulp = create_ata_and_fund(
            &mut self.svm,
            &self.payer,
            &user.pubkey(),
            &self.lp_mint,
            &SPL_TOKEN_ID,
            None,
            0,
            9,
        );
        (user, u0, u1, ulp)
    }

    fn lock_lp_as_payer(
        &mut self,
        nft_program: &Address,
        args: LockLpIx,
    ) -> (Keypair, Address, Address, Address, TransactionMetadata) {
        let fee_key_mint = Keypair::new();
        let (lp_escrow, _) = derive_lp_escrow_pda(&self.pool_state, &fee_key_mint.pubkey());
        let (escrow_lp_vault, _) = derive_escrow_lp_vault_pda(&lp_escrow);
        let fee_key_acc = Keypair::new();
        let acc_len = if nft_program == &TOKEN_2022_ID {
            ACCOUNT_IMMUTABLE_OWNER_LEN
        } else {
            BASE_ACCOUNT_LEN
        };
        let rent = self.svm.get_sysvar::<Rent>().minimum_balance(acc_len);
        let create_acc = create_account_ix(
            &self.payer.pubkey(),
            &fee_key_acc.pubkey(),
            rent,
            acc_len as u64,
            nft_program,
        );
        let lock_ix = build_lock_lp_ix(
            &self.payer.pubkey(),
            &self.pool_state,
            &fee_key_mint.pubkey(),
            &fee_key_acc.pubkey(),
            &self.creator_lp,
            &self.lp_mint,
            nft_program,
            args,
        );
        let meta = send_tx(
            &mut self.svm,
            &self.payer,
            &[&fee_key_mint, &fee_key_acc],
            &[create_acc, lock_ix],
        );
        (
            fee_key_mint,
            fee_key_acc.pubkey(),
            lp_escrow,
            escrow_lp_vault,
            meta,
        )
    }
}

fn setup_wsol_pool(
    is_token_2022_wsol: bool,
) -> (
    LiteSVM,
    Address,
    Keypair,
    Keypair,
    Keypair,
    Address,
    Address,
    Address,
    Address,
    Address,
) {
    let (mut svm, universal_amm_id, _) = setup_svm_with_both_programs();
    seed_spl_native_mint(&mut svm);
    seed_token_2022_native_mint(&mut svm);

    let payer = Keypair::new();
    let ops_authority = Keypair::new();
    let protocol_owner = Keypair::new();
    let fund_owner = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100 * LAMPORTS_PER_SOL)
        .unwrap();
    svm.airdrop(&ops_authority.pubkey(), 10 * LAMPORTS_PER_SOL)
        .unwrap();
    svm.airdrop(&fund_owner.pubkey(), LAMPORTS_PER_SOL).unwrap();
    set_clock_timestamp(&mut svm, 1_785_000_000);

    seed_universal_amm_program_data(&mut svm, Some(&ops_authority.pubkey()));
    let (amm_config, _) = derive_amm_config_pda(0);
    let cfg_meta = send_tx(
        &mut svm,
        &ops_authority,
        &[],
        &[build_initialize_amm_config_ix(
            &ops_authority.pubkey(),
            &amm_config,
            &protocol_owner.pubkey(),
            &fund_owner.pubkey(),
            &ops_authority.pubkey(),
            InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 1_000, 200_000, 1, 0),
        )],
    );
    assert!(matches!(
        decode_events_from_meta(&cfg_meta).as_slice(),
        [AmmEvent::AmmConfigInitialized(ev)]
            if ev.amm_config == amm_config.to_bytes()
                && ev.ops_authority == ops_authority.pubkey().to_bytes()
                && ev.authority_class == 1
                && ev.index == 0
    ));

    let (wsol_mint, wsol_prog) = if is_token_2022_wsol {
        (TOKEN_2022_NATIVE_MINT_ID, TOKEN_2022_ID)
    } else {
        (NATIVE_MINT_ID, SPL_TOKEN_ID)
    };
    let other_mint = create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6);
    let (mint_0, prog_0, mint_1, prog_1, wsol_is_0) =
        if wsol_mint.to_bytes() < other_mint.pubkey().to_bytes() {
            (
                wsol_mint,
                wsol_prog,
                other_mint.pubkey(),
                SPL_TOKEN_ID,
                true,
            )
        } else {
            (
                other_mint.pubkey(),
                SPL_TOKEN_ID,
                wsol_mint,
                wsol_prog,
                false,
            )
        };

    let wsol_init_amount = 5 * LAMPORTS_PER_SOL;
    let creator_wsol = if is_token_2022_wsol {
        let acc = create_t22_account(&mut svm, &payer, &wsol_mint, &payer.pubkey(), false);
        send_tx(
            &mut svm,
            &payer,
            &[],
            &[
                system_ix::transfer(&payer.pubkey(), &acc.pubkey(), wsol_init_amount),
                Instruction {
                    program_id: TOKEN_2022_ID,
                    accounts: vec![AccountMeta::new(acc.pubkey(), false)],
                    data: vec![17],
                },
            ],
        );
        acc.pubkey()
    } else {
        let acc = create_spl_account(&mut svm, &payer, &wsol_mint, &payer.pubkey());
        send_tx(
            &mut svm,
            &payer,
            &[],
            &[
                system_ix::transfer(&payer.pubkey(), &acc.pubkey(), wsol_init_amount),
                Instruction {
                    program_id: SPL_TOKEN_ID,
                    accounts: vec![AccountMeta::new(acc.pubkey(), false)],
                    data: vec![17],
                },
            ],
        );
        acc.pubkey()
    };
    let creator_other = create_ata_and_fund(
        &mut svm,
        &payer,
        &payer.pubkey(),
        &other_mint.pubkey(),
        &SPL_TOKEN_ID,
        Some(&payer),
        10_000_000_000,
        6,
    );

    let (pool_state, _) = derive_canonical_pool_pda(0, &amm_config, &mint_0, &mint_1, 0);
    let lp_mint = derive_lp_mint_pda(&pool_state).0;
    let creator_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);
    let (c0, c1, init_0, init_1) = if wsol_is_0 {
        (creator_wsol, creator_other, wsol_init_amount, 1_000_000_000)
    } else {
        (creator_other, creator_wsol, 1_000_000_000, wsol_init_amount)
    };

    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_initialize_ix(
            &payer.pubkey(),
            &amm_config,
            &pool_state,
            false,
            &mint_0,
            &mint_1,
            &c0,
            &c1,
            &creator_lp,
            &prog_0,
            &prog_1,
            InitializeIx::new(0, 0, 0, 0, 0, 0, 0, 0, 1_000, init_0, init_1, 0),
        )],
    );

    let pool = read_pool_state(&svm, &pool_state);
    let wsol_vault = if wsol_is_0 {
        Address::new_from_array(pool.token_0_vault)
    } else {
        Address::new_from_array(pool.token_1_vault)
    };

    (
        svm,
        universal_amm_id,
        payer,
        ops_authority,
        fund_owner,
        amm_config,
        pool_state,
        wsol_vault,
        wsol_mint,
        wsol_prog,
    )
}

fn assert_vault_solvency_and_reserves_preserved(
    svm: &LiteSVM,
    pool_state: &Address,
    vault: &Address,
    is_token_0: bool,
    pre_pool: &PoolState,
    pre_vault_raw: u64,
) {
    let vault_acc = svm
        .get_account(vault)
        .expect("canonical vault must remain open after rent sweep");
    let post_raw = read_token_amount(svm, vault);
    assert_eq!(
        post_raw, pre_vault_raw,
        "canonical vault raw token balance must be bit-for-bit preserved"
    );

    let post_pool = read_pool_state(svm, pool_state);
    assert_eq!(post_pool.vault_0_amount, pre_pool.vault_0_amount);
    assert_eq!(post_pool.vault_1_amount, pre_pool.vault_1_amount);

    let tracked_side = if is_token_0 {
        post_pool.vault_0_amount
    } else {
        post_pool.vault_1_amount
    };
    assert!(
        post_raw >= tracked_side,
        "vault solvency invariant failed: raw={post_raw} < tracked={tracked_side}"
    );
    assert_eq!(
        pool_effective_reserves(&post_pool),
        pool_effective_reserves(pre_pool),
        "effective_reserves must be bit-for-bit preserved after rent sweep"
    );

    let min_rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(vault_acc.data.len());
    assert!(
        vault_acc.lamports >= min_rent,
        "vault lamports ({}) fell below dynamic rent floor ({min_rent})",
        vault_acc.lamports
    );
}

// ── Bullet 1: CPMM Seed + Taxed Swaps + ZapIn + ZapOut 0-Diff Parity ─────────

#[test]
fn m2_bullet_1_cpmm_seed_taxed_swaps_zap_in_and_zap_out_parity() {
    let bps_0 = 200u16;
    let cap_0 = 500_000u64;
    let bps_1 = 150u16;
    let cap_1 = 500_000u64;
    let init_0 = 100_000_000u64;
    let init_1 = 200_000_000u64;

    let mut fx = M2PoolFixture::new_token_pair(
        Some((bps_0, cap_0)),
        Some((bps_1, cap_1)),
        2_500,   // 0.25% swap fee
        120_000, // 12% of trade fee -> protocol
        80_000,  // 8% of trade fee -> fund
        500,     // 0.05% independent creator fee
        3,       // Compounding
        1,       // TWAP enabled
        init_0,
        init_1,
    );

    let tax_0 = TransferFeeConfig::new(bps_0, cap_0).unwrap();
    let tax_1 = TransferFeeConfig::new(bps_1, cap_1).unwrap();

    // 1. Verify initial seed math parity against `amm_math::calculate_initial_liquidity`.
    let (pool_seeded, twap_seeded) = read_extended_pool_state(&fx.svm, &fx.pool_state);
    let net_seed_0 = calculate_net_received(init_0, &tax_0).unwrap();
    let net_seed_1 = calculate_net_received(init_1, &tax_1).unwrap();
    let expected_init = calculate_initial_liquidity(net_seed_0, net_seed_1).unwrap();
    assert_eq!(pool_seeded.vault_0_amount, net_seed_0);
    assert_eq!(pool_seeded.vault_1_amount, net_seed_1);
    assert_eq!(pool_seeded.lp_supply, expected_init.total_lp_supply);
    assert_eq!(
        read_token_amount(&fx.svm, &fx.creator_lp),
        expected_init.user_lp
    );
    assert_eq!(
        read_mint_supply(&fx.svm, &fx.lp_mint) + MINIMUM_LIQUIDITY,
        pool_seeded.lp_supply
    );
    assert_eq!(twap_seeded.observation_cardinality, 1);

    let fee_cfg = pool_fee_config(&pool_seeded);
    let (trader, t0, t1, tlp) = fx.setup_user(50_000_000, 50_000_000);

    // 2. Taxed SwapBaseIn (0 -> 1) + exact 1-unit slippage boundary (6026).
    advance_clock(&mut fx.svm, 20, 10);
    let swap_in_gross = 10_000_000u64;
    let (r0_pre_in, r1_pre_in) = pool_effective_reserves(&pool_seeded);
    let q_in = swap_base_input_with_transfer_fees(
        swap_in_gross,
        r0_pre_in,
        r1_pre_in,
        &fee_cfg,
        &tax_0,
        &tax_1,
    )
    .unwrap();

    let bad_swap_in = build_swap_base_in_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t0,
        &t1,
        true,
        &pool_seeded,
        None,
        SwapBaseInIx::new(swap_in_gross, q_in.net_user_amount_out + 1, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut fx.svm, &trader, &[], &[bad_swap_in]),
        ProtocolError::SlippageExceeded,
    );

    let pre_t0 = read_token_amount(&fx.svm, &t0);
    let pre_t1 = read_token_amount(&fx.svm, &t1);
    let ok_swap_in = build_swap_base_in_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t0,
        &t1,
        true,
        &pool_seeded,
        None,
        SwapBaseInIx::new(swap_in_gross, q_in.net_user_amount_out, 0, 0, 0),
    );
    let meta_in = send_tx(&mut fx.svm, &trader, &[], &[ok_swap_in]);
    let swap_in_cu = meta_in.compute_units_consumed;

    assert_eq!(pre_t0 - read_token_amount(&fx.svm, &t0), swap_in_gross);
    assert_eq!(
        read_token_amount(&fx.svm, &t1) - pre_t1,
        q_in.net_user_amount_out
    );

    let pool_after_in = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(
        pool_after_in.protocol_fees_token_0 - pool_seeded.protocol_fees_token_0,
        q_in.swap.protocol_fee
    );
    assert_eq!(
        pool_after_in.fund_fees_token_0 - pool_seeded.fund_fees_token_0,
        q_in.swap.fund_fee
    );
    assert_eq!(
        pool_after_in.creator_fees_token_0 - pool_seeded.creator_fees_token_0,
        q_in.swap.creator_fee
    );
    assert_eq!(
        pool_effective_reserves(&pool_after_in),
        (q_in.swap.new_reserve_in, q_in.swap.new_reserve_out)
    );
    assert!(matches!(
        decode_events_from_meta(&meta_in).as_slice(),
        [AmmEvent::Swap(ev)] if ev.gross_amount_in == q_in.gross_amount_in
            && ev.net_amount_in == q_in.gross_amount_in - q_in.inbound_transfer_fee
            && ev.gross_amount_out == q_in.swap.amount_out
            && ev.net_amount_out == q_in.net_user_amount_out
            && ev.inbound_transfer_fee == q_in.inbound_transfer_fee
            && ev.outbound_transfer_fee == q_in.outbound_transfer_fee
            && ev.trade_fee == q_in.swap.trade_fee + q_in.swap.protocol_fee + q_in.swap.fund_fee
            && ev.protocol_fee == q_in.swap.protocol_fee
            && ev.fund_fee == q_in.swap.fund_fee
            && ev.creator_fee == q_in.swap.creator_fee
    ));

    // 3. Taxed SwapBaseOut (1 -> 0) + exact 1-unit slippage boundary (6026).
    advance_clock(&mut fx.svm, 20, 10);
    let desired_net_out = 3_000_000u64;
    let (r0_pre_out, r1_pre_out) = pool_effective_reserves(&pool_after_in);
    let q_out = swap_base_output_with_transfer_fees(
        desired_net_out,
        r1_pre_out,
        r0_pre_out,
        &fee_cfg,
        &tax_1,
        &tax_0,
    )
    .unwrap();

    let bad_swap_out = build_swap_base_out_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t1,
        &t0,
        false,
        &pool_after_in,
        None,
        SwapBaseOutIx::new(q_out.gross_user_amount_in - 1, desired_net_out, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut fx.svm, &trader, &[], &[bad_swap_out]),
        ProtocolError::SlippageExceeded,
    );

    let pre_t0_b = read_token_amount(&fx.svm, &t0);
    let pre_t1_b = read_token_amount(&fx.svm, &t1);
    let ok_swap_out = build_swap_base_out_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t1,
        &t0,
        false,
        &pool_after_in,
        None,
        SwapBaseOutIx::new(q_out.gross_user_amount_in, desired_net_out, 0, 0, 0),
    );
    let meta_out = send_tx(&mut fx.svm, &trader, &[], &[ok_swap_out]);
    let swap_out_cu = meta_out.compute_units_consumed;

    assert_eq!(
        pre_t1_b - read_token_amount(&fx.svm, &t1),
        q_out.gross_user_amount_in
    );
    assert_eq!(
        read_token_amount(&fx.svm, &t0) - pre_t0_b,
        q_out.net_user_amount_out
    );

    let pool_after_out = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(
        pool_after_out.protocol_fees_token_1 - pool_after_in.protocol_fees_token_1,
        q_out.swap.protocol_fee
    );
    assert_eq!(
        pool_after_out.fund_fees_token_1 - pool_after_in.fund_fees_token_1,
        q_out.swap.fund_fee
    );
    assert_eq!(
        pool_after_out.creator_fees_token_1 - pool_after_in.creator_fees_token_1,
        q_out.swap.creator_fee
    );
    assert_eq!(
        pool_effective_reserves(&pool_after_out),
        (q_out.swap.new_reserve_out, q_out.swap.new_reserve_in)
    );

    // 4. Single-asset ZapIn (side 0) + exact 1-unit slippage boundary (6026) + paired Vault 1 0 delta.
    advance_clock(&mut fx.svm, 20, 10);
    let zap_in_gross = 20_000_000u64;
    let (r0_pre_zi, r1_pre_zi) = pool_effective_reserves(&pool_after_out);
    let q_zi = solve_zap_in(
        zap_in_gross,
        r0_pre_zi,
        r1_pre_zi,
        pool_after_out.lp_supply,
        &fee_cfg,
        &tax_0,
    )
    .unwrap();

    let bad_zap_in = build_zap_in_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t0,
        &tlp,
        &pool_after_out,
        ZapInIx::new(0, zap_in_gross, q_zi.lp_minted + 1),
    );
    assert_custom_err(
        send_tx_expect_err(&mut fx.svm, &trader, &[], &[bad_zap_in]),
        ProtocolError::SlippageExceeded,
    );

    let v1_addr = Address::new_from_array(pool_after_out.token_1_vault);
    let pre_v1_zi = read_token_amount(&fx.svm, &v1_addr);
    let pre_t0_zi = read_token_amount(&fx.svm, &t0);
    let pre_t1_zi = read_token_amount(&fx.svm, &t1);
    let ok_zap_in = build_zap_in_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t0,
        &tlp,
        &pool_after_out,
        ZapInIx::new(0, zap_in_gross, q_zi.lp_minted),
    );
    let meta_zi = send_tx(&mut fx.svm, &trader, &[], &[ok_zap_in]);
    let zap_in_cu = meta_zi.compute_units_consumed;

    let pool_after_zi = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(
        read_token_amount(&fx.svm, &v1_addr),
        pre_v1_zi,
        "paired Vault 1 must experience exact 0 delta on side-0 ZapIn"
    );
    assert_eq!(pre_t0_zi - read_token_amount(&fx.svm, &t0), zap_in_gross);
    assert_eq!(read_token_amount(&fx.svm, &t1), pre_t1_zi);
    assert_eq!(read_token_amount(&fx.svm, &tlp), q_zi.lp_minted);
    assert_eq!(pool_after_zi.lp_supply, q_zi.new_lp_supply);
    assert_eq!(
        read_mint_supply(&fx.svm, &fx.lp_mint) + MINIMUM_LIQUIDITY,
        pool_after_zi.lp_supply
    );
    assert_eq!(
        pool_after_zi.protocol_fees_token_0 - pool_after_out.protocol_fees_token_0,
        q_zi.virtual_swap.protocol_fee
    );
    assert_eq!(
        pool_after_zi.fund_fees_token_0 - pool_after_out.fund_fees_token_0,
        q_zi.virtual_swap.fund_fee
    );
    assert_eq!(
        pool_after_zi.creator_fees_token_0 - pool_after_out.creator_fees_token_0,
        q_zi.virtual_swap.creator_fee
    );
    assert_eq!(
        pool_effective_reserves(&pool_after_zi),
        (q_zi.new_reserve_in, q_zi.new_reserve_out)
    );
    assert!(matches!(
        decode_events_from_meta(&meta_zi).as_slice(),
        [AmmEvent::Zap(ZapEvent {
            zap_direction: 0,
            token_side: 0,
            gross_token_amount,
            net_token_amount,
            lp_tokens_delta,
            transfer_fee,
            post_reserve_0,
            post_reserve_1,
            post_lp_supply,
            ..
        })] if *gross_token_amount == zap_in_gross
            && *net_token_amount == q_zi.net_amount_in
            && *lp_tokens_delta == q_zi.lp_minted
            && *transfer_fee == q_zi.inbound_transfer_fee
            && *post_reserve_0 == q_zi.new_reserve_in
            && *post_reserve_1 == q_zi.new_reserve_out
            && *post_lp_supply == q_zi.new_lp_supply
    ));

    // 5. Symmetric ZapOut (side 1) + exact 1-unit slippage boundary (6026) + paired Vault 0 0 delta.
    advance_clock(&mut fx.svm, 20, 10);
    let lp_burn = q_zi.lp_minted;
    let (r0_pre_zo, r1_pre_zo) = pool_effective_reserves(&pool_after_zi);
    let q_zo = solve_zap_out(
        lp_burn,
        r1_pre_zo,
        r0_pre_zo,
        pool_after_zi.lp_supply,
        &fee_cfg,
        &tax_1,
    )
    .unwrap();

    let bad_zap_out = build_zap_out_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t1,
        &tlp,
        &pool_after_zi,
        ZapOutIx::new(1, lp_burn, q_zo.net_amount_out + 1),
    );
    assert_custom_err(
        send_tx_expect_err(&mut fx.svm, &trader, &[], &[bad_zap_out]),
        ProtocolError::SlippageExceeded,
    );

    let v0_addr = Address::new_from_array(pool_after_zi.token_0_vault);
    let pre_v0_zo = read_token_amount(&fx.svm, &v0_addr);
    let pre_t0_zo = read_token_amount(&fx.svm, &t0);
    let pre_t1_zo = read_token_amount(&fx.svm, &t1);
    let ok_zap_out = build_zap_out_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t1,
        &tlp,
        &pool_after_zi,
        ZapOutIx::new(1, lp_burn, q_zo.net_amount_out),
    );
    let meta_zo = send_tx(&mut fx.svm, &trader, &[], &[ok_zap_out]);
    let zap_out_cu = meta_zo.compute_units_consumed;

    let pool_after_zo = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(
        read_token_amount(&fx.svm, &v0_addr),
        pre_v0_zo,
        "paired Vault 0 must experience exact 0 delta on side-1 ZapOut"
    );
    assert_eq!(read_token_amount(&fx.svm, &t0), pre_t0_zo);
    assert_eq!(
        read_token_amount(&fx.svm, &t1) - pre_t1_zo,
        q_zo.net_amount_out
    );
    assert_eq!(read_token_amount(&fx.svm, &tlp), 0);
    assert_eq!(pool_after_zo.lp_supply, q_zo.new_lp_supply);
    assert_eq!(
        read_mint_supply(&fx.svm, &fx.lp_mint) + MINIMUM_LIQUIDITY,
        pool_after_zo.lp_supply
    );
    assert_eq!(
        pool_after_zo.protocol_fees_token_0 - pool_after_zi.protocol_fees_token_0,
        q_zo.protocol_fee_paired
    );
    assert_eq!(
        pool_after_zo.fund_fees_token_0 - pool_after_zi.fund_fees_token_0,
        q_zo.fund_fee_paired
    );
    assert_eq!(
        pool_after_zo.creator_fees_token_0 - pool_after_zi.creator_fees_token_0,
        q_zo.creator_fee_paired
    );
    assert_eq!(
        pool_effective_reserves(&pool_after_zo),
        (q_zo.new_reserve_paired, q_zo.new_reserve_desired)
    );
    assert!(matches!(
        decode_events_from_meta(&meta_zo).as_slice(),
        [AmmEvent::Zap(ZapEvent {
            zap_direction: 1,
            token_side: 1,
            gross_token_amount,
            net_token_amount,
            lp_tokens_delta,
            transfer_fee,
            post_reserve_0,
            post_reserve_1,
            post_lp_supply,
            ..
        })] if *gross_token_amount == q_zo.gross_amount_out
            && *net_token_amount == q_zo.net_amount_out
            && *lp_tokens_delta == lp_burn
            && *transfer_fee == q_zo.outbound_transfer_fee
            && *post_reserve_0 == q_zo.new_reserve_paired
            && *post_reserve_1 == q_zo.new_reserve_desired
            && *post_lp_supply == q_zo.new_lp_supply
    ));

    // 6. Claim protocol, fund, and creator fee buckets and verify effective_reserves invariance.
    let proto_0 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &fx.protocol_owner.pubkey(),
        &fx.mint_0,
        &fx.prog_0,
        None,
        0,
        6,
    );
    let proto_1 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &fx.protocol_owner.pubkey(),
        &fx.mint_1,
        &fx.prog_1,
        None,
        0,
        6,
    );
    let fund_0 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &fx.fund_owner.pubkey(),
        &fx.mint_0,
        &fx.prog_0,
        None,
        0,
        6,
    );
    let fund_1 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &fx.fund_owner.pubkey(),
        &fx.mint_1,
        &fx.prog_1,
        None,
        0,
        6,
    );
    send_tx(
        &mut fx.svm,
        &fx.ops_authority,
        &[],
        &[build_collect_protocol_and_fund_fees_ix(
            &fx.ops_authority.pubkey(),
            &fx.amm_config,
            &fx.pool_state,
            &pool_after_zo,
            &proto_0,
            &proto_1,
            &fund_0,
            &fund_1,
            CollectProtocolAndFundFeesIx::new(0, u64::MAX, u64::MAX, 0, 0),
        )],
    );
    let pool_after_pf = read_pool_state(&fx.svm, &fx.pool_state);
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[build_collect_creator_fee_permissionless_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &pool_after_pf,
            &fx.creator_0,
            &fx.creator_1,
        )],
    );

    let pool_final = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(pool_final.protocol_fees_token_0, 0);
    assert_eq!(pool_final.protocol_fees_token_1, 0);
    assert_eq!(pool_final.fund_fees_token_0, 0);
    assert_eq!(pool_final.fund_fees_token_1, 0);
    assert_eq!(pool_final.creator_fees_token_0, 0);
    assert_eq!(pool_final.creator_fees_token_1, 0);
    assert_eq!(
        pool_effective_reserves(&pool_final),
        (q_zo.new_reserve_paired, q_zo.new_reserve_desired)
    );

    // 7. TransferFeeConfig + MemoTransfer single-transfer delivery with trailing [READ] SPL_MEMO_ID.
    advance_clock(&mut fx.svm, 20, 10);
    let memo_dst =
        create_t22_memo_transfer_account(&mut fx.svm, &fx.payer, &fx.mint_1, &trader, true);
    let memo_meta = AccountMeta::new_readonly(SPL_MEMO_ID, false);
    assert!(!memo_meta.is_writable);

    let no_memo_ix = build_swap_base_in_ix(
        &trader.pubkey(),
        &fx.pool_state,
        &t0,
        &memo_dst.pubkey(),
        true,
        &pool_final,
        None,
        SwapBaseInIx::new(2_000_000, 1, 0, 0, 0),
    );
    let err_no_memo = send_tx_expect_err(&mut fx.svm, &trader, &[], &[no_memo_ix]);
    assert!(
        matches!(
            err_no_memo.err,
            TransactionError::InstructionError(_, InstructionError::Custom(36))
        ),
        "expected NoMemo Custom(36), got {:?}",
        err_no_memo.err
    );

    let (r0_memo_in, r1_memo_in) = pool_effective_reserves(&pool_final);
    let memo_in_gross = 2_000_000u64;
    let q_memo_in = swap_base_input_with_transfer_fees(
        memo_in_gross,
        r0_memo_in,
        r1_memo_in,
        &fee_cfg,
        &tax_0,
        &tax_1,
    )
    .unwrap();
    assert_custom_err(
        send_tx_expect_err(
            &mut fx.svm,
            &trader,
            &[],
            &[build_swap_base_in_ix_with_extra(
                &trader.pubkey(),
                &fx.pool_state,
                &t0,
                &memo_dst.pubkey(),
                true,
                &pool_final,
                None,
                SwapBaseInIx::new(memo_in_gross, q_memo_in.net_user_amount_out + 1, 0, 0, 0),
                std::slice::from_ref(&memo_meta),
            )],
        ),
        ProtocolError::SlippageExceeded,
    );

    let pre_memo_dst_in = read_token_amount(&fx.svm, &memo_dst.pubkey());
    let memo_in_ix = build_swap_base_in_ix_with_extra(
        &trader.pubkey(),
        &fx.pool_state,
        &t0,
        &memo_dst.pubkey(),
        true,
        &pool_final,
        None,
        SwapBaseInIx::new(memo_in_gross, q_memo_in.net_user_amount_out, 0, 0, 0),
        std::slice::from_ref(&memo_meta),
    );
    assert!(
        memo_in_ix
            .accounts
            .last()
            .is_some_and(|m| m.pubkey == SPL_MEMO_ID && !m.is_writable),
        "trailing SPL_MEMO_ID must be strictly read-only"
    );
    let meta_memo_in = send_tx(&mut fx.svm, &trader, &[], &[memo_in_ix]);
    assert_eq!(
        read_token_amount(&fx.svm, &memo_dst.pubkey()) - pre_memo_dst_in,
        q_memo_in.net_user_amount_out
    );
    assert!(matches!(
        decode_events_from_meta(&meta_memo_in).as_slice(),
        [AmmEvent::Swap(ev)]
            if ev.net_amount_out == q_memo_in.net_user_amount_out
                && ev.outbound_transfer_fee == q_memo_in.outbound_transfer_fee
    ));

    advance_clock(&mut fx.svm, 20, 10);
    let pool_after_memo_in = read_pool_state(&fx.svm, &fx.pool_state);
    let (r0_memo_out, r1_memo_out) = pool_effective_reserves(&pool_after_memo_in);
    let target_memo_out = 1_500_000u64;
    let q_memo_out = swap_base_output_with_transfer_fees(
        target_memo_out,
        r0_memo_out,
        r1_memo_out,
        &fee_cfg,
        &tax_0,
        &tax_1,
    )
    .unwrap();
    let pre_memo_dst_out = read_token_amount(&fx.svm, &memo_dst.pubkey());
    let memo_out_ix = build_swap_base_out_ix_with_extra(
        &trader.pubkey(),
        &fx.pool_state,
        &t0,
        &memo_dst.pubkey(),
        true,
        &pool_after_memo_in,
        None,
        SwapBaseOutIx::new(q_memo_out.gross_user_amount_in, target_memo_out, 0, 0, 0),
        std::slice::from_ref(&memo_meta),
    );
    let meta_memo_out = send_tx(&mut fx.svm, &trader, &[], &[memo_out_ix]);
    let received_memo_out = read_token_amount(&fx.svm, &memo_dst.pubkey()) - pre_memo_dst_out;
    assert!(received_memo_out >= target_memo_out);
    assert_eq!(received_memo_out, q_memo_out.net_user_amount_out);
    assert!(matches!(
        decode_events_from_meta(&meta_memo_out).as_slice(),
        [AmmEvent::Swap(ev)]
            if ev.net_amount_out == q_memo_out.net_user_amount_out
                && ev.outbound_transfer_fee == q_memo_out.outbound_transfer_fee
    ));

    println!(
        "[M2-EXIT B1 CU] SwapBaseIn={swap_in_cu}, SwapBaseOut={swap_out_cu}, ZapIn={zap_in_cu}, ZapOut={zap_out_cu}"
    );
}

// ── Bullet 2: Lock LP + FeeKeyNft Transfer + Dual-Order Fee Claim & Vesting ─

#[test]
fn m2_bullet_2_lock_lp_fee_key_nft_transfer_and_dual_order_claims() {
    struct OrderRun {
        mid_principal_lp: u64,
        full_principal_lp: u64,
        fee_0_claimed: u64,
        fee_1_claimed: u64,
        lock_cu: u64,
        claim_cu: u64,
        unlock_cu: u64,
    }

    fn run_vesting_order(claim_first: bool) -> OrderRun {
        let mut fx = M2PoolFixture::new_token_pair(
            None,
            None,
            40_000, // 4% compounding swap fee
            0,
            0,
            0,
            3, // Compounding
            0,
            1_000_000_000,
            1_000_000_000,
        );

        let fee_holder = Keypair::new();
        let beneficiary = Keypair::new();
        fx.svm
            .airdrop(&fee_holder.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();
        fx.svm
            .airdrop(&beneficiary.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();

        let pool0 = read_pool_state(&fx.svm, &fx.pool_state);
        let ben_lp_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &beneficiary.pubkey(),
            &fx.lp_mint,
            &SPL_TOKEN_ID,
            None,
            0,
            pool0.lp_decimals,
        );
        let fee_0_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_holder.pubkey(),
            &fx.mint_0,
            &fx.prog_0,
            None,
            0,
            6,
        );
        let fee_1_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_holder.pubkey(),
            &fx.mint_1,
            &fx.prog_1,
            None,
            0,
            6,
        );

        let start = fx.svm.get_sysvar::<Clock>().unix_timestamp;
        let cliff = start + 1_000;
        let end = start + 2_000;
        let initial_locked = 100_000_000u64;

        let (fee_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, lock_meta) = fx
            .lock_lp_as_payer(
                &SPL_TOKEN_ID,
                LockLpIx::new(
                    1,
                    initial_locked,
                    cliff,
                    end,
                    beneficiary.pubkey().to_bytes(),
                ),
            );
        let lock_cu = lock_meta.compute_units_consumed;
        assert!(matches!(
            decode_events_from_meta(&lock_meta).as_slice(),
            [AmmEvent::LpLock(LpLockEvent {
                action: 0,
                lock_mode: 1,
                lp_amount_delta,
                ..
            })] if *lp_amount_delta == initial_locked
        ));

        // Transfer 1-of-1 FeeKeyNft to distinct `fee_holder`.
        let fee_holder_nft_acc = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_holder.pubkey(),
            &fee_mint.pubkey(),
            &SPL_TOKEN_ID,
            None,
            0,
            0,
        );
        send_tx(
            &mut fx.svm,
            &fx.payer,
            &[],
            &[ix_transfer_checked(
                &SPL_TOKEN_ID,
                &locker_nft_acc,
                &fee_mint.pubkey(),
                &fee_holder_nft_acc,
                &fx.payer.pubkey(),
                1,
                0,
            )],
        );

        // Pre-cliff unlock MUST revert VestingCliffNotReached (6071).
        set_clock_timestamp(&mut fx.svm, cliff - 1);
        let pre_cliff_ix = build_unlock_vested_lp_ix(
            &beneficiary.pubkey(),
            &fx.pool_state,
            &lp_escrow,
            &escrow_lp_vault,
            &ben_lp_ata,
            &fx.lp_mint,
            u64::MAX,
        );
        assert_custom_err(
            send_tx_expect_err(&mut fx.svm, &fx.payer, &[&beneficiary], &[pre_cliff_ix]),
            ProtocolError::VestingCliffNotReached,
        );

        // Original locker MUST be rejected on ClaimLockedFee after NFT transfer (6073).
        let stolen_claim_ix = build_claim_locked_fee_ix(
            &fx.payer.pubkey(),
            &locker_nft_acc,
            &fx.pool_state,
            &lp_escrow,
            &escrow_lp_vault,
            &pool0,
            &fx.creator_0,
            &fx.creator_1,
            u64::MAX,
        );
        assert_custom_err(
            send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[stolen_claim_ix]),
            ProtocolError::InvalidFeeKeyNftHolder,
        );

        // Compound pool swap fees to >= 4x sqrt(k).
        let target_sqrt_k = pool_sqrt_k(&pool0) * 4;
        let mut iter = 0usize;
        while pool_sqrt_k(&read_pool_state(&fx.svm, &fx.pool_state)) < target_sqrt_k {
            assert!(iter < 120, "pool failed to compound 4x within 120 swaps");
            let p1 = read_pool_state(&fx.svm, &fx.pool_state);
            send_tx(
                &mut fx.svm,
                &fx.payer,
                &[],
                &[build_swap_base_in_ix(
                    &fx.payer.pubkey(),
                    &fx.pool_state,
                    &fx.creator_0,
                    &fx.creator_1,
                    true,
                    &p1,
                    None,
                    SwapBaseInIx::new(p1.vault_0_amount * 15, 1, 0, 0, 0),
                )],
            );
            let p2 = read_pool_state(&fx.svm, &fx.pool_state);
            send_tx(
                &mut fx.svm,
                &fx.payer,
                &[],
                &[build_swap_base_in_ix(
                    &fx.payer.pubkey(),
                    &fx.pool_state,
                    &fx.creator_1,
                    &fx.creator_0,
                    false,
                    &p2,
                    None,
                    SwapBaseInIx::new(p2.vault_1_amount * 15, 1, 0, 0, 0),
                )],
            );
            iter += 1;
        }

        // Advance to exact 50% vesting timestamp (cliff = start + 1_000, end = start + 2_000).
        set_clock_timestamp(&mut fx.svm, start + 1_000);

        let do_claim = |fx: &mut M2PoolFixture| -> TransactionMetadata {
            let p = read_pool_state(&fx.svm, &fx.pool_state);
            let ix = build_claim_locked_fee_ix(
                &fee_holder.pubkey(),
                &fee_holder_nft_acc,
                &fx.pool_state,
                &lp_escrow,
                &escrow_lp_vault,
                &p,
                &fee_0_ata,
                &fee_1_ata,
                u64::MAX,
            );
            send_tx(&mut fx.svm, &fx.payer, &[&fee_holder], &[ix])
        };
        let do_unlock = |fx: &mut M2PoolFixture| -> TransactionMetadata {
            let ix = build_unlock_vested_lp_ix(
                &beneficiary.pubkey(),
                &fx.pool_state,
                &lp_escrow,
                &escrow_lp_vault,
                &ben_lp_ata,
                &fx.lp_mint,
                u64::MAX,
            );
            send_tx(&mut fx.svm, &fx.payer, &[&beneficiary], &[ix])
        };

        let (claim_meta_mid, unlock_meta_mid) = if claim_first {
            let cm = do_claim(&mut fx);
            assert_eq!(read_token_amount(&fx.svm, &ben_lp_ata), 0);
            let um = do_unlock(&mut fx);
            (cm, um)
        } else {
            let um = do_unlock(&mut fx);
            let cm = do_claim(&mut fx);
            (cm, um)
        };
        assert!(matches!(
            decode_events_from_meta(&claim_meta_mid).as_slice(),
            [AmmEvent::FeeClaim(FeeClaimEvent {
                claim_kind: 0,
                recipient,
                ..
            })] if *recipient == fee_holder.pubkey().to_bytes()
        ));

        let mid_principal_lp = read_token_amount(&fx.svm, &ben_lp_ata);

        // Advance past full vesting end_timestamp and finalize both actors.
        set_clock_timestamp(&mut fx.svm, end + 10);
        do_unlock(&mut fx);
        if read_token_amount(&fx.svm, &escrow_lp_vault) > 0 {
            do_claim(&mut fx);
        }

        let final_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
        assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), 0);
        assert_eq!(final_escrow.current_locked_lp, 0);
        assert_eq!(final_escrow.unlocked_vested_lp, initial_locked);
        assert_eq!(final_escrow.locked_sqrt_k_principal.to_u128(), 0);

        OrderRun {
            mid_principal_lp,
            full_principal_lp: read_token_amount(&fx.svm, &ben_lp_ata),
            fee_0_claimed: read_token_amount(&fx.svm, &fee_0_ata),
            fee_1_claimed: read_token_amount(&fx.svm, &fee_1_ata),
            lock_cu,
            claim_cu: claim_meta_mid.compute_units_consumed,
            unlock_cu: unlock_meta_mid.compute_units_consumed,
        }
    }

    let order_a = run_vesting_order(true);
    let order_b = run_vesting_order(false);

    // AR-M1-006: both orders yield identical scheduled principal entitlement (~12.5M mid, ~25M full)
    // and equivalent fee ownership for the new FeeKeyNft holder.
    assert!(
        order_a.mid_principal_lp.abs_diff(order_b.mid_principal_lp) <= 1,
        "mid-vesting principal must match across orders: {} vs {}",
        order_a.mid_principal_lp,
        order_b.mid_principal_lp
    );
    assert!(
        order_a
            .full_principal_lp
            .abs_diff(order_b.full_principal_lp)
            <= 2,
        "full principal must match across orders: {} vs {}",
        order_a.full_principal_lp,
        order_b.full_principal_lp
    );
    assert!(
        order_a.mid_principal_lp > 10_000_000 && order_a.mid_principal_lp < 15_000_000,
        "expected ~12.5M LP at 50% vesting, got {}",
        order_a.mid_principal_lp
    );
    assert!(
        order_a.full_principal_lp > 22_000_000 && order_a.full_principal_lp < 28_000_000,
        "expected ~25M full principal LP, got {}",
        order_a.full_principal_lp
    );
    assert!(order_a.fee_0_claimed > 0 && order_a.fee_1_claimed > 0);
    assert!(order_b.fee_0_claimed > 0 && order_b.fee_1_claimed > 0);
    assert!(
        order_a.fee_0_claimed.abs_diff(order_b.fee_0_claimed)
            <= order_a.fee_0_claimed / 1_000 + 100
            && order_a.fee_1_claimed.abs_diff(order_b.fee_1_claimed)
                <= order_a.fee_1_claimed / 1_000 + 100,
        "fee ownership must match across orders: ({}, {}) vs ({}, {})",
        order_a.fee_0_claimed,
        order_a.fee_1_claimed,
        order_b.fee_0_claimed,
        order_b.fee_1_claimed
    );

    println!(
        "[M2-EXIT B2 CU] LockLp={}, ClaimLockedFee(A/B)={}/{}, UnlockVestedLp(A/B)={}/{}",
        order_a.lock_cu, order_a.claim_cu, order_b.claim_cu, order_a.unlock_cu, order_b.unlock_cu
    );
}

// ── Bullet 3: Rent Recovery Across Shape 0, Shape 1, Legacy & T22 wSOL ───────

#[test]
fn m2_bullet_3_rent_recovery_legacy_spl_and_token_2022_wsol() {
    let step5_rent = Rent::with_lamports_per_byte(696);
    let (amm_ev_auth, _) = derive_event_authority_pda();
    let (esc_ev_auth, _) = derive_lp_escrow_event_authority_pda();

    // 1. Shape 0 state sweep (PoolState, AmmConfig, LpEscrowState) + Shape 1 Token-2022 non-native (opcode 38).
    let mut fx = M2PoolFixture::new_token_pair(
        Some((0, 0)),
        None,
        2_500,
        120_000,
        80_000,
        1_000,
        0,
        1, // extended TWAP PoolState (1,152 B)
        1_000_000_000,
        1_000_000_000,
    );
    let (_fee_mint, _fee_acc, lp_escrow, _escrow_lp_vault, _) =
        fx.lock_lp_as_payer(&SPL_TOKEN_ID, LockLpIx::new(0, 50_000, 0, 0, ZERO_PUBKEY));

    let pre_pool_state = read_pool_state(&fx.svm, &fx.pool_state);
    let (t22_vault, t22_is_0) = if fx.prog_0 == TOKEN_2022_ID {
        (Address::new_from_array(pre_pool_state.token_0_vault), true)
    } else {
        (Address::new_from_array(pre_pool_state.token_1_vault), false)
    };
    let pre_t22_raw = read_token_amount(&fx.svm, &t22_vault);

    let donation = 250_000u64;
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[
            system_ix::transfer(&fx.payer.pubkey(), &fx.pool_state, donation),
            system_ix::transfer(&fx.payer.pubkey(), &fx.amm_config, donation),
            system_ix::transfer(&fx.payer.pubkey(), &lp_escrow, donation),
            system_ix::transfer(&fx.payer.pubkey(), &t22_vault, donation),
        ],
    );
    fx.svm.set_sysvar::<Rent>(&step5_rent);

    // Shape 0: PoolState (1,152 B)
    let pool_min = step5_rent.minimum_balance(1_152);
    let pool_pre_lamports = fx.svm.get_account(&fx.pool_state).unwrap().lamports;
    let rec_pre_0 = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let meta_s0_pool = send_tx(
        &mut fx.svm,
        &fx.ops_authority,
        &[],
        &[build_collect_excess_lamports_ix(
            &fx.universal_amm_id,
            &fx.ops_authority.pubkey(),
            &fx.amm_config,
            false,
            &fx.fund_owner.pubkey(),
            &fx.pool_state,
            true,
            &fx.pool_state,
            &SPL_TOKEN_ID,
            &amm_ev_auth,
            0,
            None,
        )],
    );
    assert_eq!(
        fx.svm.get_account(&fx.pool_state).unwrap().lamports,
        pool_min
    );
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre_0,
        pool_pre_lamports - pool_min
    );

    // Shape 0: AmmConfig (256 B)
    let cfg_min = step5_rent.minimum_balance(AmmConfig::LEN);
    let cfg_pre_lamports = fx.svm.get_account(&fx.amm_config).unwrap().lamports;
    let rec_pre_cfg = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let meta_s0_cfg = send_tx(
        &mut fx.svm,
        &fx.ops_authority,
        &[],
        &[build_collect_excess_lamports_ix(
            &fx.universal_amm_id,
            &fx.ops_authority.pubkey(),
            &fx.amm_config,
            true,
            &fx.fund_owner.pubkey(),
            &fx.pool_state,
            false,
            &fx.amm_config,
            &SPL_TOKEN_ID,
            &amm_ev_auth,
            0,
            None,
        )],
    );
    assert_eq!(
        fx.svm.get_account(&fx.amm_config).unwrap().lamports,
        cfg_min
    );
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre_cfg,
        cfg_pre_lamports - cfg_min
    );

    // Shape 0: LpEscrowState (256 B via lp-escrow 0x0A)
    let esc_min = step5_rent.minimum_balance(LpEscrowState::LEN);
    let esc_pre_lamports = fx.svm.get_account(&lp_escrow).unwrap().lamports;
    let rec_pre_esc = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let meta_s0_esc = send_tx(
        &mut fx.svm,
        &fx.ops_authority,
        &[],
        &[build_collect_excess_lamports_ix(
            &fx.lp_escrow_id,
            &fx.ops_authority.pubkey(),
            &fx.amm_config,
            false,
            &fx.fund_owner.pubkey(),
            &fx.pool_state,
            false,
            &lp_escrow,
            &SPL_TOKEN_ID,
            &esc_ev_auth,
            0,
            None,
        )],
    );
    assert_eq!(fx.svm.get_account(&lp_escrow).unwrap().lamports, esc_min);
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre_esc,
        esc_pre_lamports - esc_min
    );

    // Shape 1: Token-2022 non-native WithdrawExcessLamports (opcode 38)
    let t22_min = step5_rent.minimum_balance(fx.svm.get_account(&t22_vault).unwrap().data.len());
    let t22_pre_lamports = fx.svm.get_account(&t22_vault).unwrap().lamports;
    let rec_pre_t22 = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let meta_s1_t22 = send_tx(
        &mut fx.svm,
        &fx.ops_authority,
        &[],
        &[build_collect_excess_lamports_ix(
            &fx.universal_amm_id,
            &fx.ops_authority.pubkey(),
            &fx.amm_config,
            false,
            &fx.fund_owner.pubkey(),
            &fx.pool_state,
            false,
            &t22_vault,
            &TOKEN_2022_ID,
            &amm_ev_auth,
            1,
            None,
        )],
    );
    assert_eq!(fx.svm.get_account(&t22_vault).unwrap().lamports, t22_min);
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre_t22,
        t22_pre_lamports - t22_min
    );
    assert!(matches!(
        decode_events_from_meta(&meta_s1_t22).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 1,
            lamports_swept,
            ..
        })] if *lamports_swept == t22_pre_lamports - t22_min
    ));
    assert_vault_solvency_and_reserves_preserved(
        &fx.svm,
        &fx.pool_state,
        &t22_vault,
        t22_is_0,
        &pre_pool_state,
        pre_t22_raw,
    );

    // 1b. Shape 1 pre-dispatch legacy-SPL capability gate (flag == 0 -> Ok(()), 0 inner CPIs).
    let spl_non_native_vault = if fx.prog_0 == SPL_TOKEN_ID {
        Address::new_from_array(pre_pool_state.token_0_vault)
    } else {
        Address::new_from_array(pre_pool_state.token_1_vault)
    };
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[system_ix::transfer(
            &fx.payer.pubkey(),
            &spl_non_native_vault,
            donation,
        )],
    );
    assert!(!read_amm_config(&fx.svm, &fx.amm_config).has_legacy_spl_ptoken_withdraw_excess());
    let pre_spl_nn_bal = read_token_amount(&fx.svm, &spl_non_native_vault);
    let pre_spl_nn_lamports = fx.svm.get_account(&spl_non_native_vault).unwrap().lamports;
    let rec_pre_spl_nn = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let gate_ix = build_collect_excess_lamports_ix(
        &fx.universal_amm_id,
        &fx.ops_authority.pubkey(),
        &fx.amm_config,
        false,
        &fx.fund_owner.pubkey(),
        &fx.pool_state,
        false,
        &spl_non_native_vault,
        &SPL_TOKEN_ID,
        &amm_ev_auth,
        1,
        None,
    );
    let gate_meta = send_tx(
        &mut fx.svm,
        &fx.ops_authority,
        &[],
        std::slice::from_ref(&gate_ix),
    );
    assert!(
        gate_meta.inner_instructions[0].is_empty(),
        "gated legacy SPL Shape 1 must emit zero inner CPIs"
    );
    assert!(decode_events_from_meta(&gate_meta).is_empty());
    assert_eq!(
        fx.svm.get_account(&spl_non_native_vault).unwrap().lamports,
        pre_spl_nn_lamports
    );
    assert_eq!(
        read_token_amount(&fx.svm, &spl_non_native_vault),
        pre_spl_nn_bal
    );
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports,
        rec_pre_spl_nn
    );

    // Flip CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED -> passes gate and reaches stock spl_token Custom(12).
    {
        let mut cfg_acc = fx.svm.get_account(&fx.amm_config).unwrap();
        let cur = u32::from_le_bytes(cfg_acc.data[12..16].try_into().unwrap());
        let updated = cur | (CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED << 8);
        cfg_acc.data[12..16].copy_from_slice(&updated.to_le_bytes());
        fx.svm.set_account(fx.amm_config, cfg_acc).unwrap();
    }
    assert!(read_amm_config(&fx.svm, &fx.amm_config).has_legacy_spl_ptoken_withdraw_excess());
    let spl_gate_open_err = send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[gate_ix]);
    assert_eq!(
        spl_gate_open_err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(12))
    );

    // 2. Shape 2: Legacy SPL wSOL (`So11111111111111111111111111111111111111112`)
    let (
        mut svm_spl,
        amm_id_spl,
        payer_spl,
        ops_spl,
        fund_spl,
        cfg_spl,
        pool_spl,
        vault_spl,
        mint_spl,
        prog_spl,
    ) = setup_wsol_pool(false);
    assert_eq!(mint_spl, NATIVE_MINT_ID);
    assert_eq!(prog_spl, SPL_TOKEN_ID);
    let (pool_auth_spl, _) = derive_pool_authority_pda(&pool_spl);
    let pre_pool_spl = read_pool_state(&svm_spl, &pool_spl);
    let spl_is_0 = pre_pool_spl.token_0_vault == vault_spl.to_bytes();
    let pre_raw_spl = read_token_amount(&svm_spl, &vault_spl);

    // Shape 1 on native wSOL MUST revert 6076 (NativeVaultRequiresSyncUnwrap).
    assert_custom_err(
        send_tx_expect_err(
            &mut svm_spl,
            &ops_spl,
            &[],
            &[build_collect_excess_lamports_ix(
                &amm_id_spl,
                &ops_spl.pubkey(),
                &cfg_spl,
                false,
                &fund_spl.pubkey(),
                &pool_spl,
                false,
                &vault_spl,
                &SPL_TOKEN_ID,
                &amm_ev_auth,
                1,
                None,
            )],
        ),
        ProtocolError::NativeVaultRequiresSyncUnwrap,
    );

    let spl_donation = 500_000u64;
    send_tx(
        &mut svm_spl,
        &payer_spl,
        &[],
        &[system_ix::transfer(
            &payer_spl.pubkey(),
            &vault_spl,
            spl_donation,
        )],
    );
    let scratch_spl = Keypair::new();
    let scratch_spl_rent = svm_spl
        .get_sysvar::<Rent>()
        .minimum_balance(BASE_ACCOUNT_LEN);
    send_tx(
        &mut svm_spl,
        &payer_spl,
        &[&scratch_spl],
        &[
            create_account_ix(
                &payer_spl.pubkey(),
                &scratch_spl.pubkey(),
                scratch_spl_rent,
                BASE_ACCOUNT_LEN as u64,
                &SPL_TOKEN_ID,
            ),
            ix_initialize_account3(
                &SPL_TOKEN_ID,
                &scratch_spl.pubkey(),
                &NATIVE_MINT_ID,
                &pool_auth_spl,
            ),
        ],
    );
    let rec_pre_spl = svm_spl.get_account(&fund_spl.pubkey()).unwrap().lamports;
    let meta_s2_spl = send_tx(
        &mut svm_spl,
        &ops_spl,
        &[],
        &[build_collect_excess_lamports_ix(
            &amm_id_spl,
            &ops_spl.pubkey(),
            &cfg_spl,
            false,
            &fund_spl.pubkey(),
            &pool_spl,
            false,
            &vault_spl,
            &SPL_TOKEN_ID,
            &amm_ev_auth,
            2,
            Some((&scratch_spl.pubkey(), &NATIVE_MINT_ID)),
        )],
    );
    let spl_wsol_cu = meta_s2_spl.compute_units_consumed;
    assert!(
        svm_spl
            .get_account(&scratch_spl.pubkey())
            .map(|a| a.lamports == 0)
            .unwrap_or(true),
        "legacy SPL scratch wSOL account must be closed"
    );
    assert_eq!(
        svm_spl.get_account(&fund_spl.pubkey()).unwrap().lamports - rec_pre_spl,
        spl_donation + scratch_spl_rent
    );
    assert!(matches!(
        decode_events_from_meta(&meta_s2_spl).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 2,
            lamports_swept,
            ..
        })] if *lamports_swept == spl_donation
    ));
    assert_vault_solvency_and_reserves_preserved(
        &svm_spl,
        &pool_spl,
        &vault_spl,
        spl_is_0,
        &pre_pool_spl,
        pre_raw_spl,
    );

    // 3. Shape 2: Token-2022 wSOL (`9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP`)
    let (
        mut svm_t22,
        amm_id_t22,
        payer_t22,
        ops_t22,
        fund_t22,
        cfg_t22,
        pool_t22,
        vault_t22,
        mint_t22,
        prog_t22,
    ) = setup_wsol_pool(true);
    assert_eq!(mint_t22, TOKEN_2022_NATIVE_MINT_ID);
    assert_eq!(prog_t22, TOKEN_2022_ID);
    let (pool_auth_t22, _) = derive_pool_authority_pda(&pool_t22);
    let pre_pool_t22 = read_pool_state(&svm_t22, &pool_t22);
    let t22_wsol_is_0 = pre_pool_t22.token_0_vault == vault_t22.to_bytes();
    let pre_raw_t22 = read_token_amount(&svm_t22, &vault_t22);

    // Shape 1 on Token-2022 wSOL MUST revert 6076 (NativeVaultRequiresSyncUnwrap).
    assert_custom_err(
        send_tx_expect_err(
            &mut svm_t22,
            &ops_t22,
            &[],
            &[build_collect_excess_lamports_ix(
                &amm_id_t22,
                &ops_t22.pubkey(),
                &cfg_t22,
                false,
                &fund_t22.pubkey(),
                &pool_t22,
                false,
                &vault_t22,
                &TOKEN_2022_ID,
                &amm_ev_auth,
                1,
                None,
            )],
        ),
        ProtocolError::NativeVaultRequiresSyncUnwrap,
    );

    let t22_donation = 750_000u64;
    send_tx(
        &mut svm_t22,
        &payer_t22,
        &[],
        &[system_ix::transfer(
            &payer_t22.pubkey(),
            &vault_t22,
            t22_donation,
        )],
    );

    let scratch_t22 = Keypair::new();
    let scratch_t22_rent = svm_t22
        .get_sysvar::<Rent>()
        .minimum_balance(ACCOUNT_IMMUTABLE_OWNER_LEN);
    send_tx(
        &mut svm_t22,
        &payer_t22,
        &[&scratch_t22],
        &[
            create_account_ix(
                &payer_t22.pubkey(),
                &scratch_t22.pubkey(),
                scratch_t22_rent,
                ACCOUNT_IMMUTABLE_OWNER_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &scratch_t22.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &scratch_t22.pubkey(),
                &TOKEN_2022_NATIVE_MINT_ID,
                &pool_auth_t22,
            ),
        ],
    );

    let rec_pre_t22_wsol = svm_t22.get_account(&fund_t22.pubkey()).unwrap().lamports;
    let meta_s2_t22 = send_tx(
        &mut svm_t22,
        &ops_t22,
        &[],
        &[build_collect_excess_lamports_ix(
            &amm_id_t22,
            &ops_t22.pubkey(),
            &cfg_t22,
            false,
            &fund_t22.pubkey(),
            &pool_t22,
            false,
            &vault_t22,
            &TOKEN_2022_ID,
            &amm_ev_auth,
            2,
            Some((&scratch_t22.pubkey(), &TOKEN_2022_NATIVE_MINT_ID)),
        )],
    );
    let t22_wsol_fallback_cu = meta_s2_t22.compute_units_consumed;
    println!(
        "[M2-EXIT B3 CU] Token-2022 wSOL (9pan9...ejP) Shape 2 scratch fallback CU = {t22_wsol_fallback_cu}"
    );
    println!(
        "[M2-EXIT B3 CU] Shape0(Pool/Cfg/Escrow)={}/{}/{}, Shape1(T22)={}, Shape2(Legacy-wSOL/T22-wSOL)={}/{}",
        meta_s0_pool.compute_units_consumed,
        meta_s0_cfg.compute_units_consumed,
        meta_s0_esc.compute_units_consumed,
        meta_s1_t22.compute_units_consumed,
        spl_wsol_cu,
        t22_wsol_fallback_cu
    );
    assert!(
        t22_wsol_fallback_cu < 30_000,
        "Token-2022 Shape 2 wSOL fallback CU ({t22_wsol_fallback_cu}) exceeded 30,000 CU budget"
    );

    assert!(
        svm_t22
            .get_account(&scratch_t22.pubkey())
            .map(|a| a.lamports == 0)
            .unwrap_or(true),
        "Token-2022 scratch wSOL account must be closed"
    );
    assert_eq!(
        svm_t22.get_account(&fund_t22.pubkey()).unwrap().lamports - rec_pre_t22_wsol,
        t22_donation + scratch_t22_rent
    );
    assert!(matches!(
        decode_events_from_meta(&meta_s2_t22).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 2,
            lamports_swept,
            ..
        })] if *lamports_swept == t22_donation
    ));
    assert_vault_solvency_and_reserves_preserved(
        &svm_t22,
        &pool_t22,
        &vault_t22,
        t22_wsol_is_0,
        &pre_pool_t22,
        pre_raw_t22,
    );
}

// ── Bullet 4: UpdatePoolStatus Dual-Authority & Sovereign Exit Override ──────

#[test]
fn m2_bullet_4_update_pool_status_dual_authority_and_sovereign_override() {
    let mut fx = M2PoolFixture::new_token_pair(
        None, None, 2_500, 120_000, 80_000, 1_000, 3, 0, 50_000_000, 50_000_000,
    );
    let stranger = Keypair::new();
    fx.svm
        .airdrop(&stranger.pubkey(), 2 * LAMPORTS_PER_SOL)
        .unwrap();

    // 1. Ops & Emergency authorities set 0x01, 0x04, 0x08, 0x00 -> PoolStatusUpdatedEvent(authority_class=0).
    let mut expected_old = 0u8;
    for (signer, new_status) in [
        (&fx.ops_authority, STATUS_DISABLE_DEPOSIT),
        (&fx.emergency_pause_authority, STATUS_DISABLE_SWAP),
        (
            &fx.emergency_pause_authority,
            STATUS_EMERGENCY_WITHDRAW_ONLY,
        ),
        (&fx.ops_authority, 0u8),
    ] {
        let ix = build_update_pool_status_ix(
            &signer.pubkey(),
            &fx.amm_config,
            &fx.pool_state,
            new_status,
        );
        let meta = send_tx(&mut fx.svm, signer, &[], &[ix]);
        let evs = decode_events_from_meta(&meta);
        assert_eq!(evs.len(), 1);
        match evs[0] {
            AmmEvent::PoolStatusUpdated(ev) => {
                assert_eq!(ev.pool_state, fx.pool_state.to_bytes());
                assert_eq!(ev.amm_config, fx.amm_config.to_bytes());
                assert_eq!(ev.authority, signer.pubkey().to_bytes());
                assert_eq!(ev.old_status, expected_old);
                assert_eq!(ev.new_status, new_status);
                assert_eq!(ev.authority_class, 0);
            }
            other => panic!("expected PoolStatusUpdatedEvent, got {other:?}"),
        }
        expected_old = new_status;
    }

    // 2. Ops & Emergency cannot set STATUS_DISABLE_WITHDRAW (0x02) -> 6012 InvalidPoolStatusBits.
    for signer in [&fx.ops_authority, &fx.emergency_pause_authority] {
        let bad_ix = build_update_pool_status_ix(
            &signer.pubkey(),
            &fx.amm_config,
            &fx.pool_state,
            STATUS_DISABLE_WITHDRAW,
        );
        assert_custom_err(
            send_tx_expect_err(&mut fx.svm, signer, &[], &[bad_ix]),
            ProtocolError::InvalidPoolStatusBits,
        );
    }

    // 3. Ops passing ProgramData (attempting authority_class=1) -> 6010 UnauthorizedAuthority.
    let ops_escalation = build_update_pool_status_ix_with_program_data(
        &fx.ops_authority.pubkey(),
        &fx.amm_config,
        &fx.pool_state,
        &fx.program_data,
        STATUS_DISABLE_WITHDRAW,
    );
    assert_custom_err(
        send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[ops_escalation]),
        ProtocolError::UnauthorizedAuthority,
    );

    // 4. Upgrade authority via ProgramData sets STATUS_DISABLE_WITHDRAW (0x02) -> authority_class=1, blocks Withdraw (6014).
    let disable_wd_ix = build_update_pool_status_ix_with_program_data(
        &fx.upgrade_authority.pubkey(),
        &fx.amm_config,
        &fx.pool_state,
        &fx.program_data,
        STATUS_DISABLE_WITHDRAW,
    );
    let disable_meta = send_tx(&mut fx.svm, &fx.upgrade_authority, &[], &[disable_wd_ix]);
    match decode_events_from_meta(&disable_meta).as_slice() {
        [AmmEvent::PoolStatusUpdated(ev)] => {
            assert_eq!(ev.old_status, 0);
            assert_eq!(ev.new_status, STATUS_DISABLE_WITHDRAW);
            assert_eq!(ev.authority_class, 1);
            assert_eq!(ev.authority, fx.upgrade_authority.pubkey().to_bytes());
        }
        other => panic!("expected PoolStatusUpdatedEvent, got {other:?}"),
    }
    let pool_disabled = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(pool_disabled.status, STATUS_DISABLE_WITHDRAW);
    assert_custom_err(
        send_tx_expect_err(
            &mut fx.svm,
            &fx.payer,
            &[],
            &[build_withdraw_ix(
                &fx.payer.pubkey(),
                &fx.pool_state,
                &fx.creator_0,
                &fx.creator_1,
                &fx.creator_lp,
                &pool_disabled,
                WithdrawIx::new(500_000, 1, 1, 0, 0),
            )],
        ),
        ProtocolError::PoolWithdrawalsDisabled,
    );

    // 5. Sovereign-exit override: emergency authority flips 0x02 -> 0x08 (STATUS_EMERGENCY_WITHDRAW_ONLY),
    //    blocking Deposit (6013) & Swap (6015) while re-enabling Withdraw!
    let override_ix = build_update_pool_status_ix(
        &fx.emergency_pause_authority.pubkey(),
        &fx.amm_config,
        &fx.pool_state,
        STATUS_EMERGENCY_WITHDRAW_ONLY,
    );
    let override_meta = send_tx(
        &mut fx.svm,
        &fx.emergency_pause_authority,
        &[],
        &[override_ix],
    );
    match decode_events_from_meta(&override_meta).as_slice() {
        [AmmEvent::PoolStatusUpdated(ev)] => {
            assert_eq!(ev.old_status, STATUS_DISABLE_WITHDRAW);
            assert_eq!(ev.new_status, STATUS_EMERGENCY_WITHDRAW_ONLY);
            assert_eq!(ev.authority_class, 0);
            assert_eq!(
                ev.authority,
                fx.emergency_pause_authority.pubkey().to_bytes()
            );
        }
        other => panic!("expected PoolStatusUpdatedEvent, got {other:?}"),
    }
    let pool_emerg = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(pool_emerg.status, STATUS_EMERGENCY_WITHDRAW_ONLY);
    assert_custom_err(
        send_tx_expect_err(
            &mut fx.svm,
            &fx.payer,
            &[],
            &[build_deposit_ix(
                &fx.payer.pubkey(),
                &fx.pool_state,
                &fx.creator_0,
                &fx.creator_1,
                &fx.creator_lp,
                &pool_emerg,
                DepositIx::new(100_000, 1_000_000, 1_000_000, 0, 0),
            )],
        ),
        ProtocolError::PoolDepositsDisabled,
    );
    assert_custom_err(
        send_tx_expect_err(
            &mut fx.svm,
            &fx.payer,
            &[],
            &[build_swap_base_in_ix(
                &fx.payer.pubkey(),
                &fx.pool_state,
                &fx.creator_0,
                &fx.creator_1,
                true,
                &pool_emerg,
                None,
                SwapBaseInIx::new(100_000, 1, 0, 0, 0),
            )],
        ),
        ProtocolError::PoolSwapsDisabled,
    );
    let pre_lp_wd = read_token_amount(&fx.svm, &fx.creator_lp);
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[build_withdraw_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &fx.creator_0,
            &fx.creator_1,
            &fx.creator_lp,
            &pool_emerg,
            WithdrawIx::new(500_000, 1, 1, 0, 0),
        )],
    );
    assert_eq!(
        pre_lp_wd - read_token_amount(&fx.svm, &fx.creator_lp),
        500_000
    );
}

// ── Bullet 5: BothTokens Non-Compounding ClaimLockedFee ──────────────────────

#[test]
fn m2_bullet_5_both_tokens_non_compounding_claim_locked_fee() {
    fn expected_both_tokens_fee(fg: u128, cp: u128, locked_lp: u64) -> u64 {
        let delta = fg.checked_sub(cp).expect("fee growth must not underflow");
        mul_div_floor_u256(
            U256::from_u128(delta),
            U256::from_u64(locked_lp),
            U256::from_u128(Q64),
        )
        .expect("fee math must not overflow")
        .as_u64()
        .expect("fee must fit in u64")
    }

    let mut fx = M2PoolFixture::new_token_pair(
        None,
        None,
        40_000,  // 4% swap fee
        120_000, // 12% protocol
        80_000,  // 8% fund
        1_000,   // 0.1% creator
        0,       // FeeCollectionMode::BothTokens
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let lock_amount = 500_000_000u64;
    let (_fee_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(0, lock_amount, 0, 0, ZERO_PUBKEY),
    );
    let recipient_0 = create_spl_account(&mut fx.svm, &fx.payer, &fx.mint_0, &fx.payer.pubkey());
    let recipient_1 = create_spl_account(&mut fx.svm, &fx.payer, &fx.mint_1, &fx.payer.pubkey());

    // 1. Single-side accrual on token_0 only -> fee_growth_global_0_x64 > 0, token_1 == 0.
    for _ in 0..3 {
        let pool = read_pool_state(&fx.svm, &fx.pool_state);
        send_tx(
            &mut fx.svm,
            &fx.payer,
            &[],
            &[build_swap_base_in_ix(
                &fx.payer.pubkey(),
                &fx.pool_state,
                &fx.creator_0,
                &fx.creator_1,
                true,
                &pool,
                None,
                SwapBaseInIx::new(pool.vault_0_amount / 2, 1, 0, 0, 0),
            )],
        );
    }

    let pre_pool = read_pool_state(&fx.svm, &fx.pool_state);
    let fg0 = pre_pool.fee_growth_global_0_x64.to_u128();
    assert!(fg0 > 0 && pre_pool.fee_growth_global_1_x64.to_u128() == 0);
    let expected_0 = expected_both_tokens_fee(fg0, 0, lock_amount);
    assert!(expected_0 > 0);

    let claim_ix = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pre_pool,
        &recipient_0.pubkey(),
        &recipient_1.pubkey(),
        u64::MAX,
    );
    let claim_meta = send_tx(&mut fx.svm, &fx.payer, &[], &[claim_ix]);
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_0.pubkey()),
        expected_0
    );
    assert_eq!(read_token_amount(&fx.svm, &recipient_1.pubkey()), 0);
    assert!(matches!(
        decode_events_from_meta(&claim_meta).as_slice(),
        [AmmEvent::FeeClaim(FeeClaimEvent {
            claim_kind: 0,
            amount_0_claimed,
            amount_1_claimed: 0,
            lp_fee_shares_burned: 0,
            ..
        })] if *amount_0_claimed == expected_0
    ));

    // Principal preservation checks.
    let post_pool = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(post_pool.lp_supply, pre_pool.lp_supply);
    assert_eq!(
        pre_pool.vault_0_amount - post_pool.vault_0_amount,
        expected_0
    );
    assert_eq!(post_pool.vault_1_amount, pre_pool.vault_1_amount);
    let escrow_after = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(escrow_after.current_locked_lp, lock_amount);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), lock_amount);
    assert_eq!(escrow_after.fee_growth_checkpoint_0_x64.to_u128(), fg0);
    assert_eq!(escrow_after.fee_growth_checkpoint_1_x64.to_u128(), 0);

    // 2. Immediate repeat ClaimLockedFee MUST revert 6075 (ZeroClaimableLockedFees).
    let repeat_ix = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &post_pool,
        &recipient_0.pubkey(),
        &recipient_1.pubkey(),
        u64::MAX,
    );
    assert_custom_err(
        send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[repeat_ix]),
        ProtocolError::ZeroClaimableLockedFees,
    );
    assert_eq!(read_lp_escrow_state(&fx.svm, &lp_escrow), escrow_after);

    // 3. Single-side accrual on token_1 -> yields token_1 only and preserves principal.
    for _ in 0..3 {
        let pool = read_pool_state(&fx.svm, &fx.pool_state);
        send_tx(
            &mut fx.svm,
            &fx.payer,
            &[],
            &[build_swap_base_in_ix(
                &fx.payer.pubkey(),
                &fx.pool_state,
                &fx.creator_1,
                &fx.creator_0,
                false,
                &pool,
                None,
                SwapBaseInIx::new(pool.vault_1_amount / 2, 1, 0, 0, 0),
            )],
        );
    }
    let pre_pool_1 = read_pool_state(&fx.svm, &fx.pool_state);
    let fg1 = pre_pool_1.fee_growth_global_1_x64.to_u128();
    assert!(fg1 > 0);
    let expected_1 = expected_both_tokens_fee(fg1, 0, lock_amount);
    assert!(expected_1 > 0);

    let claim_1_ix = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pre_pool_1,
        &recipient_0.pubkey(),
        &recipient_1.pubkey(),
        u64::MAX,
    );
    let claim_1_meta = send_tx(&mut fx.svm, &fx.payer, &[], &[claim_1_ix]);
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_0.pubkey()),
        expected_0
    );
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_1.pubkey()),
        expected_1
    );
    assert!(matches!(
        decode_events_from_meta(&claim_1_meta).as_slice(),
        [AmmEvent::FeeClaim(FeeClaimEvent {
            claim_kind: 0,
            amount_0_claimed: 0,
            amount_1_claimed,
            lp_fee_shares_burned: 0,
            ..
        })] if *amount_1_claimed == expected_1
    ));
    let post_pool_1 = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(post_pool_1.lp_supply, pre_pool_1.lp_supply);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), lock_amount);
    assert_eq!(
        read_lp_escrow_state(&fx.svm, &lp_escrow).current_locked_lp,
        lock_amount
    );

    // 4. BothTokens CliffLinearVesting with distinct principal & fee owners across both claim orders.
    let run_both_tokens_order = |claim_first: bool| -> (u64, u64, u64, u64) {
        let mut ord_fx = M2PoolFixture::new_token_pair(
            None,
            None,
            40_000,
            120_000,
            80_000,
            1_000,
            0, // BothTokens
            0,
            1_000_000_000,
            1_000_000_000,
        );
        let beneficiary = Keypair::new();
        let fee_owner = Keypair::new();
        ord_fx
            .svm
            .airdrop(&beneficiary.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();
        ord_fx
            .svm
            .airdrop(&fee_owner.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();
        let ben_lp = create_ata_and_fund(
            &mut ord_fx.svm,
            &ord_fx.payer,
            &beneficiary.pubkey(),
            &ord_fx.lp_mint,
            &SPL_TOKEN_ID,
            None,
            0,
            9,
        );
        let fee_0 = create_ata_and_fund(
            &mut ord_fx.svm,
            &ord_fx.payer,
            &fee_owner.pubkey(),
            &ord_fx.mint_0,
            &ord_fx.prog_0,
            None,
            0,
            6,
        );
        let fee_1 = create_ata_and_fund(
            &mut ord_fx.svm,
            &ord_fx.payer,
            &fee_owner.pubkey(),
            &ord_fx.mint_1,
            &ord_fx.prog_1,
            None,
            0,
            6,
        );

        let locked = 400_000_000u64;
        let start = ord_fx.svm.get_sysvar::<Clock>().unix_timestamp;
        let cliff = start + 100;
        let end = start + 1_000;
        let (fee_mint, locker_nft, escrow_pda, vault_pda, _) = ord_fx.lock_lp_as_payer(
            &SPL_TOKEN_ID,
            LockLpIx::new(1, locked, cliff, end, beneficiary.pubkey().to_bytes()),
        );
        let holder_nft = create_ata_and_fund(
            &mut ord_fx.svm,
            &ord_fx.payer,
            &fee_owner.pubkey(),
            &fee_mint.pubkey(),
            &SPL_TOKEN_ID,
            None,
            0,
            0,
        );
        send_tx(
            &mut ord_fx.svm,
            &ord_fx.payer,
            &[],
            &[ix_transfer_checked(
                &SPL_TOKEN_ID,
                &locker_nft,
                &fee_mint.pubkey(),
                &holder_nft,
                &ord_fx.payer.pubkey(),
                1,
                0,
            )],
        );

        let accrue = |f: &mut M2PoolFixture| {
            let p0 = read_pool_state(&f.svm, &f.pool_state);
            send_tx(
                &mut f.svm,
                &f.payer,
                &[],
                &[build_swap_base_in_ix(
                    &f.payer.pubkey(),
                    &f.pool_state,
                    &f.creator_0,
                    &f.creator_1,
                    true,
                    &p0,
                    None,
                    SwapBaseInIx::new(p0.vault_0_amount / 2, 1, 0, 0, 0),
                )],
            );
            let p1 = read_pool_state(&f.svm, &f.pool_state);
            send_tx(
                &mut f.svm,
                &f.payer,
                &[],
                &[build_swap_base_in_ix(
                    &f.payer.pubkey(),
                    &f.pool_state,
                    &f.creator_1,
                    &f.creator_0,
                    false,
                    &p1,
                    None,
                    SwapBaseInIx::new(p1.vault_1_amount / 2, 1, 0, 0, 0),
                )],
            );
        };
        let do_claim = |f: &mut M2PoolFixture| {
            let pool = read_pool_state(&f.svm, &f.pool_state);
            send_tx(
                &mut f.svm,
                &f.payer,
                &[&fee_owner],
                &[build_claim_locked_fee_ix(
                    &fee_owner.pubkey(),
                    &holder_nft,
                    &f.pool_state,
                    &escrow_pda,
                    &vault_pda,
                    &pool,
                    &fee_0,
                    &fee_1,
                    u64::MAX,
                )],
            );
        };
        let do_unlock = |f: &mut M2PoolFixture| {
            send_tx(
                &mut f.svm,
                &f.payer,
                &[&beneficiary],
                &[build_unlock_vested_lp_ix(
                    &beneficiary.pubkey(),
                    &f.pool_state,
                    &escrow_pda,
                    &vault_pda,
                    &ben_lp,
                    &f.lp_mint,
                    u64::MAX,
                )],
            );
        };

        accrue(&mut ord_fx);
        set_clock_timestamp(&mut ord_fx.svm, start + 500);
        if claim_first {
            do_claim(&mut ord_fx);
            do_unlock(&mut ord_fx);
        } else {
            do_unlock(&mut ord_fx);
            do_claim(&mut ord_fx);
        }
        let mid_lp = read_token_amount(&ord_fx.svm, &ben_lp);
        assert_eq!(mid_lp, locked / 2);

        accrue(&mut ord_fx);
        set_clock_timestamp(&mut ord_fx.svm, end + 10);
        if claim_first {
            do_claim(&mut ord_fx);
            do_unlock(&mut ord_fx);
        } else {
            do_unlock(&mut ord_fx);
            accrue(&mut ord_fx); // zero post-unlock accrual
            do_claim(&mut ord_fx);
        }
        let full_lp = read_token_amount(&ord_fx.svm, &ben_lp);
        assert_eq!(full_lp, locked);
        assert_eq!(
            read_lp_escrow_state(&ord_fx.svm, &escrow_pda).current_locked_lp,
            0
        );

        (
            mid_lp,
            full_lp,
            read_token_amount(&ord_fx.svm, &fee_0),
            read_token_amount(&ord_fx.svm, &fee_1),
        )
    };

    let ord_a = run_both_tokens_order(true);
    let ord_b = run_both_tokens_order(false);
    assert_eq!(ord_a.0, ord_b.0);
    assert_eq!(ord_a.1, ord_b.1);
    assert!(ord_a.2 > 0 && ord_a.3 > 0);
    assert!(ord_a.2.abs_diff(ord_b.2) <= 1 && ord_a.3.abs_diff(ord_b.3) <= 1);

    // 5. Solvent escrow_lp_vault with pre-existing surplus LP succeeds on BothTokens ClaimLockedFee.
    let mut sur_fx = M2PoolFixture::new_token_pair(
        None,
        None,
        40_000,
        120_000,
        80_000,
        1_000,
        0, // BothTokens
        0,
        1_000_000_000,
        1_000_000_000,
    );
    let sur_locked = 400_000_000u64;
    let surplus_lp = 50_000_000u64;
    let (_fm, sur_nft, sur_escrow, sur_vault, _) = sur_fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(0, sur_locked, 0, 0, ZERO_PUBKEY),
    );
    send_tx(
        &mut sur_fx.svm,
        &sur_fx.payer,
        &[],
        &[ix_transfer_checked(
            &SPL_TOKEN_ID,
            &sur_fx.creator_lp,
            &sur_fx.lp_mint,
            &sur_vault,
            &sur_fx.payer.pubkey(),
            surplus_lp,
            9,
        )],
    );
    let p_sur = read_pool_state(&sur_fx.svm, &sur_fx.pool_state);
    send_tx(
        &mut sur_fx.svm,
        &sur_fx.payer,
        &[],
        &[build_swap_base_in_ix(
            &sur_fx.payer.pubkey(),
            &sur_fx.pool_state,
            &sur_fx.creator_0,
            &sur_fx.creator_1,
            true,
            &p_sur,
            None,
            SwapBaseInIx::new(p_sur.vault_0_amount / 2, 1, 0, 0, 0),
        )],
    );
    let pre_sur_pool = read_pool_state(&sur_fx.svm, &sur_fx.pool_state);
    let exp_sur_0 = expected_both_tokens_fee(
        pre_sur_pool.fee_growth_global_0_x64.to_u128(),
        0,
        sur_locked,
    );
    assert!(exp_sur_0 > 0);
    let sur_rec_0 = create_spl_account(
        &mut sur_fx.svm,
        &sur_fx.payer,
        &sur_fx.mint_0,
        &sur_fx.payer.pubkey(),
    );
    let sur_rec_1 = create_spl_account(
        &mut sur_fx.svm,
        &sur_fx.payer,
        &sur_fx.mint_1,
        &sur_fx.payer.pubkey(),
    );
    send_tx(
        &mut sur_fx.svm,
        &sur_fx.payer,
        &[],
        &[build_claim_locked_fee_ix(
            &sur_fx.payer.pubkey(),
            &sur_nft,
            &sur_fx.pool_state,
            &sur_escrow,
            &sur_vault,
            &pre_sur_pool,
            &sur_rec_0.pubkey(),
            &sur_rec_1.pubkey(),
            u64::MAX,
        )],
    );
    assert_eq!(
        read_token_amount(&sur_fx.svm, &sur_rec_0.pubkey()),
        exp_sur_0
    );
    assert_eq!(read_token_amount(&sur_fx.svm, &sur_rec_1.pubkey()), 0);
    assert_eq!(
        read_lp_escrow_state(&sur_fx.svm, &sur_escrow).current_locked_lp,
        sur_locked
    );
    assert_eq!(
        read_token_amount(&sur_fx.svm, &sur_vault),
        sur_locked + surplus_lp
    );

    // 6. Legacy e877901 BothTokens format (flags == 0, non-zero locked_sqrt_k_principal)
    //    upgrades lazily without crediting legacy principal as unpaid fees.
    let mut leg_fx = M2PoolFixture::new_token_pair(
        None,
        None,
        40_000,
        120_000,
        80_000,
        1_000,
        0, // BothTokens
        0,
        1_000_000_000,
        1_000_000_000,
    );
    let leg_ben = Keypair::new();
    leg_fx
        .svm
        .airdrop(&leg_ben.pubkey(), 2 * LAMPORTS_PER_SOL)
        .unwrap();
    let leg_ben_lp = create_ata_and_fund(
        &mut leg_fx.svm,
        &leg_fx.payer,
        &leg_ben.pubkey(),
        &leg_fx.lp_mint,
        &SPL_TOKEN_ID,
        None,
        0,
        9,
    );
    let leg_locked = 500_000_000u64;
    let leg_start = leg_fx.svm.get_sysvar::<Clock>().unix_timestamp;
    let (_leg_fm, leg_nft, leg_escrow, leg_vault, _) = leg_fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(
            1,
            leg_locked,
            leg_start + 100,
            leg_start + 1_000,
            leg_ben.pubkey().to_bytes(),
        ),
    );
    assert_eq!(
        read_lp_escrow_state(&leg_fx.svm, &leg_escrow).flags,
        LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES
    );
    // Serialize back to e877901 format (`flags = 0`, `locked_sqrt_k_principal = 500_000_000`).
    {
        let mut acc = leg_fx.svm.get_account(&leg_escrow).unwrap();
        acc.data[140..144].copy_from_slice(&0u32.to_le_bytes());
        acc.data[192..208].copy_from_slice(&500_000_000u128.to_le_bytes());
        leg_fx.svm.set_account(leg_escrow, acc).unwrap();
    }
    let leg_rec_0 = create_spl_account(
        &mut leg_fx.svm,
        &leg_fx.payer,
        &leg_fx.mint_0,
        &leg_fx.payer.pubkey(),
    );
    let leg_rec_1 = create_spl_account(
        &mut leg_fx.svm,
        &leg_fx.payer,
        &leg_fx.mint_1,
        &leg_fx.payer.pubkey(),
    );

    let pre_leg_pool = read_pool_state(&leg_fx.svm, &leg_fx.pool_state);
    assert_custom_err(
        send_tx_expect_err(
            &mut leg_fx.svm,
            &leg_fx.payer,
            &[],
            &[build_claim_locked_fee_ix(
                &leg_fx.payer.pubkey(),
                &leg_nft,
                &leg_fx.pool_state,
                &leg_escrow,
                &leg_vault,
                &pre_leg_pool,
                &leg_rec_0.pubkey(),
                &leg_rec_1.pubkey(),
                u64::MAX,
            )],
        ),
        ProtocolError::ZeroClaimableLockedFees,
    );

    send_tx(
        &mut leg_fx.svm,
        &leg_fx.payer,
        &[],
        &[build_swap_base_in_ix(
            &leg_fx.payer.pubkey(),
            &leg_fx.pool_state,
            &leg_fx.creator_0,
            &leg_fx.creator_1,
            true,
            &pre_leg_pool,
            None,
            SwapBaseInIx::new(500_000_000, 1, 0, 0, 0),
        )],
    );
    let post_swap_leg_pool = read_pool_state(&leg_fx.svm, &leg_fx.pool_state);
    let exp_leg_0 = expected_both_tokens_fee(
        post_swap_leg_pool.fee_growth_global_0_x64.to_u128(),
        0,
        leg_locked,
    );
    assert!(exp_leg_0 > 0);

    set_clock_timestamp(&mut leg_fx.svm, leg_start + 500);
    send_tx(
        &mut leg_fx.svm,
        &leg_fx.payer,
        &[&leg_ben],
        &[build_unlock_vested_lp_ix(
            &leg_ben.pubkey(),
            &leg_fx.pool_state,
            &leg_escrow,
            &leg_vault,
            &leg_ben_lp,
            &leg_fx.lp_mint,
            u64::MAX,
        )],
    );
    assert_eq!(read_token_amount(&leg_fx.svm, &leg_ben_lp), leg_locked / 2);
    let leg_after_unlock = read_lp_escrow_state(&leg_fx.svm, &leg_escrow);
    assert_eq!(
        leg_after_unlock.flags,
        LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES
    );
    assert_eq!(leg_after_unlock.pending_both_tokens_fees(), (exp_leg_0, 0));

    send_tx(
        &mut leg_fx.svm,
        &leg_fx.payer,
        &[],
        &[build_claim_locked_fee_ix(
            &leg_fx.payer.pubkey(),
            &leg_nft,
            &leg_fx.pool_state,
            &leg_escrow,
            &leg_vault,
            &post_swap_leg_pool,
            &leg_rec_0.pubkey(),
            &leg_rec_1.pubkey(),
            u64::MAX,
        )],
    );
    assert_eq!(
        read_token_amount(&leg_fx.svm, &leg_rec_0.pubkey()),
        exp_leg_0
    );
    assert_eq!(read_token_amount(&leg_fx.svm, &leg_rec_1.pubkey()), 0);
}
