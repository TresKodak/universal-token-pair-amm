use amm_abi::{
    AmmEvent, CollectProtocolAndFundFeesIx, DepositIx, InitializeAmmConfigIx, InitializeIx,
    PoolState, ProtocolError, SwapBaseInIx, SwapBaseOutIx, WithdrawIx, EVENT_IX_TAG_LE,
    MINIMUM_LIQUIDITY, STATUS_DISABLE_DEPOSIT, STATUS_DISABLE_SWAP, STATUS_DISABLE_WITHDRAW,
    STATUS_EMERGENCY_WITHDRAW_ONLY, SWAP_EVENT_DISCRIMINATOR,
};
use amm_math::{
    effective_reserves, swap_base_input, swap_base_input_with_transfer_fees, swap_base_output,
    swap_base_output_with_transfer_fees, FeeConfig, TransferFeeConfig,
};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;
use universal_amm_litesvm_tests::{
    build_cleanup_unactivated_pool_ix, build_collect_creator_fee_permissionless_ix,
    build_collect_protocol_and_fund_fees_ix, build_deposit_ix, build_initialize_amm_config_ix,
    build_initialize_amm_config_ix_with_proof, build_initialize_ix,
    build_initialize_ix_with_extra, build_swap_base_in_ix, build_swap_base_out_ix,
    build_update_pool_status_ix, build_update_pool_status_ix_with_program_data, build_withdraw_ix,
    create_account_ix, create_ata_and_fund, create_spl_mint, create_t22_mint_with_transfer_fee,
    decode_events_from_meta, derive_amm_config_pda, derive_ata, derive_canonical_pool_pda,
    derive_event_authority_pda, derive_lp_mint_pda, derive_pool_authority_pda,
    derive_universal_amm_program_data_pda, derive_vault_pda, ix_initialize_mint2,
    ix_transfer_checked, read_amm_config, read_extended_pool_state, read_mint_supply,
    read_pool_state, read_token_amount, seed_universal_amm_program_data, send_tx,
    send_tx_expect_err, setup_svm_with_universal_amm, sort_mint_pair, BASE_ACCOUNT_LEN,
    BASE_MINT_LEN, BPF_LOADER_UPGRADEABLE_ID, SPL_MEMO_ID, SPL_TOKEN_ID, SYSTEM_PROGRAM_ID,
    TOKEN_2022_ID,
};

fn assert_custom_err(err: litesvm::types::FailedTransactionMetadata, expected: ProtocolError) {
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

struct PoolFixture {
    svm: LiteSVM,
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
    creator_0: Address,
    creator_1: Address,
    creator_lp: Address,
}

impl PoolFixture {
    #[allow(clippy::too_many_arguments)]
    fn new(
        is_t22_0: bool,
        is_t22_1: bool,
        bps_0: u16,
        max_fee_0: u64,
        bps_1: u16,
        max_fee_1: u64,
        fee_collection_mode: u8,
        enable_twap: u8,
        init_0: u64,
        init_1: u64,
        open_time: i64,
    ) -> Self {
        let (mut svm, _) = setup_svm_with_universal_amm();
        let payer = Keypair::new();
        let upgrade_authority = Keypair::new();
        let ops_authority = Keypair::new();
        let emergency_pause_authority = Keypair::new();
        let protocol_owner = Keypair::new();
        let fund_owner = Keypair::new();
        svm.airdrop(&payer.pubkey(), 20 * LAMPORTS_PER_SOL).unwrap();
        svm.airdrop(&upgrade_authority.pubkey(), 5 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&ops_authority.pubkey(), 5 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&emergency_pause_authority.pubkey(), 5 * LAMPORTS_PER_SOL)
            .unwrap();

        let program_data =
            seed_universal_amm_program_data(&mut svm, Some(&upgrade_authority.pubkey()));
        let (amm_config, _) = derive_amm_config_pda(0);
        let cfg_ix = build_initialize_amm_config_ix_with_proof(
            &upgrade_authority.pubkey(),
            &ops_authority.pubkey(),
            &program_data,
            &amm_config,
            &protocol_owner.pubkey(),
            &fund_owner.pubkey(),
            &emergency_pause_authority.pubkey(),
            InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 1_000, 200_000, 1, 0),
        );
        send_tx(&mut svm, &upgrade_authority, &[], &[cfg_ix]);

        let (m0_kp, p0, d0, m1_kp, p1, d1) = loop {
            let ka = if is_t22_0 {
                create_t22_mint_with_transfer_fee(
                    &mut svm,
                    &payer,
                    &payer.pubkey(),
                    6,
                    bps_0,
                    max_fee_0,
                )
            } else {
                create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6)
            };
            let kb = if is_t22_1 {
                create_t22_mint_with_transfer_fee(
                    &mut svm,
                    &payer,
                    &payer.pubkey(),
                    6,
                    bps_1,
                    max_fee_1,
                )
            } else {
                create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6)
            };
            if ka.pubkey().to_bytes() < kb.pubkey().to_bytes() {
                break (
                    ka,
                    if is_t22_0 {
                        TOKEN_2022_ID
                    } else {
                        SPL_TOKEN_ID
                    },
                    6u8,
                    kb,
                    if is_t22_1 {
                        TOKEN_2022_ID
                    } else {
                        SPL_TOKEN_ID
                    },
                    6u8,
                );
            }
            if is_t22_0 == is_t22_1 && bps_0 == bps_1 && max_fee_0 == max_fee_1 {
                break (
                    kb,
                    if is_t22_0 {
                        TOKEN_2022_ID
                    } else {
                        SPL_TOKEN_ID
                    },
                    6u8,
                    ka,
                    if is_t22_1 {
                        TOKEN_2022_ID
                    } else {
                        SPL_TOKEN_ID
                    },
                    6u8,
                );
            }
        };

        let creator_0 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &m0_kp.pubkey(),
            &p0,
            Some(&payer),
            100_000_000_000,
            d0,
        );
        let creator_1 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &m1_kp.pubkey(),
            &p1,
            Some(&payer),
            100_000_000_000,
            d1,
        );

        let (pool_state, _) =
            derive_canonical_pool_pda(0, &amm_config, &m0_kp.pubkey(), &m1_kp.pubkey(), 0);
        let (lp_mint, _) = derive_lp_mint_pda(&pool_state);
        let creator_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);

        let init_ix = build_initialize_ix(
            &payer.pubkey(),
            &amm_config,
            &pool_state,
            false,
            &m0_kp.pubkey(),
            &m1_kp.pubkey(),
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
                500,
                init_0,
                init_1,
                open_time,
            ),
        );
        send_tx(&mut svm, &payer, &[], &[init_ix]);

        Self {
            svm,
            payer,
            upgrade_authority,
            ops_authority,
            emergency_pause_authority,
            protocol_owner,
            fund_owner,
            program_data,
            amm_config,
            mint_0: m0_kp.pubkey(),
            mint_1: m1_kp.pubkey(),
            prog_0: p0,
            prog_1: p1,
            pool_state,
            creator_0,
            creator_1,
            creator_lp,
        }
    }
}

#[test]
fn canonical_pda_random_keypair_and_twap_initialization() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 1, 10_000_000, 20_000_000, 0);
    let (pool, twap) = read_extended_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool.has_twap, 1);
    assert_eq!(pool.compounding_rate, 1_000_000);
    assert_eq!(twap.observation_cardinality, 1);

    // RandomKeypair without pool_state signature MUST fail with MissingPoolKeypairSignature (6008).
    let fake_kp = Keypair::new();
    let (fake_lp_mint, _) = derive_lp_mint_pda(&fake_kp.pubkey());
    let fake_creator_lp = derive_ata(&f.payer.pubkey(), &SPL_TOKEN_ID, &fake_lp_mint);
    let bad_ix = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &fake_kp.pubkey(),
        false,
        &f.mint_0,
        &f.mint_1,
        &f.creator_0,
        &f.creator_1,
        &fake_creator_lp,
        &f.prog_0,
        &f.prog_1,
        InitializeIx::new(0, 1, 0, 0, 0, 0, 0, 0, 500, 10_000_000, 10_000_000, 0),
    );
    let err = send_tx_expect_err(&mut f.svm, &f.payer, &[], &[bad_ix]);
    assert_custom_err(err, ProtocolError::MissingPoolKeypairSignature);

    // RandomKeypair WITH pool_state signer AND 18-account keypair creator_lp_ata succeeds!
    let rand_pool = Keypair::new();
    let rand_creator_lp = Keypair::new();
    let ok_ix = build_initialize_ix_with_extra(
        &f.payer.pubkey(),
        &f.amm_config,
        &rand_pool.pubkey(),
        true,
        &f.mint_0,
        &f.mint_1,
        &f.creator_0,
        &f.creator_1,
        &rand_creator_lp.pubkey(),
        true,
        &f.prog_0,
        &f.prog_1,
        InitializeIx::new(0, 1, 0, 0, 0, 0, 0, 0, 500, 10_000_000, 10_000_000, 0),
        &[],
    );
    send_tx(
        &mut f.svm,
        &f.payer,
        &[&rand_pool, &rand_creator_lp],
        &[ok_ix],
    );
    let rand_state = read_pool_state(&f.svm, &rand_pool.pubkey());
    assert_eq!(rand_state.addressing_mode, 1);
    assert_eq!(rand_state.pool_bump, 0);
    assert_eq!(rand_state.compounding_rate, 0);

    // Advance Clock and swap on TWAP pool to verify TWAP ring buffer updates.
    let mut clk = f.svm.get_sysvar::<Clock>();
    clk.unix_timestamp += 20;
    clk.slot += 50;
    f.svm.set_sysvar::<Clock>(&clk);
    let swap_ix = build_swap_base_in_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool,
        None,
        SwapBaseInIx::new(1_000_000, 1, 0, 0, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[swap_ix]);
    let (_, post_twap) = read_extended_pool_state(&f.svm, &f.pool_state);
    assert_eq!(post_twap.observation_cardinality, 2);
    assert_eq!(post_twap.observation_index, 1);
}

#[test]
fn rejects_identical_and_inverted_mints_6004_6005() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 10_000_000, 10_000_000, 0);
    let kp = Keypair::new();
    let lp = derive_ata(
        &f.payer.pubkey(),
        &SPL_TOKEN_ID,
        &derive_lp_mint_pda(&kp.pubkey()).0,
    );

    // Identical mints -> 6004
    let eq_ix = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &kp.pubkey(),
        true,
        &f.mint_0,
        &f.mint_0,
        &f.creator_0,
        &f.creator_0,
        &lp,
        &f.prog_0,
        &f.prog_0,
        InitializeIx::new(0, 1, 3, 0, 0, 0, 0, 0, 500, 10_000_000, 10_000_000, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[&kp], &[eq_ix]),
        ProtocolError::IdenticalTokenMints,
    );

    // Inverted mints -> 6005
    let inv_ix = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &kp.pubkey(),
        true,
        &f.mint_1,
        &f.mint_0,
        &f.creator_1,
        &f.creator_0,
        &lp,
        &f.prog_1,
        &f.prog_0,
        InitializeIx::new(0, 1, 3, 0, 0, 0, 0, 0, 500, 10_000_000, 10_000_000, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[&kp], &[inv_ix]),
        ProtocolError::NonCanonicalMintOrder,
    );
}

#[test]
fn enforces_open_time_30d_cap_and_pre_open_swap_block_6006_6007() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 10_000_000, 10_000_000, 0);
    let now = f.svm.get_sysvar::<Clock>().unix_timestamp;

    // > 30 days in future -> 6006
    let kp_far = Keypair::new();
    let lp_far = derive_ata(
        &f.payer.pubkey(),
        &SPL_TOKEN_ID,
        &derive_lp_mint_pda(&kp_far.pubkey()).0,
    );
    let far_ix = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &kp_far.pubkey(),
        true,
        &f.mint_0,
        &f.mint_1,
        &f.creator_0,
        &f.creator_1,
        &lp_far,
        &f.prog_0,
        &f.prog_1,
        InitializeIx::new(
            0,
            1,
            3,
            0,
            0,
            0,
            0,
            0,
            500,
            10_000_000,
            10_000_000,
            now + 2_592_001,
        ),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[&kp_far], &[far_ix]),
        ProtocolError::OpenTimeTooFarInFuture,
    );

    // Valid future open_time = now + 3_600
    let future_pool = Keypair::new();
    let lp_future = derive_ata(
        &f.payer.pubkey(),
        &SPL_TOKEN_ID,
        &derive_lp_mint_pda(&future_pool.pubkey()).0,
    );
    let ok_ix = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &future_pool.pubkey(),
        true,
        &f.mint_0,
        &f.mint_1,
        &f.creator_0,
        &f.creator_1,
        &lp_future,
        &f.prog_0,
        &f.prog_1,
        InitializeIx::new(
            0,
            1,
            3,
            0,
            0,
            0,
            0,
            0,
            500,
            10_000_000,
            10_000_000,
            now + 3_600,
        ),
    );
    send_tx(&mut f.svm, &f.payer, &[&future_pool], &[ok_ix]);
    let pool = read_pool_state(&f.svm, &future_pool.pubkey());

    // Pre-open SwapBaseIn -> 6007
    let swap_in = build_swap_base_in_ix(
        &f.payer.pubkey(),
        &future_pool.pubkey(),
        &f.creator_0,
        &f.creator_1,
        true,
        &pool,
        None,
        SwapBaseInIx::new(100_000, 1, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], std::slice::from_ref(&swap_in)),
        ProtocolError::PoolNotYetOpen,
    );

    // Pre-open SwapBaseOut -> 6007
    let swap_out = build_swap_base_out_ix(
        &f.payer.pubkey(),
        &future_pool.pubkey(),
        &f.creator_0,
        &f.creator_1,
        true,
        &pool,
        None,
        SwapBaseOutIx::new(1_000_000, 10_000, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[swap_out]),
        ProtocolError::PoolNotYetOpen,
    );

    // Pre-open non-creator Deposit -> 6007, while creator Deposit succeeds!
    let other = Keypair::new();
    f.svm
        .airdrop(&other.pubkey(), 2 * LAMPORTS_PER_SOL)
        .unwrap();
    let o0 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &other.pubkey(),
        &f.mint_0,
        &f.prog_0,
        Some(&f.payer),
        10_000_000,
        6,
    );
    let o1 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &other.pubkey(),
        &f.mint_1,
        &f.prog_1,
        Some(&f.payer),
        10_000_000,
        6,
    );
    let olp = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &other.pubkey(),
        &Address::new_from_array(pool.lp_mint),
        &SPL_TOKEN_ID,
        None,
        0,
        9,
    );
    let dep_other = build_deposit_ix(
        &other.pubkey(),
        &future_pool.pubkey(),
        &o0,
        &o1,
        &olp,
        &pool,
        DepositIx::new(100_000, 1_000_000, 1_000_000, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &other, &[], &[dep_other]),
        ProtocolError::PoolNotYetOpen,
    );

    let dep_creator = build_deposit_ix(
        &f.payer.pubkey(),
        &future_pool.pubkey(),
        &f.creator_0,
        &f.creator_1,
        &lp_future,
        &pool,
        DepositIx::new(100_000, 1_000_000, 1_000_000, 0, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[dep_creator]);

    // Advance Clock past open_time -> swap succeeds!
    let mut clk = f.svm.get_sysvar::<Clock>();
    clk.unix_timestamp = now + 3_600;
    f.svm.set_sysvar::<Clock>(&clk);
    send_tx(&mut f.svm, &f.payer, &[], &[swap_in]);
}

#[test]
fn cleanup_unactivated_pool_and_canonical_lp_mint_reuse_ar_m1_005() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 10_000_000, 10_000_000, 0);
    let active_pool = read_pool_state(&f.svm, &f.pool_state);

    // Active pool with liquidity MUST reject cleanup with 6018.
    let cleanup_active = build_cleanup_unactivated_pool_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.payer.pubkey(),
        &active_pool,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[cleanup_active]),
        ProtocolError::PoolNotEmptyForCleanup,
    );

    // Seed a zero-liquidity unactivated canonical pool (nonce = 7) with pre-created vaults & 82B lp_mint.
    let nonce = 7u16;
    let (pool_pda, pool_bump) =
        derive_canonical_pool_pda(0, &f.amm_config, &f.mint_0, &f.mint_1, nonce);
    let (auth_pda, auth_bump) = derive_pool_authority_pda(&pool_pda);
    let (lp_mint_pda, _) = derive_lp_mint_pda(&pool_pda);
    let (v0_pda, _) = derive_vault_pda(&pool_pda, &f.mint_0);
    let (v1_pda, _) = derive_vault_pda(&pool_pda, &f.mint_1);

    let rent = f.svm.get_sysvar::<Rent>();
    let now = f.svm.get_sysvar::<Clock>().unix_timestamp;

    let mut uninit_state = PoolState::new_zeroed();
    uninit_state.amm_config = f.amm_config.to_bytes();
    uninit_state.pool_creator = f.payer.pubkey().to_bytes();
    uninit_state.token_0_mint = f.mint_0.to_bytes();
    uninit_state.token_1_mint = f.mint_1.to_bytes();
    uninit_state.token_0_vault = v0_pda.to_bytes();
    uninit_state.token_1_vault = v1_pda.to_bytes();
    uninit_state.lp_mint = lp_mint_pda.to_bytes();
    uninit_state.token_0_program = SPL_TOKEN_ID.to_bytes();
    uninit_state.token_1_program = SPL_TOKEN_ID.to_bytes();
    uninit_state.pool_bump = pool_bump;
    uninit_state.authority_bump = auth_bump;
    uninit_state.pool_nonce = nonce;
    uninit_state.open_time = now;
    uninit_state.created_at = now;

    f.svm
        .set_account(
            pool_pda,
            Account {
                lamports: rent.minimum_balance(PoolState::LEN),
                data: uninit_state.as_bytes().to_vec(),
                owner: Address::new_from_array(universal_amm::ID),
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();

    // Seed empty 82B SPL lp_mint (mint_authority = auth_pda, supply = 0, decimals = 9)
    let mut lp_mint_data = vec![0u8; BASE_MINT_LEN];
    lp_mint_data[0..4].copy_from_slice(&1u32.to_le_bytes());
    lp_mint_data[4..36].copy_from_slice(auth_pda.as_ref());
    lp_mint_data[44] = 9;
    lp_mint_data[45] = 1;
    f.svm
        .set_account(
            lp_mint_pda,
            Account {
                lamports: rent.minimum_balance(BASE_MINT_LEN),
                data: lp_mint_data,
                owner: SPL_TOKEN_ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();

    // Seed empty 165B SPL vaults owned by auth_pda
    for (vpda, mint) in [(v0_pda, f.mint_0), (v1_pda, f.mint_1)] {
        let mut vdata = vec![0u8; BASE_ACCOUNT_LEN];
        vdata[0..32].copy_from_slice(mint.as_ref());
        vdata[32..64].copy_from_slice(auth_pda.as_ref());
        vdata[108] = 1;
        f.svm
            .set_account(
                vpda,
                Account {
                    lamports: rent.minimum_balance(BASE_ACCOUNT_LEN),
                    data: vdata,
                    owner: SPL_TOKEN_ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }

    // Before 24h grace period expires -> 6018
    let stranger = Keypair::new();
    f.svm.airdrop(&stranger.pubkey(), LAMPORTS_PER_SOL).unwrap();
    let early_cleanup = build_cleanup_unactivated_pool_ix(
        &stranger.pubkey(),
        &pool_pda,
        &f.payer.pubkey(),
        &uninit_state,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &stranger, &[], &[early_cleanup]),
        ProtocolError::PoolNotEmptyForCleanup,
    );

    // Advance past 24h (86_401s) -> permissionless cleanup succeeds!
    let mut clk = f.svm.get_sysvar::<Clock>();
    clk.unix_timestamp = now + 86_401;
    f.svm.set_sysvar::<Clock>(&clk);
    let creator_lamports_before = f.svm.get_account(&f.payer.pubkey()).unwrap().lamports;
    let cleanup_ok = build_cleanup_unactivated_pool_ix(
        &stranger.pubkey(),
        &pool_pda,
        &f.payer.pubkey(),
        &uninit_state,
    );
    let cleanup_meta = send_tx(&mut f.svm, &stranger, &[], &[cleanup_ok]);
    let creator_lamports_after = f.svm.get_account(&f.payer.pubkey()).unwrap().lamports;
    assert!(creator_lamports_after > creator_lamports_before);
    let cleanup_events = decode_events_from_meta(&cleanup_meta);
    assert_eq!(cleanup_events.len(), 1);
    match cleanup_events[0] {
        AmmEvent::PoolCleanedUp(ev) => {
            assert_eq!(ev.pool_state, pool_pda.to_bytes());
            assert_eq!(ev.pool_creator, f.payer.pubkey().to_bytes());
            assert_eq!(ev.caller, stranger.pubkey().to_bytes());
            assert_eq!(
                ev.lamports_returned,
                creator_lamports_after - creator_lamports_before
            );
            assert_eq!(ev.timestamp, clk.unix_timestamp);
            assert_eq!(ev.slot, clk.slot);
        }
        other => panic!("expected PoolCleanedUpEvent, got {other:?}"),
    }
    assert!(f
        .svm
        .get_account(&pool_pda)
        .is_none_or(|a| a.data.is_empty()));
    assert!(f.svm.get_account(&v0_pda).is_none_or(|a| a.data.is_empty()));
    assert!(f.svm.get_account(&v1_pda).is_none_or(|a| a.data.is_empty()));
    // Existing 82B zero-supply lp_mint PDA remains on-chain!
    assert_eq!(f.svm.get_account(&lp_mint_pda).unwrap().data.len(), 82);

    // Re-initialize the SAME canonical PDA reusing the existing 82B lp_mint PDA (`AR-M1-005`)!
    let creator_lp = derive_ata(&f.payer.pubkey(), &SPL_TOKEN_ID, &lp_mint_pda);
    let reinit_ix = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &pool_pda,
        false,
        &f.mint_0,
        &f.mint_1,
        &f.creator_0,
        &f.creator_1,
        &creator_lp,
        &f.prog_0,
        &f.prog_1,
        InitializeIx::new(0, 0, 3, 0, 0, 0, 0, nonce, 500, 10_000_000, 10_000_000, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[reinit_ix]);
    let reinit_pool = read_pool_state(&f.svm, &pool_pda);
    assert_eq!(reinit_pool.lp_supply, 10_000_000);
    assert_eq!(
        read_mint_supply(&f.svm, &lp_mint_pda),
        10_000_000 - MINIMUM_LIQUIDITY
    );
}

#[test]
fn minimum_liquidity_lock_and_supply_reconciliation_6020() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 10_000_000, 10_000_000, 0);
    let kp_dust = Keypair::new();
    let lp_dust = derive_ata(
        &f.payer.pubkey(),
        &SPL_TOKEN_ID,
        &derive_lp_mint_pda(&kp_dust.pubkey()).0,
    );
    // isqrt(1_000 * 1_000) == 1_000 <= MINIMUM_LIQUIDITY -> 6020
    let dust_ix = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &kp_dust.pubkey(),
        true,
        &f.mint_0,
        &f.mint_1,
        &f.creator_0,
        &f.creator_1,
        &lp_dust,
        &f.prog_0,
        &f.prog_1,
        InitializeIx::new(0, 1, 3, 0, 0, 0, 0, 0, 500, 1_000, 1_000, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[&kp_dust], &[dust_ix]),
        ProtocolError::InitLpAmountTooLess,
    );

    let pool = read_pool_state(&f.svm, &f.pool_state);
    let lp_mint = Address::new_from_array(pool.lp_mint);
    assert_eq!(pool.lp_supply, 10_000_000);
    assert_eq!(
        read_token_amount(&f.svm, &f.creator_lp),
        10_000_000 - MINIMUM_LIQUIDITY
    );
    assert_eq!(
        read_mint_supply(&f.svm, &lp_mint),
        10_000_000 - MINIMUM_LIQUIDITY
    );

    // Deposit + Withdraw reconciliation
    let dep_ix = build_deposit_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        &f.creator_lp,
        &pool,
        DepositIx::new(2_500_000, 3_000_000, 3_000_000, 0, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[dep_ix]);
    let pool_after_dep = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool_after_dep.lp_supply, 12_500_000);
    assert_eq!(
        read_mint_supply(&f.svm, &lp_mint) + MINIMUM_LIQUIDITY,
        pool_after_dep.lp_supply
    );

    // Attempting to withdraw all 12,499,001 shares (dipping below MINIMUM_LIQUIDITY) fails 6025.
    let over_wd = build_withdraw_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        &f.creator_lp,
        &pool_after_dep,
        WithdrawIx::new(12_499_001, 1, 1, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[over_wd]),
        ProtocolError::InsufficientReserves,
    );

    // Withdrawing 1,000,000 shares succeeds cleanly.
    let ok_wd = build_withdraw_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        &f.creator_lp,
        &pool_after_dep,
        WithdrawIx::new(1_000_000, 900_000, 900_000, 0, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[ok_wd]);
    let pool_after_wd = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool_after_wd.lp_supply, 11_500_000);
    assert_eq!(
        read_mint_supply(&f.svm, &lp_mint) + MINIMUM_LIQUIDITY,
        pool_after_wd.lp_supply
    );
}

#[test]
fn vault_donation_immunity() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 10_000_000, 10_000_000, 0);
    let pool_before = read_pool_state(&f.svm, &f.pool_state);
    let v0 = Address::new_from_array(pool_before.token_0_vault);

    // Attacker directly donates 50,000,000 tokens into token_0_vault outside AMM instructions.
    send_tx(
        &mut f.svm,
        &f.payer,
        &[],
        &[ix_transfer_checked(
            &SPL_TOKEN_ID,
            &f.creator_0,
            &f.mint_0,
            &v0,
            &f.payer.pubkey(),
            50_000_000,
            6,
        )],
    );
    assert_eq!(read_token_amount(&f.svm, &v0), 60_000_000);

    // Swap must still price strictly against tracked 10M/10M reserves (`amm-math` parity).
    let fee_cfg = FeeConfig::with_protocol_split(2_500, 120_000, 80_000, 500).unwrap();
    let expected = swap_base_input(1_000_000, 10_000_000, 10_000_000, &fee_cfg).unwrap();

    let out_before = read_token_amount(&f.svm, &f.creator_1);
    let swap_ix = build_swap_base_in_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool_before,
        None,
        SwapBaseInIx::new(1_000_000, expected.amount_out, 0, 0, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[swap_ix]);
    let out_after = read_token_amount(&f.svm, &f.creator_1);
    assert_eq!(out_after - out_before, expected.amount_out);

    let pool_after = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool_after.vault_0_amount, 11_000_000);
    assert_eq!(read_token_amount(&f.svm, &v0), 61_000_000);
}

#[test]
fn enforces_ar_m1_001_fee_split_ar_m1_008_modes_and_referral_carve_out() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 50_000_000, 50_000_000, 0);

    // `AR-M1-008`: QuoteOnlyToken0 (1) and QuoteOnlyToken1 (2) MUST fail with 6017.
    for bad_mode in [1u8, 2u8] {
        let kp = Keypair::new();
        let lp = derive_ata(
            &f.payer.pubkey(),
            &SPL_TOKEN_ID,
            &derive_lp_mint_pda(&kp.pubkey()).0,
        );
        let ix = build_initialize_ix(
            &f.payer.pubkey(),
            &f.amm_config,
            &kp.pubkey(),
            true,
            &f.mint_0,
            &f.mint_1,
            &f.creator_0,
            &f.creator_1,
            &lp,
            &f.prog_0,
            &f.prog_1,
            InitializeIx::new(
                0, 1, bad_mode, 0, 0, 0, 0, 0, 500, 10_000_000, 10_000_000, 0,
            ),
        );
        assert_custom_err(
            send_tx_expect_err(&mut f.svm, &f.payer, &[&kp], &[ix]),
            ProtocolError::InvalidFeeRateConfiguration,
        );
    }

    // Create a second identical pool (nonce = 1) to compare unreferred vs referred swaps head-to-head.
    let (pool_ref, _) = derive_canonical_pool_pda(0, &f.amm_config, &f.mint_0, &f.mint_1, 1);
    let lp_ref = derive_ata(
        &f.payer.pubkey(),
        &SPL_TOKEN_ID,
        &derive_lp_mint_pda(&pool_ref).0,
    );
    let init_ref = build_initialize_ix(
        &f.payer.pubkey(),
        &f.amm_config,
        &pool_ref,
        false,
        &f.mint_0,
        &f.mint_1,
        &f.creator_0,
        &f.creator_1,
        &lp_ref,
        &f.prog_0,
        &f.prog_1,
        InitializeIx::new(0, 0, 0, 0, 0, 0, 0, 1, 500, 50_000_000, 50_000_000, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[init_ref]);

    let pool_a = read_pool_state(&f.svm, &f.pool_state);
    let pool_b = read_pool_state(&f.svm, &pool_ref);

    let fee_cfg = FeeConfig::with_protocol_split(2_500, 120_000, 80_000, 500).unwrap();
    let quote = swap_base_input(10_000_000, 50_000_000, 50_000_000, &fee_cfg).unwrap();

    // Unreferred swap on pool_a
    let out_before_a = read_token_amount(&f.svm, &f.creator_1);
    let meta_a = send_tx(
        &mut f.svm,
        &f.payer,
        &[],
        &[build_swap_base_in_ix(
            &f.payer.pubkey(),
            &f.pool_state,
            &f.creator_0,
            &f.creator_1,
            true,
            &pool_a,
            None,
            SwapBaseInIx::new(10_000_000, quote.amount_out, 0, 0, 0),
        )],
    );
    let out_a = read_token_amount(&f.svm, &f.creator_1) - out_before_a;

    // Referred swap on pool_b
    let host = Keypair::new();
    let host_ata = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &host.pubkey(),
        &f.mint_0,
        &f.prog_0,
        None,
        0,
        6,
    );
    let out_before_b = read_token_amount(&f.svm, &f.creator_1);
    let meta_b = send_tx(
        &mut f.svm,
        &f.payer,
        &[],
        &[build_swap_base_in_ix(
            &f.payer.pubkey(),
            &pool_ref,
            &f.creator_0,
            &f.creator_1,
            true,
            &pool_b,
            Some(&host_ata),
            SwapBaseInIx::new(10_000_000, quote.amount_out, 1, 0, 0),
        )],
    );
    let out_b = read_token_amount(&f.svm, &f.creator_1) - out_before_b;

    // Identical trader output regardless of referral!
    assert_eq!(out_a, quote.amount_out);
    assert_eq!(out_b, out_a);

    // 20% referral carve-out from protocol_fee
    let expected_ref_fee = quote.protocol_fee * 2_000 / 10_000;
    assert_eq!(read_token_amount(&f.svm, &host_ata), expected_ref_fee);

    let post_a = read_pool_state(&f.svm, &f.pool_state);
    let post_b = read_pool_state(&f.svm, &pool_ref);
    assert_eq!(post_a.protocol_fees_token_0, quote.protocol_fee);
    assert_eq!(
        post_b.protocol_fees_token_0,
        quote.protocol_fee - expected_ref_fee
    );
    assert_eq!(post_a.fund_fees_token_0, quote.fund_fee);
    assert_eq!(post_a.creator_fees_token_0, quote.creator_fee);

    // `AR-M1-001`: SwapEvent.trade_fee == LP trade + protocol + fund
    let ev_a = match decode_events_from_meta(&meta_a)[0] {
        AmmEvent::Swap(s) => s,
        _ => panic!("expected SwapEvent"),
    };
    assert_eq!(
        ev_a.trade_fee,
        quote.trade_fee + quote.protocol_fee + quote.fund_fee
    );
    let ev_b = match decode_events_from_meta(&meta_b)[0] {
        AmmEvent::Swap(s) => s,
        _ => panic!("expected SwapEvent"),
    };
    assert_eq!(ev_b.trade_fee, ev_a.trade_fee);
    assert_eq!(ev_b.referral_fee, expected_ref_fee);
    assert_eq!(ev_b.referral_host, host_ata.to_bytes());
}

#[test]
fn protocol_fund_and_creator_fee_claims_enforce_canonical_atas() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 50_000_000, 50_000_000, 0);
    let pool_pre = read_pool_state(&f.svm, &f.pool_state);

    // Execute two opposite-direction swaps so fees accrue in both tokens.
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
            &pool_pre,
            None,
            SwapBaseInIx::new(10_000_000, 1, 0, 0, 0),
        )],
    );
    let pool_mid = read_pool_state(&f.svm, &f.pool_state);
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
            &pool_mid,
            None,
            SwapBaseInIx::new(10_000_000, 1, 0, 0, 0),
        )],
    );

    let pool = read_pool_state(&f.svm, &f.pool_state);
    let proto_0 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.protocol_owner.pubkey(),
        &f.mint_0,
        &f.prog_0,
        None,
        0,
        6,
    );
    let proto_1 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.protocol_owner.pubkey(),
        &f.mint_1,
        &f.prog_1,
        None,
        0,
        6,
    );
    let fund_0 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.fund_owner.pubkey(),
        &f.mint_0,
        &f.prog_0,
        None,
        0,
        6,
    );
    let fund_1 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.fund_owner.pubkey(),
        &f.mint_1,
        &f.prog_1,
        None,
        0,
        6,
    );

    // Non-canonical SPL token account owned by protocol_owner MUST revert with 6003.
    let rogue_proto_0 = universal_amm_litesvm_tests::create_spl_account(
        &mut f.svm,
        &f.payer,
        &f.mint_0,
        &f.protocol_owner.pubkey(),
    );
    let bad_proto_ix = build_collect_protocol_and_fund_fees_ix(
        &f.ops_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &pool,
        &rogue_proto_0.pubkey(),
        &proto_1,
        &fund_0,
        &fund_1,
        CollectProtocolAndFundFeesIx::new(0, u64::MAX, u64::MAX, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.ops_authority, &[], &[bad_proto_ix]),
        ProtocolError::InvalidPdaDerivation,
    );

    // Canonical ATAs succeed and preserve effective reserves!
    let r0_before = effective_reserves(
        pool.vault_0_amount,
        pool.protocol_fees_token_0,
        pool.fund_fees_token_0,
        pool.creator_fees_token_0,
    )
    .unwrap();
    let ok_proto_ix = build_collect_protocol_and_fund_fees_ix(
        &f.ops_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &pool,
        &proto_0,
        &proto_1,
        &fund_0,
        &fund_1,
        CollectProtocolAndFundFeesIx::new(0, u64::MAX, u64::MAX, 0, 0),
    );
    let meta = send_tx(&mut f.svm, &f.ops_authority, &[], &[ok_proto_ix]);
    assert_eq!(decode_events_from_meta(&meta).len(), 2);
    assert_eq!(
        read_token_amount(&f.svm, &proto_0),
        pool.protocol_fees_token_0
    );
    assert_eq!(read_token_amount(&f.svm, &fund_0), pool.fund_fees_token_0);

    // Creator fee claim: non-canonical ATA owned by creator fails 6003; canonical ATA succeeds permissionlessly!
    let rogue_creator_0 = universal_amm_litesvm_tests::create_spl_account(
        &mut f.svm,
        &f.payer,
        &f.mint_0,
        &f.payer.pubkey(),
    );
    let crank = Keypair::new();
    f.svm.airdrop(&crank.pubkey(), LAMPORTS_PER_SOL).unwrap();
    let bad_creator_ix = build_collect_creator_fee_permissionless_ix(
        &crank.pubkey(),
        &f.pool_state,
        &pool,
        &rogue_creator_0.pubkey(),
        &f.creator_1,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &crank, &[], &[bad_creator_ix]),
        ProtocolError::InvalidPdaDerivation,
    );

    let pre_c0 = read_token_amount(&f.svm, &f.creator_0);
    let ok_creator_ix = build_collect_creator_fee_permissionless_ix(
        &crank.pubkey(),
        &f.pool_state,
        &pool,
        &f.creator_0,
        &f.creator_1,
    );
    send_tx(&mut f.svm, &crank, &[], &[ok_creator_ix]);
    assert_eq!(
        read_token_amount(&f.svm, &f.creator_0) - pre_c0,
        pool.creator_fees_token_0
    );

    let post = read_pool_state(&f.svm, &f.pool_state);
    let r0_after = effective_reserves(
        post.vault_0_amount,
        post.protocol_fees_token_0,
        post.fund_fees_token_0,
        post.creator_fees_token_0,
    )
    .unwrap();
    assert_eq!(r0_before, r0_after);
}

#[test]
fn swap_base_in_and_out_exact_slippage_boundaries_and_token_2022_transfer_fees() {
    // Test Token-2022 (200 bps, max_fee 1_000_000) <-> Token-2022 (150 bps, max_fee 1_000_000)
    let mut f = PoolFixture::new(
        true, true, 200, 1_000_000, 150, 1_000_000, 3, 0, 50_000_000, 50_000_000, 0,
    );
    let pool = read_pool_state(&f.svm, &f.pool_state);
    let fee_cfg = FeeConfig::with_protocol_split(2_500, 120_000, 80_000, 500).unwrap();
    let tax_0 = TransferFeeConfig::new(200, 1_000_000).unwrap();
    let tax_1 = TransferFeeConfig::new(150, 1_000_000).unwrap();

    // 1. SwapBaseIn exact quote vs quote + 1 -> 6026
    let quote_in = swap_base_input_with_transfer_fees(
        5_000_000,
        pool.vault_0_amount,
        pool.vault_1_amount,
        &fee_cfg,
        &tax_0,
        &tax_1,
    )
    .unwrap();

    let bad_in = build_swap_base_in_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool,
        None,
        SwapBaseInIx::new(5_000_000, quote_in.net_user_amount_out + 1, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[bad_in]),
        ProtocolError::SlippageExceeded,
    );

    let out_before = read_token_amount(&f.svm, &f.creator_1);
    let ok_in = build_swap_base_in_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool,
        None,
        SwapBaseInIx::new(5_000_000, quote_in.net_user_amount_out, 0, 0, 0),
    );
    let meta_in = send_tx(&mut f.svm, &f.payer, &[], &[ok_in]);
    assert_eq!(
        read_token_amount(&f.svm, &f.creator_1) - out_before,
        quote_in.net_user_amount_out
    );
    let ev_in = match decode_events_from_meta(&meta_in)[0] {
        AmmEvent::Swap(s) => s,
        _ => panic!("expected SwapEvent"),
    };
    assert_eq!(ev_in.inbound_transfer_fee, quote_in.inbound_transfer_fee);
    assert_eq!(ev_in.outbound_transfer_fee, quote_in.outbound_transfer_fee);

    // 2. SwapBaseOut exact quote vs quote - 1 -> 6026
    let pool2 = read_pool_state(&f.svm, &f.pool_state);
    let (r0, r1) = effective_reserves(
        pool2.vault_0_amount,
        pool2.protocol_fees_token_0,
        pool2.fund_fees_token_0,
        pool2.creator_fees_token_0,
    )
    .and_then(|r0| {
        effective_reserves(
            pool2.vault_1_amount,
            pool2.protocol_fees_token_1,
            pool2.fund_fees_token_1,
            pool2.creator_fees_token_1,
        )
        .map(|r1| (r0, r1))
    })
    .unwrap();

    let desired_net_out = 2_000_000u64;
    let quote_out =
        swap_base_output_with_transfer_fees(desired_net_out, r0, r1, &fee_cfg, &tax_0, &tax_1)
            .unwrap();

    let bad_out = build_swap_base_out_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool2,
        None,
        SwapBaseOutIx::new(quote_out.gross_user_amount_in - 1, desired_net_out, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[bad_out]),
        ProtocolError::SlippageExceeded,
    );

    let in_before = read_token_amount(&f.svm, &f.creator_0);
    let out_before2 = read_token_amount(&f.svm, &f.creator_1);
    let ok_out = build_swap_base_out_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool2,
        None,
        SwapBaseOutIx::new(quote_out.gross_user_amount_in, desired_net_out, 0, 0, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[ok_out]);
    assert_eq!(
        in_before - read_token_amount(&f.svm, &f.creator_0),
        quote_out.gross_user_amount_in
    );
    assert_eq!(
        read_token_amount(&f.svm, &f.creator_1) - out_before2,
        quote_out.net_user_amount_out
    );

    // 3. TransferFeeCalculationOverflow (6029) when desired_net_out + max_fee > u64::MAX
    let mut f_max = PoolFixture::new(
        false, true, 0, 0, 200, 1_000_000, 3, 0, 50_000_000, 50_000_000, 0,
    );
    let pool_max = read_pool_state(&f_max.svm, &f_max.pool_state);
    let overflow_out = build_swap_base_out_ix(
        &f_max.payer.pubkey(),
        &f_max.pool_state,
        &f_max.creator_0,
        &f_max.creator_1,
        true,
        &pool_max,
        None,
        SwapBaseOutIx::new(u64::MAX, u64::MAX - 10, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f_max.svm, &f_max.payer, &[], &[overflow_out]),
        ProtocolError::TransferFeeCalculationOverflow,
    );

    // 4. SPL <-> SPL SwapBaseIn & SwapBaseOut exact 1-unit slippage boundary
    let mut f_spl = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 50_000_000, 50_000_000, 0);
    let p_spl = read_pool_state(&f_spl.svm, &f_spl.pool_state);
    let q_spl_out = swap_base_output(
        1_000_000,
        p_spl.vault_0_amount,
        p_spl.vault_1_amount,
        &fee_cfg,
    )
    .unwrap();
    let bad_spl_out = build_swap_base_out_ix(
        &f_spl.payer.pubkey(),
        &f_spl.pool_state,
        &f_spl.creator_0,
        &f_spl.creator_1,
        true,
        &p_spl,
        None,
        SwapBaseOutIx::new(q_spl_out.amount_in - 1, 1_000_000, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f_spl.svm, &f_spl.payer, &[], &[bad_spl_out]),
        ProtocolError::SlippageExceeded,
    );
    let ok_spl_out = build_swap_base_out_ix(
        &f_spl.payer.pubkey(),
        &f_spl.pool_state,
        &f_spl.creator_0,
        &f_spl.creator_1,
        true,
        &p_spl,
        None,
        SwapBaseOutIx::new(q_spl_out.amount_in, 1_000_000, 0, 0, 0),
    );
    send_tx(&mut f_spl.svm, &f_spl.payer, &[], &[ok_spl_out]);
}

#[test]
fn update_pool_status_blocks_ops_disable_withdraw_and_allows_emergency_withdraw() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 10_000_000, 10_000_000, 0);

    // Ops CANNOT set STATUS_DISABLE_WITHDRAW (0x02) -> 6012
    let bad_status = build_update_pool_status_ix(
        &f.ops_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        STATUS_DISABLE_WITHDRAW,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.ops_authority, &[], &[bad_status]),
        ProtocolError::InvalidPoolStatusBits,
    );

    // Setting STATUS_EMERGENCY_WITHDRAW_ONLY (0x08) succeeds, blocks Deposit & Swap, allows Withdraw!
    let emerg = build_update_pool_status_ix(
        &f.ops_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        STATUS_EMERGENCY_WITHDRAW_ONLY,
    );
    send_tx(&mut f.svm, &f.ops_authority, &[], &[emerg]);
    let pool = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool.status, STATUS_EMERGENCY_WITHDRAW_ONLY);

    let dep_blocked = build_deposit_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        &f.creator_lp,
        &pool,
        DepositIx::new(100_000, 1_000_000, 1_000_000, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[dep_blocked]),
        ProtocolError::PoolDepositsDisabled,
    );

    let swap_blocked = build_swap_base_in_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool,
        None,
        SwapBaseInIx::new(100_000, 1, 0, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[swap_blocked]),
        ProtocolError::PoolSwapsDisabled,
    );

    let wd_ok = build_withdraw_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        &f.creator_lp,
        &pool,
        WithdrawIx::new(1_000_000, 900_000, 900_000, 0, 0),
    );
    send_tx(&mut f.svm, &f.payer, &[], &[wd_ok]);
}

#[test]
fn emit_cpi_anti_spoofing_10kb_log_immunity_and_spl_swap_cu_under_35k() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 50_000_000, 50_000_000, 0);
    let pool = read_pool_state(&f.svm, &f.pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);

    // 1. Direct spoof of EVENT_IX_TAG_LE MUST revert with UnauthorizedEventEmission (6009)
    let mut spoof_wire = vec![0u8; 240];
    spoof_wire[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
    spoof_wire[8..16].copy_from_slice(&SWAP_EVENT_DISCRIMINATOR);
    let spoof_ix = Instruction {
        program_id,
        accounts: vec![AccountMeta::new_readonly(event_authority, false)],
        data: spoof_wire,
    };
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[spoof_ix]),
        ProtocolError::UnauthorizedEventEmission,
    );

    // 2. Standalone SPL <-> SPL SwapBaseIn CU measurement (must be <= 35,000 CU)
    let swap_ix = build_swap_base_in_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        true,
        &pool,
        None,
        SwapBaseInIx::new(1_000_000, 1, 0, 0, 0),
    );
    let cu_meta = send_tx(&mut f.svm, &f.payer, &[], std::slice::from_ref(&swap_ix));
    eprintln!(
        "[CU-CPMM] SPL<->SPL SwapBaseIn + emit_cpi! = {} CU",
        cu_meta.compute_units_consumed
    );
    assert!(
        cu_meta.compute_units_consumed <= 35_000,
        "SPL<->SPL swap exceeded 35,000 CU budget: {}",
        cu_meta.compute_units_consumed
    );

    // 3. 10 KB log-truncation immunity: pack 15 SwapBaseIn instructions into one tx
    //    (60 trace instructions <= 64 max, ~13 KB of logs > 10 KB)
    //    so Solana's 10 KB LogCollector truncates logs while emit_cpi! preserves all 15 SwapEvents!
    let mut ixs = Vec::with_capacity(15);
    for _ in 0..15 {
        ixs.push(swap_ix.clone());
    }
    let log_meta = send_tx(&mut f.svm, &f.payer, &[], &ixs);
    assert!(
        log_meta.logs.iter().any(|l| l.contains("Log truncated")),
        "expected Solana LogCollector to hit 10KB truncation"
    );
    let events = decode_events_from_meta(&log_meta);
    assert_eq!(events.len(), 15);
    assert!(events.iter().all(|e| matches!(e, AmmEvent::Swap(_))));
}

#[test]
#[allow(deprecated)]
fn simd_0437_step2_and_step5_dynamic_rent_budgets() {
    for (label, lpby, eff_lpb, max_lean, exact_t22_lean, exact_t22_twap) in [
        (
            "Step 2 (5,080 L/B)",
            2_540u64,
            5_080u64,
            8_834_120u64,
            8_834_120u64,
            12_085_320u64,
        ),
        (
            "Step 5 (696 L/B)",
            348u64,
            696u64,
            1_210_344u64,
            1_210_344u64,
            1_655_784u64,
        ),
    ] {
        // Lean SPL<->SPL
        let mut svm = setup_svm_with_universal_amm().0;
        let mut rent = svm.get_sysvar::<Rent>();
        rent.lamports_per_byte_year = lpby;
        rent.exemption_threshold = 2.0;
        svm.set_sysvar::<Rent>(&rent);

        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 10 * LAMPORTS_PER_SOL).unwrap();
        seed_universal_amm_program_data(&mut svm, Some(&payer.pubkey()));
        let (amm_config, _) = derive_amm_config_pda(0);
        send_tx(
            &mut svm,
            &payer,
            &[],
            &[build_initialize_amm_config_ix(
                &payer.pubkey(),
                &amm_config,
                &payer.pubkey(),
                &payer.pubkey(),
                &payer.pubkey(),
                InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 500, 200_000, 1, 0),
            )],
        );

        let (m0, m1) = sort_mint_pair(
            create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6),
            create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6),
        );
        let c0 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &m0.pubkey(),
            &SPL_TOKEN_ID,
            Some(&payer),
            100_000_000,
            6,
        );
        let c1 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &m1.pubkey(),
            &SPL_TOKEN_ID,
            Some(&payer),
            100_000_000,
            6,
        );

        let (pool_lean, _) =
            derive_canonical_pool_pda(0, &amm_config, &m0.pubkey(), &m1.pubkey(), 0);
        let lp_lean = derive_ata(
            &payer.pubkey(),
            &SPL_TOKEN_ID,
            &derive_lp_mint_pda(&pool_lean).0,
        );
        send_tx(
            &mut svm,
            &payer,
            &[],
            &[build_initialize_ix(
                &payer.pubkey(),
                &amm_config,
                &pool_lean,
                false,
                &m0.pubkey(),
                &m1.pubkey(),
                &c0,
                &c1,
                &lp_lean,
                &SPL_TOKEN_ID,
                &SPL_TOKEN_ID,
                InitializeIx::new(0, 0, 3, 0, 0, 0, 0, 0, 500, 10_000_000, 10_000_000, 0),
            )],
        );
        let spl_total: u64 = [
            pool_lean,
            derive_vault_pda(&pool_lean, &m0.pubkey()).0,
            derive_vault_pda(&pool_lean, &m1.pubkey()).0,
            derive_lp_mint_pda(&pool_lean).0,
            lp_lean,
        ]
        .iter()
        .map(|k| svm.get_account(k).unwrap().lamports)
        .sum();
        assert!(
            spl_total <= max_lean,
            "{label}: SPL lean {spl_total} > {max_lean}"
        );
        assert_eq!(spl_total, 1_729 * eff_lpb);

        // Bare Token-2022 <-> Token-2022 Lean (1,739B) and TWAP (2,379B)
        let mut t0 = Keypair::new();
        let mut t1 = Keypair::new();
        if t0.pubkey().to_bytes() > t1.pubkey().to_bytes() {
            core::mem::swap(&mut t0, &mut t1);
        }
        let mint_rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
        for kp in [&t0, &t1] {
            send_tx(
                &mut svm,
                &payer,
                &[kp],
                &[
                    create_account_ix(
                        &payer.pubkey(),
                        &kp.pubkey(),
                        mint_rent,
                        BASE_MINT_LEN as u64,
                        &TOKEN_2022_ID,
                    ),
                    ix_initialize_mint2(&TOKEN_2022_ID, &kp.pubkey(), 6, &payer.pubkey(), None),
                ],
            );
        }
        let tc0 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &t0.pubkey(),
            &TOKEN_2022_ID,
            Some(&payer),
            100_000_000,
            6,
        );
        let tc1 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &t1.pubkey(),
            &TOKEN_2022_ID,
            Some(&payer),
            100_000_000,
            6,
        );

        let (pool_t22_lean, _) =
            derive_canonical_pool_pda(0, &amm_config, &t0.pubkey(), &t1.pubkey(), 0);
        let lp_t22_lean = derive_ata(
            &payer.pubkey(),
            &SPL_TOKEN_ID,
            &derive_lp_mint_pda(&pool_t22_lean).0,
        );
        send_tx(
            &mut svm,
            &payer,
            &[],
            &[build_initialize_ix(
                &payer.pubkey(),
                &amm_config,
                &pool_t22_lean,
                false,
                &t0.pubkey(),
                &t1.pubkey(),
                &tc0,
                &tc1,
                &lp_t22_lean,
                &TOKEN_2022_ID,
                &TOKEN_2022_ID,
                InitializeIx::new(0, 0, 3, 0, 0, 0, 0, 0, 500, 10_000_000, 10_000_000, 0),
            )],
        );
        let t22_lean_total: u64 = [
            pool_t22_lean,
            derive_vault_pda(&pool_t22_lean, &t0.pubkey()).0,
            derive_vault_pda(&pool_t22_lean, &t1.pubkey()).0,
            derive_lp_mint_pda(&pool_t22_lean).0,
            lp_t22_lean,
        ]
        .iter()
        .map(|k| svm.get_account(k).unwrap().lamports)
        .sum();
        assert_eq!(t22_lean_total, exact_t22_lean);

        let (pool_t22_twap, _) =
            derive_canonical_pool_pda(0, &amm_config, &t0.pubkey(), &t1.pubkey(), 1);
        let lp_t22_twap = derive_ata(
            &payer.pubkey(),
            &SPL_TOKEN_ID,
            &derive_lp_mint_pda(&pool_t22_twap).0,
        );
        send_tx(
            &mut svm,
            &payer,
            &[],
            &[build_initialize_ix(
                &payer.pubkey(),
                &amm_config,
                &pool_t22_twap,
                false,
                &t0.pubkey(),
                &t1.pubkey(),
                &tc0,
                &tc1,
                &lp_t22_twap,
                &TOKEN_2022_ID,
                &TOKEN_2022_ID,
                InitializeIx::new(0, 0, 3, 1, 0, 0, 0, 1, 500, 10_000_000, 10_000_000, 0),
            )],
        );
        let t22_twap_total: u64 = [
            pool_t22_twap,
            derive_vault_pda(&pool_t22_twap, &t0.pubkey()).0,
            derive_vault_pda(&pool_t22_twap, &t1.pubkey()).0,
            derive_lp_mint_pda(&pool_t22_twap).0,
            lp_t22_twap,
        ]
        .iter()
        .map(|k| svm.get_account(k).unwrap().lamports)
        .sum();
        assert_eq!(t22_twap_total, exact_t22_twap);
        eprintln!("[RENT-CPMM] {label}: SPL_lean={spl_total}, T22_lean={t22_lean_total}, T22_twap={t22_twap_total}");
    }
}

#[test]
fn universal_amm_program_data_pda_matches_precomputed_constant() {
    let (pda, _) = derive_universal_amm_program_data_pda();
    assert_eq!(
        pda.to_bytes(),
        universal_amm::instructions::admin::UNIVERSAL_AMM_PROGRAM_DATA_PDA
    );
}

#[test]
fn initialize_amm_config_governance_binding_and_self_cpi_events() {
    let (mut svm, _) = setup_svm_with_universal_amm();
    let upgrade_authority = Keypair::new();
    let ops_authority = Keypair::new();
    let emergency_pause_authority = Keypair::new();
    let protocol_owner = Keypair::new();
    let fund_owner = Keypair::new();
    let stranger = Keypair::new();
    for kp in [&upgrade_authority, &ops_authority, &stranger] {
        svm.airdrop(&kp.pubkey(), 10 * LAMPORTS_PER_SOL).unwrap();
    }

    let (program_data_pda, _) = derive_universal_amm_program_data_pda();
    let (cfg0, _) = derive_amm_config_pda(0);
    let args0 = InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 1_000, 200_000, 1, 0);

    // 1. Forged ProgramData PDA (random account) -> 6003 InvalidPdaDerivation
    let fake_pda = Keypair::new().pubkey();
    let bad_pda_ix = build_initialize_amm_config_ix_with_proof(
        &upgrade_authority.pubkey(),
        &ops_authority.pubkey(),
        &fake_pda,
        &cfg0,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args0,
    );
    assert_custom_err(
        send_tx_expect_err(&mut svm, &upgrade_authority, &[], &[bad_pda_ix]),
        ProtocolError::InvalidPdaDerivation,
    );

    // 2. Forged ProgramData owner (SystemProgram instead of BPFLoaderUpgradeable) -> 6002 InvalidAccountOwner
    svm.set_account(
        program_data_pda,
        Account {
            lamports: svm.get_sysvar::<Rent>().minimum_balance(45),
            data: vec![0u8; 45],
            owner: SYSTEM_PROGRAM_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let bad_owner_ix = build_initialize_amm_config_ix_with_proof(
        &upgrade_authority.pubkey(),
        &ops_authority.pubkey(),
        &program_data_pda,
        &cfg0,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args0,
    );
    assert_custom_err(
        send_tx_expect_err(&mut svm, &upgrade_authority, &[], &[bad_owner_ix]),
        ProtocolError::InvalidAccountOwner,
    );

    // 3. Immutable ProgramData (upgrade_authority = None) -> 6010 UnauthorizedAuthority
    seed_universal_amm_program_data(&mut svm, None);
    let immut_ix = build_initialize_amm_config_ix_with_proof(
        &upgrade_authority.pubkey(),
        &ops_authority.pubkey(),
        &program_data_pda,
        &cfg0,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args0,
    );
    assert_custom_err(
        send_tx_expect_err(&mut svm, &upgrade_authority, &[], &[immut_ix]),
        ProtocolError::UnauthorizedAuthority,
    );

    // 4. Valid ProgramData with unrelated signer -> 6010 UnauthorizedAuthority
    seed_universal_amm_program_data(&mut svm, Some(&upgrade_authority.pubkey()));
    let stranger_root_ix = build_initialize_amm_config_ix_with_proof(
        &stranger.pubkey(),
        &ops_authority.pubkey(),
        &program_data_pda,
        &cfg0,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args0,
    );
    assert_custom_err(
        send_tx_expect_err(&mut svm, &stranger, &[], &[stranger_root_ix]),
        ProtocolError::UnauthorizedAuthority,
    );

    // 5. Authorized upgrade_authority creates AmmConfig(0) designating distinct ops_authority -> authority_class=1
    let ok_root_ix = build_initialize_amm_config_ix_with_proof(
        &upgrade_authority.pubkey(),
        &ops_authority.pubkey(),
        &program_data_pda,
        &cfg0,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args0,
    );
    let meta0 = send_tx(&mut svm, &upgrade_authority, &[], &[ok_root_ix]);
    let stored0 = read_amm_config(&svm, &cfg0);
    assert_eq!(stored0.index, 0);
    assert_eq!(stored0.ops_authority, ops_authority.pubkey().to_bytes());
    assert_eq!(
        stored0.emergency_pause_authority,
        emergency_pause_authority.pubkey().to_bytes()
    );
    let evs0 = decode_events_from_meta(&meta0);
    assert_eq!(evs0.len(), 1);
    match evs0[0] {
        AmmEvent::AmmConfigInitialized(ev) => {
            assert_eq!(ev.amm_config, cfg0.to_bytes());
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
            assert_eq!(ev.trade_fee_rate, 2_500);
            assert_eq!(ev.index, 0);
            assert_eq!(ev.authority_class, 1);
        }
        other => panic!("expected AmmConfigInitializedEvent, got {other:?}"),
    }

    // 6. ops_authority cannot escalate ops_authority_account when creating AmmConfig(1) -> 6010
    let (cfg1, _) = derive_amm_config_pda(1);
    let args1 = InitializeAmmConfigIx::new(1, 0, 5_000, 100_000, 50_000, 500, 200_000, 1, 0);
    let escalate_ix = build_initialize_amm_config_ix_with_proof(
        &ops_authority.pubkey(),
        &stranger.pubkey(),
        &cfg0,
        &cfg1,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args1,
    );
    assert_custom_err(
        send_tx_expect_err(&mut svm, &ops_authority, &[], &[escalate_ix]),
        ProtocolError::UnauthorizedAuthority,
    );

    // 7. Unrelated signer using AmmConfig(0) proof -> 6010
    let stranger_tier_ix = build_initialize_amm_config_ix_with_proof(
        &stranger.pubkey(),
        &ops_authority.pubkey(),
        &cfg0,
        &cfg1,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args1,
    );
    assert_custom_err(
        send_tx_expect_err(&mut svm, &stranger, &[], &[stranger_tier_ix]),
        ProtocolError::UnauthorizedAuthority,
    );

    // 8. Non-root AmmConfig(1) proof with wrong PDA (or fake proof) -> 6003
    let bad_tier_proof = build_initialize_amm_config_ix_with_proof(
        &ops_authority.pubkey(),
        &ops_authority.pubkey(),
        &fake_pda,
        &cfg1,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args1,
    );
    assert_custom_err(
        send_tx_expect_err(&mut svm, &ops_authority, &[], &[bad_tier_proof]),
        ProtocolError::InvalidPdaDerivation,
    );

    // 9. Authorized root ops_authority creates AmmConfig(1) via AmmConfig(0) proof -> authority_class=0
    let ok_tier_ix = build_initialize_amm_config_ix_with_proof(
        &ops_authority.pubkey(),
        &ops_authority.pubkey(),
        &cfg0,
        &cfg1,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args1,
    );
    let meta1 = send_tx(&mut svm, &ops_authority, &[], &[ok_tier_ix]);
    let stored1 = read_amm_config(&svm, &cfg1);
    assert_eq!(stored1.index, 1);
    assert_eq!(stored1.ops_authority, ops_authority.pubkey().to_bytes());
    let evs1 = decode_events_from_meta(&meta1);
    assert_eq!(evs1.len(), 1);
    match evs1[0] {
        AmmEvent::AmmConfigInitialized(ev) => {
            assert_eq!(ev.amm_config, cfg1.to_bytes());
            assert_eq!(ev.authority, ops_authority.pubkey().to_bytes());
            assert_eq!(ev.ops_authority, ops_authority.pubkey().to_bytes());
            assert_eq!(ev.index, 1);
            assert_eq!(ev.authority_class, 0);
        }
        other => panic!("expected AmmConfigInitializedEvent, got {other:?}"),
    }

    // 10. UpgradeAuthority can also create AmmConfig(2) with a fresh ops_authority -> authority_class=1
    let ops2 = Keypair::new();
    let (cfg2, _) = derive_amm_config_pda(2);
    let args2 = InitializeAmmConfigIx::new(2, 0, 10_000, 100_000, 50_000, 500, 200_000, 1, 0);
    let ok_tier2_ix = build_initialize_amm_config_ix_with_proof(
        &upgrade_authority.pubkey(),
        &ops2.pubkey(),
        &program_data_pda,
        &cfg2,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &emergency_pause_authority.pubkey(),
        args2,
    );
    let meta2 = send_tx(&mut svm, &upgrade_authority, &[], &[ok_tier2_ix]);
    assert_eq!(read_amm_config(&svm, &cfg2).ops_authority, ops2.pubkey().to_bytes());
    assert!(matches!(
        decode_events_from_meta(&meta2)[0],
        AmmEvent::AmmConfigInitialized(ev) if ev.index == 2 && ev.authority_class == 1
    ));
}

#[test]
fn update_pool_status_dual_authority_classes_events_and_sovereign_override() {
    let mut f = PoolFixture::new(false, false, 0, 0, 0, 0, 3, 0, 20_000_000, 20_000_000, 0);
    let stranger = Keypair::new();
    f.svm
        .airdrop(&stranger.pubkey(), 2 * LAMPORTS_PER_SOL)
        .unwrap();

    // 1. Ops & Emergency signers can set 0x01, 0x04, 0x08, 0x00 and each emits PoolStatusUpdatedEvent(authority_class=0)
    let mut expected_old = 0u8;
    for (signer, new_status) in [
        (&f.ops_authority, STATUS_DISABLE_DEPOSIT),
        (&f.emergency_pause_authority, STATUS_DISABLE_SWAP),
        (&f.emergency_pause_authority, STATUS_EMERGENCY_WITHDRAW_ONLY),
        (&f.ops_authority, 0u8),
    ] {
        let ix =
            build_update_pool_status_ix(&signer.pubkey(), &f.amm_config, &f.pool_state, new_status);
        let meta = send_tx(&mut f.svm, signer, &[], &[ix]);
        let evs = decode_events_from_meta(&meta);
        assert_eq!(evs.len(), 1);
        match evs[0] {
            AmmEvent::PoolStatusUpdated(ev) => {
                assert_eq!(ev.pool_state, f.pool_state.to_bytes());
                assert_eq!(ev.amm_config, f.amm_config.to_bytes());
                assert_eq!(ev.authority, signer.pubkey().to_bytes());
                assert_eq!(ev.old_status, expected_old);
                assert_eq!(ev.new_status, new_status);
                assert_eq!(ev.authority_class, 0);
            }
            other => panic!("expected PoolStatusUpdatedEvent, got {other:?}"),
        }
        expected_old = new_status;
    }

    // 2. Ops and Emergency signers are rejected 6012 on STATUS_DISABLE_WITHDRAW (0x02) and reserved 0xF0
    for signer in [&f.ops_authority, &f.emergency_pause_authority] {
        for bad in [STATUS_DISABLE_WITHDRAW, 0x10] {
            let ix =
                build_update_pool_status_ix(&signer.pubkey(), &f.amm_config, &f.pool_state, bad);
            assert_custom_err(
                send_tx_expect_err(&mut f.svm, signer, &[], &[ix]),
                ProtocolError::InvalidPoolStatusBits,
            );
        }
    }

    // 3. Unrelated signer fails 6010 on both 5-acct and 6-acct paths
    let bad_5 = build_update_pool_status_ix(
        &stranger.pubkey(),
        &f.amm_config,
        &f.pool_state,
        STATUS_DISABLE_SWAP,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &stranger, &[], &[bad_5]),
        ProtocolError::UnauthorizedAuthority,
    );
    let bad_6 = build_update_pool_status_ix_with_program_data(
        &stranger.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &f.program_data,
        STATUS_DISABLE_WITHDRAW,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &stranger, &[], &[bad_6]),
        ProtocolError::UnauthorizedAuthority,
    );
    // Ops authority passing program_data (attempting class 1) also fails 6010!
    let ops_as_upgrade = build_update_pool_status_ix_with_program_data(
        &f.ops_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &f.program_data,
        STATUS_DISABLE_WITHDRAW,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.ops_authority, &[], &[ops_as_upgrade]),
        ProtocolError::UnauthorizedAuthority,
    );

    // 4. Wrong program_data PDA -> 6003; forged program_data owner -> 6002; revoked upgrade_authority = None -> 6010
    let wrong_pda = Keypair::new().pubkey();
    let ix_wrong_pda = build_update_pool_status_ix_with_program_data(
        &f.upgrade_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &wrong_pda,
        STATUS_DISABLE_WITHDRAW,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.upgrade_authority, &[], &[ix_wrong_pda]),
        ProtocolError::InvalidPdaDerivation,
    );

    let saved_pd = f.svm.get_account(&f.program_data).unwrap();
    f.svm
        .set_account(
            f.program_data,
            Account {
                lamports: saved_pd.lamports,
                data: saved_pd.data.clone(),
                owner: SYSTEM_PROGRAM_ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    let ix_wrong_owner = build_update_pool_status_ix_with_program_data(
        &f.upgrade_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &f.program_data,
        STATUS_DISABLE_WITHDRAW,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.upgrade_authority, &[], &[ix_wrong_owner]),
        ProtocolError::InvalidAccountOwner,
    );

    seed_universal_amm_program_data(&mut f.svm, None);
    let ix_revoked = build_update_pool_status_ix_with_program_data(
        &f.upgrade_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &f.program_data,
        STATUS_DISABLE_WITHDRAW,
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.upgrade_authority, &[], &[ix_revoked]),
        ProtocolError::UnauthorizedAuthority,
    );
    // Restore valid ProgramData with upgrade_authority
    f.svm.set_account(f.program_data, saved_pd).unwrap();
    assert_eq!(
        f.svm.get_account(&f.program_data).unwrap().owner,
        BPF_LOADER_UPGRADEABLE_ID
    );

    // 5. Upgrade Authority is rejected 6012 on (0x08 | 0x02) and 0xF0
    for bad_up in [
        STATUS_EMERGENCY_WITHDRAW_ONLY | STATUS_DISABLE_WITHDRAW,
        0x20,
    ] {
        let ix = build_update_pool_status_ix_with_program_data(
            &f.upgrade_authority.pubkey(),
            &f.amm_config,
            &f.pool_state,
            &f.program_data,
            bad_up,
        );
        assert_custom_err(
            send_tx_expect_err(&mut f.svm, &f.upgrade_authority, &[], &[ix]),
            ProtocolError::InvalidPoolStatusBits,
        );
    }

    // 6. Upgrade Authority sets 0x02 (STATUS_DISABLE_WITHDRAW) -> emits authority_class=1 and blocks Withdraw (6014)
    let disable_wd_ix = build_update_pool_status_ix_with_program_data(
        &f.upgrade_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &f.program_data,
        STATUS_DISABLE_WITHDRAW,
    );
    let disable_meta = send_tx(&mut f.svm, &f.upgrade_authority, &[], &[disable_wd_ix]);
    match decode_events_from_meta(&disable_meta)[0] {
        AmmEvent::PoolStatusUpdated(ev) => {
            assert_eq!(ev.old_status, 0);
            assert_eq!(ev.new_status, STATUS_DISABLE_WITHDRAW);
            assert_eq!(ev.authority_class, 1);
            assert_eq!(ev.authority, f.upgrade_authority.pubkey().to_bytes());
        }
        other => panic!("expected PoolStatusUpdatedEvent, got {other:?}"),
    }
    let pool = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool.status, STATUS_DISABLE_WITHDRAW);
    let wd_blocked = build_withdraw_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &f.creator_0,
        &f.creator_1,
        &f.creator_lp,
        &pool,
        WithdrawIx::new(500_000, 1, 1, 0, 0),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &f.payer, &[], &[wd_blocked]),
        ProtocolError::PoolWithdrawalsDisabled,
    );

    // 7. Emergency/Ops flips 0x02 -> 0x08 (STATUS_EMERGENCY_WITHDRAW_ONLY), re-enabling Withdraw while blocking Deposit/Swap
    let flip_emerg = build_update_pool_status_ix(
        &f.emergency_pause_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        STATUS_EMERGENCY_WITHDRAW_ONLY,
    );
    let flip_meta = send_tx(
        &mut f.svm,
        &f.emergency_pause_authority,
        &[],
        &[flip_emerg],
    );
    match decode_events_from_meta(&flip_meta)[0] {
        AmmEvent::PoolStatusUpdated(ev) => {
            assert_eq!(ev.old_status, STATUS_DISABLE_WITHDRAW);
            assert_eq!(ev.new_status, STATUS_EMERGENCY_WITHDRAW_ONLY);
            assert_eq!(ev.authority_class, 0);
        }
        other => panic!("expected PoolStatusUpdatedEvent, got {other:?}"),
    }
    let pool_emerg = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool_emerg.status, STATUS_EMERGENCY_WITHDRAW_ONLY);
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &f.payer,
            &[],
            &[build_deposit_ix(
                &f.payer.pubkey(),
                &f.pool_state,
                &f.creator_0,
                &f.creator_1,
                &f.creator_lp,
                &pool_emerg,
                DepositIx::new(100_000, 1_000_000, 1_000_000, 0, 0),
            )],
        ),
        ProtocolError::PoolDepositsDisabled,
    );
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &f.payer,
            &[],
            &[build_swap_base_in_ix(
                &f.payer.pubkey(),
                &f.pool_state,
                &f.creator_0,
                &f.creator_1,
                true,
                &pool_emerg,
                None,
                SwapBaseInIx::new(100_000, 1, 0, 0, 0),
            )],
        ),
        ProtocolError::PoolSwapsDisabled,
    );
    send_tx(
        &mut f.svm,
        &f.payer,
        &[],
        &[build_withdraw_ix(
            &f.payer.pubkey(),
            &f.pool_state,
            &f.creator_0,
            &f.creator_1,
            &f.creator_lp,
            &pool_emerg,
            WithdrawIx::new(500_000, 1, 1, 0, 0),
        )],
    );

    // 8. Raw storage (0x08 | 0x02) sovereign override still permits Withdraw!
    let mut pool_acc = f.svm.get_account(&f.pool_state).unwrap();
    pool_acc.data[296] = STATUS_EMERGENCY_WITHDRAW_ONLY | STATUS_DISABLE_WITHDRAW;
    f.svm.set_account(f.pool_state, pool_acc).unwrap();
    send_tx(
        &mut f.svm,
        &f.payer,
        &[],
        &[build_withdraw_ix(
            &f.payer.pubkey(),
            &f.pool_state,
            &f.creator_0,
            &f.creator_1,
            &f.creator_lp,
            &pool_emerg,
            WithdrawIx::new(500_000, 1, 1, 0, 0),
        )],
    );
}

#[test]
fn fee_claims_emit_memo_when_destination_requires_memo_transfer() {
    let mut f = PoolFixture::new(true, false, 0, 0, 0, 0, 3, 0, 50_000_000, 50_000_000, 0);
    let pool_pre = read_pool_state(&f.svm, &f.pool_state);

    // Generate token_0 protocol, fund, and creator fees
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
            &pool_pre,
            None,
            SwapBaseInIx::new(10_000_000, 1, 0, 0, 0),
        )],
    );
    let pool = read_pool_state(&f.svm, &f.pool_state);

    let proto_0 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.protocol_owner.pubkey(),
        &f.mint_0,
        &f.prog_0,
        None,
        0,
        6,
    );
    let proto_1 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.protocol_owner.pubkey(),
        &f.mint_1,
        &f.prog_1,
        None,
        0,
        6,
    );
    let fund_0 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.fund_owner.pubkey(),
        &f.mint_0,
        &f.prog_0,
        None,
        0,
        6,
    );
    let fund_1 = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.fund_owner.pubkey(),
        &f.mint_1,
        &f.prog_1,
        None,
        0,
        6,
    );

    // Reallocate + enable MemoTransfer on proto_0 (Token-2022) and f.creator_0 (Token-2022)
    let enable_memo = |svm: &mut LiteSVM, payer: &Keypair, account: &Address, owner: &Keypair| {
        let mut realloc_data = Vec::with_capacity(3);
        realloc_data.push(29); // Reallocate
        realloc_data.extend_from_slice(&8u16.to_le_bytes()); // ExtensionType::MemoTransfer
        let realloc_ix = Instruction {
            program_id: TOKEN_2022_ID,
            accounts: vec![
                AccountMeta::new(*account, false),
                AccountMeta::new(payer.pubkey(), true),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
                AccountMeta::new_readonly(owner.pubkey(), true),
            ],
            data: realloc_data,
        };
        let enable_ix = Instruction {
            program_id: TOKEN_2022_ID,
            accounts: vec![
                AccountMeta::new(*account, false),
                AccountMeta::new_readonly(owner.pubkey(), true),
            ],
            data: vec![30, 0], // MemoTransferExtension::Enable
        };
        send_tx(svm, payer, &[owner], &[realloc_ix, enable_ix]);
    };
    enable_memo(&mut f.svm, &f.payer, &proto_0, &f.protocol_owner);
    enable_memo(&mut f.svm, &f.payer, &f.creator_0, &f.payer);

    // Without SPL Memo in trailing accounts -> Token-2022 Custom(36) NoMemo
    let proto_no_memo = build_collect_protocol_and_fund_fees_ix(
        &f.ops_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &pool,
        &proto_0,
        &proto_1,
        &fund_0,
        &fund_1,
        CollectProtocolAndFundFeesIx::new(0, u64::MAX, u64::MAX, 0, 0),
    );
    let err_proto = send_tx_expect_err(
        &mut f.svm,
        &f.ops_authority,
        &[],
        std::slice::from_ref(&proto_no_memo),
    );
    assert!(
        matches!(
            err_proto.err,
            TransactionError::InstructionError(_, InstructionError::Custom(36))
        ),
        "expected NoMemo Custom(36), got {:?}",
        err_proto.err
    );

    // With SPL Memo in trailing accounts -> succeeds!
    let mut proto_with_memo = proto_no_memo;
    proto_with_memo
        .accounts
        .push(AccountMeta::new_readonly(SPL_MEMO_ID, false));
    send_tx(&mut f.svm, &f.ops_authority, &[], &[proto_with_memo]);
    assert_eq!(
        read_token_amount(&f.svm, &proto_0),
        pool.protocol_fees_token_0
    );

    // Creator fee claim: without SPL Memo -> Custom(36); with SPL Memo -> succeeds!
    let crank = Keypair::new();
    f.svm.airdrop(&crank.pubkey(), LAMPORTS_PER_SOL).unwrap();
    let creator_no_memo = build_collect_creator_fee_permissionless_ix(
        &crank.pubkey(),
        &f.pool_state,
        &pool,
        &f.creator_0,
        &f.creator_1,
    );
    let err_creator = send_tx_expect_err(
        &mut f.svm,
        &crank,
        &[],
        std::slice::from_ref(&creator_no_memo),
    );
    assert!(
        matches!(
            err_creator.err,
            TransactionError::InstructionError(_, InstructionError::Custom(36))
        ),
        "expected NoMemo Custom(36), got {:?}",
        err_creator.err
    );

    let pre_c0 = read_token_amount(&f.svm, &f.creator_0);
    let mut creator_with_memo = creator_no_memo;
    creator_with_memo
        .accounts
        .push(AccountMeta::new_readonly(SPL_MEMO_ID, false));
    send_tx(&mut f.svm, &crank, &[], &[creator_with_memo]);
    assert_eq!(
        read_token_amount(&f.svm, &f.creator_0) - pre_c0,
        pool.creator_fees_token_0
    );
}
