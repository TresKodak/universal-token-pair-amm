use amm_abi::{
    AmmEvent, CollectExcessLamportsIx, InitializeAmmConfigIx, InitializeIx, ProtocolError,
    ZapInIx, ZapOutIx,
};
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use universal_amm_litesvm_tests::{
    build_initialize_amm_config_ix, build_initialize_ix, create_ata_and_fund, create_spl_mint,
    decode_events_from_meta, derive_amm_config_pda, derive_canonical_pool_pda, read_pool_state,
    seed_spl_native_mint, seed_token_2022_native_mint, send_tx, setup_svm_with_both_programs,
    setup_svm_with_universal_amm, sort_mint_pair, NATIVE_MINT_ID, SPL_TOKEN_ID,
    TOKEN_2022_NATIVE_MINT_ID,
};

#[test]
fn initializes_amm_config_and_pool_in_litesvm_sbf_runtime() {
    let (mut svm, _program_id) = setup_svm_with_universal_amm();

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10 * LAMPORTS_PER_SOL)
        .expect("airdrop to payer must succeed");

    let protocol_owner = Keypair::new();
    let fund_owner = Keypair::new();
    let (amm_config, _) = derive_amm_config_pda(0);

    let cfg_ix = build_initialize_amm_config_ix(
        &payer.pubkey(),
        &amm_config,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &payer.pubkey(),
        InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 1_000, 200_000, 1, 0),
    );
    send_tx(&mut svm, &payer, &[], &[cfg_ix]);

    let (m0, m1) = sort_mint_pair(
        create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6),
        create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6),
    );
    let user_0 = create_ata_and_fund(
        &mut svm,
        &payer,
        &payer.pubkey(),
        &m0.pubkey(),
        &SPL_TOKEN_ID,
        Some(&payer),
        1_000_000_000,
        6,
    );
    let user_1 = create_ata_and_fund(
        &mut svm,
        &payer,
        &payer.pubkey(),
        &m1.pubkey(),
        &SPL_TOKEN_ID,
        Some(&payer),
        1_000_000_000,
        6,
    );

    let (pool_state, _) =
        derive_canonical_pool_pda(0, &amm_config, &m0.pubkey(), &m1.pubkey(), 0);
    let (lp_mint, _) = universal_amm_litesvm_tests::derive_lp_mint_pda(&pool_state);
    let creator_lp_ata =
        universal_amm_litesvm_tests::derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);

    let init_ix = build_initialize_ix(
        &payer.pubkey(),
        &amm_config,
        &pool_state,
        false,
        &m0.pubkey(),
        &m1.pubkey(),
        &user_0,
        &user_1,
        &creator_lp_ata,
        &SPL_TOKEN_ID,
        &SPL_TOKEN_ID,
        InitializeIx::new(
            0,
            0,
            3,
            0,
            0,
            0,
            0,
            0,
            500,
            10_000_000,
            10_000_000,
            0,
        ),
    );
    let meta = send_tx(&mut svm, &payer, &[], &[init_ix]);

    let pool = read_pool_state(&svm, &pool_state);
    assert_eq!(pool.lp_supply, 10_000_000);
    assert_eq!(pool.vault_0_amount, 10_000_000);
    assert_eq!(pool.vault_1_amount, 10_000_000);

    let events = decode_events_from_meta(&meta);
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], AmmEvent::Initialize(_)));
}

#[test]
fn rejects_empty_unknown_and_stub_opcodes_in_sbf_runtime() {
    let (mut svm, program_id) = setup_svm_with_universal_amm();

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 2 * LAMPORTS_PER_SOL)
        .expect("airdrop to payer must succeed");

    for payload in [
        vec![],
        vec![0xff],
        ZapInIx::new(0, 100, 1).encode().to_vec(),
        ZapOutIx::new(0, 100, 1).encode().to_vec(),
        CollectExcessLamportsIx::new(0).encode().to_vec(),
    ] {
        svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[Instruction {
                program_id,
                accounts: vec![],
                data: payload,
            }],
            Some(&payer.pubkey()),
            &[&payer],
            svm.latest_blockhash(),
        );
        let err = svm
            .send_transaction(tx)
            .expect_err("malformed or stub instruction must fail in SBF");
        assert_eq!(
            err.err,
            TransactionError::InstructionError(
                0,
                InstructionError::Custom(ProtocolError::InvalidInstructionDiscriminant.code())
            )
        );
    }
}

#[test]
fn setup_with_both_programs_and_native_mints_works() {
    let (mut svm, universal_amm_id, lp_escrow_id) = setup_svm_with_both_programs();
    assert_ne!(universal_amm_id, lp_escrow_id);
    seed_spl_native_mint(&mut svm);
    seed_token_2022_native_mint(&mut svm);
    assert!(svm.get_account(&NATIVE_MINT_ID).is_some());
    assert!(svm.get_account(&TOKEN_2022_NATIVE_MINT_ID).is_some());
}
