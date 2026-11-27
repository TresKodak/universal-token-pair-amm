mod common;

use common::{
    create_account_ix, create_spl_account, create_spl_mint, ix_initialize_account3,
    ix_initialize_immutable_owner, ix_initialize_mint2, ix_initialize_transfer_fee_config,
    ix_mint_to_checked, ix_transfer_checked, read_token_amount, send_tx,
    setup_svm_with_probe_program, ACCOUNT_IMMUTABLE_OWNER_LEN,
    ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN, BASE_MINT_LEN, MINT_WITH_TRANSFER_FEE_LEN,
    SPL_TOKEN_ID, TOKEN_2022_ID,
};
use litesvm::LiteSVM;
use runtime_probes::{
    ERR_UNAUTHORIZED_EVENT_EMISSION, EVENT_AUTHORITY_SEED, EVENT_IX_TAG_LE,
    OP_CPI_TRANSFER_CHECKED, OP_EMIT_SELF_CPI_EVENT, OP_NOOP_PING, OP_SIMULATED_SWAP_BASELINE,
    SWAP_EVENT_DISCRIMINATOR, SWAP_EVENT_WIRE_LEN, VAULT_AUTHORITY_SEED,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

fn setup_t22_fee_mint_and_accounts(
    svm: &mut LiteSVM,
    payer: &Keypair,
    vault_owner: &Address,
    fee_bps: u16,
    max_fee: u64,
    user_initial: u64,
    vault_initial: u64,
) -> (Keypair, Keypair, Keypair) {
    let mint = Keypair::new();
    let mint_rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(MINT_WITH_TRANSFER_FEE_LEN);
    let acc_rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN);

    let user_acc = Keypair::new();
    let vault_acc = Keypair::new();

    send_tx(
        svm,
        payer,
        &[&mint, &user_acc, &vault_acc],
        &[
            create_account_ix(
                &payer.pubkey(),
                &mint.pubkey(),
                mint_rent,
                MINT_WITH_TRANSFER_FEE_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_transfer_fee_config(
                &mint.pubkey(),
                Some(&payer.pubkey()),
                Some(&payer.pubkey()),
                fee_bps,
                max_fee,
            ),
            ix_initialize_mint2(&TOKEN_2022_ID, &mint.pubkey(), 6, &payer.pubkey(), None),
            create_account_ix(
                &payer.pubkey(),
                &user_acc.pubkey(),
                acc_rent,
                ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &user_acc.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &user_acc.pubkey(),
                &mint.pubkey(),
                &payer.pubkey(),
            ),
            create_account_ix(
                &payer.pubkey(),
                &vault_acc.pubkey(),
                acc_rent,
                ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &vault_acc.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &vault_acc.pubkey(),
                &mint.pubkey(),
                vault_owner,
            ),
        ],
    );

    let mut mint_ixs = Vec::new();
    if user_initial > 0 {
        mint_ixs.push(ix_mint_to_checked(
            &TOKEN_2022_ID,
            &mint.pubkey(),
            &user_acc.pubkey(),
            &payer.pubkey(),
            user_initial,
            6,
        ));
    }
    if vault_initial > 0 {
        mint_ixs.push(ix_mint_to_checked(
            &TOKEN_2022_ID,
            &mint.pubkey(),
            &vault_acc.pubkey(),
            &payer.pubkey(),
            vault_initial,
            6,
        ));
    }
    if !mint_ixs.is_empty() {
        send_tx(svm, payer, &[], &mint_ixs);
    }

    (mint, user_acc, vault_acc)
}

#[test]
fn probe_pinocchio_entrypoint_self_cpi_emit_and_anti_spoofing() {
    let (mut svm, program_id, payer) = setup_svm_with_probe_program();

    // 1. Bare Pinocchio `lazy_program_entrypoint!` dispatch baseline (`OP_NOOP_PING`)
    let ping_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[Instruction {
            program_id,
            accounts: vec![],
            data: vec![OP_NOOP_PING],
        }],
    );
    assert!(
        ping_meta.compute_units_consumed > 0 && ping_meta.compute_units_consumed < 1_000,
        "Pinocchio no-op dispatch should be ultra-lean (<1,000 CU), got {}",
        ping_meta.compute_units_consumed
    );

    // 2. Self-CPI `emit_cpi!` (`240`-byte `SwapEvent` signed by read-only `event_authority` PDA)
    let (event_authority, event_bump) =
        Address::find_program_address(&[EVENT_AUTHORITY_SEED], &program_id);
    let mut emit_data = Vec::with_capacity(18);
    emit_data.push(OP_EMIT_SELF_CPI_EVENT);
    emit_data.push(event_bump);
    emit_data.extend_from_slice(&1_000_000u64.to_le_bytes());
    emit_data.extend_from_slice(&995_000u64.to_le_bytes());

    let emit_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(event_authority, false),
                AccountMeta::new_readonly(program_id, false),
            ],
            data: emit_data,
        }],
    );

    assert_eq!(
        emit_meta.inner_instructions.len(),
        1,
        "outer instruction must have inner_instructions slot"
    );
    assert_eq!(
        emit_meta.inner_instructions[0].len(),
        1,
        "must emit exactly 1 Self-CPI inner instruction"
    );
    let inner = &emit_meta.inner_instructions[0][0].instruction;
    assert_eq!(inner.data.len(), SWAP_EVENT_WIRE_LEN);
    assert_eq!(&inner.data[0..8], &EVENT_IX_TAG_LE);
    assert_eq!(&inner.data[8..16], &SWAP_EVENT_DISCRIMINATOR);
    assert_eq!(
        u64::from_le_bytes(inner.data[112..120].try_into().unwrap()),
        1_000_000
    );
    assert_eq!(
        u64::from_le_bytes(inner.data[128..136].try_into().unwrap()),
        995_000
    );

    // 3. Anti-spoofing guard: direct top-level call to `EVENT_IX_TAG_LE` MUST REVERT with Custom(6009)
    let mut spoof_wire = vec![0u8; SWAP_EVENT_WIRE_LEN];
    spoof_wire[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
    spoof_wire[8..16].copy_from_slice(&SWAP_EVENT_DISCRIMINATOR);

    let spoof_tx = Transaction::new_signed_with_payer(
        &[Instruction {
            program_id,
            accounts: vec![AccountMeta::new_readonly(event_authority, false)],
            data: spoof_wire,
        }],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );
    let spoof_err = svm
        .send_transaction(spoof_tx)
        .expect_err("direct unsigned emit_cpi! spoof must fail");
    assert_eq!(
        spoof_err.err,
        TransactionError::InstructionError(
            0,
            InstructionError::Custom(ERR_UNAUTHORIZED_EVENT_EMISSION)
        )
    );

    eprintln!(
        "[CU-PINOCCHIO] noop_ping={} CU | self_cpi_240B_swap_event={} CU (anti-spoof Custom(6009) verified)",
        ping_meta.compute_units_consumed, emit_meta.compute_units_consumed
    );
}

#[test]
fn probe_spl_vs_token_2022_transfer_checked_and_full_swap_cu_baselines() {
    let (mut svm, program_id, payer) = setup_svm_with_probe_program();

    let (vault_authority, vault_bump) =
        Address::find_program_address(&[VAULT_AUTHORITY_SEED], &program_id);
    let (event_authority, event_bump) =
        Address::find_program_address(&[EVENT_AUTHORITY_SEED], &program_id);

    // --- 1. Standalone top-level TransferChecked baselines ---
    // SPL Token
    let spl_mint_a = create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6);
    let spl_mint_b = create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6);
    let spl_user_a = create_spl_account(&mut svm, &payer, &spl_mint_a.pubkey(), &payer.pubkey(), 0);
    let spl_user_b = create_spl_account(&mut svm, &payer, &spl_mint_b.pubkey(), &payer.pubkey(), 0);
    let spl_vault_a =
        create_spl_account(&mut svm, &payer, &spl_mint_a.pubkey(), &vault_authority, 0);
    let spl_vault_b =
        create_spl_account(&mut svm, &payer, &spl_mint_b.pubkey(), &vault_authority, 0);

    send_tx(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to_checked(
                &SPL_TOKEN_ID,
                &spl_mint_a.pubkey(),
                &spl_user_a.pubkey(),
                &payer.pubkey(),
                100_000_000,
                6,
            ),
            ix_mint_to_checked(
                &SPL_TOKEN_ID,
                &spl_mint_a.pubkey(),
                &spl_vault_a.pubkey(),
                &payer.pubkey(),
                100_000_000,
                6,
            ),
            ix_mint_to_checked(
                &SPL_TOKEN_ID,
                &spl_mint_b.pubkey(),
                &spl_vault_b.pubkey(),
                &payer.pubkey(),
                100_000_000,
                6,
            ),
        ],
    );

    let spl_direct_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &SPL_TOKEN_ID,
            &spl_user_a.pubkey(),
            &spl_mint_a.pubkey(),
            &spl_vault_a.pubkey(),
            &payer.pubkey(),
            10_000,
            6,
        )],
    );

    // Pinocchio CPI -> SPL TransferChecked
    let mut cpi_spl_data = vec![OP_CPI_TRANSFER_CHECKED];
    cpi_spl_data.extend_from_slice(&10_000u64.to_le_bytes());
    cpi_spl_data.push(6);
    cpi_spl_data.push(0);
    cpi_spl_data.push(0);
    let spl_cpi_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(spl_user_a.pubkey(), false),
                AccountMeta::new_readonly(spl_mint_a.pubkey(), false),
                AccountMeta::new(spl_vault_a.pubkey(), false),
                AccountMeta::new_readonly(payer.pubkey(), true),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            ],
            data: cpi_spl_data,
        }],
    );

    // Bare Token-2022 (0 mint extensions, ImmutableOwner accounts)
    let bare_t22_mint = Keypair::new();
    let bare_rent_m = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    let bare_rent_a = svm
        .get_sysvar::<Rent>()
        .minimum_balance(ACCOUNT_IMMUTABLE_OWNER_LEN);
    let bare_t22_src = Keypair::new();
    let bare_t22_dst = Keypair::new();
    send_tx(
        &mut svm,
        &payer,
        &[&bare_t22_mint, &bare_t22_src, &bare_t22_dst],
        &[
            create_account_ix(
                &payer.pubkey(),
                &bare_t22_mint.pubkey(),
                bare_rent_m,
                BASE_MINT_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_mint2(
                &TOKEN_2022_ID,
                &bare_t22_mint.pubkey(),
                6,
                &payer.pubkey(),
                None,
            ),
            create_account_ix(
                &payer.pubkey(),
                &bare_t22_src.pubkey(),
                bare_rent_a,
                ACCOUNT_IMMUTABLE_OWNER_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &bare_t22_src.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &bare_t22_src.pubkey(),
                &bare_t22_mint.pubkey(),
                &payer.pubkey(),
            ),
            create_account_ix(
                &payer.pubkey(),
                &bare_t22_dst.pubkey(),
                bare_rent_a,
                ACCOUNT_IMMUTABLE_OWNER_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &bare_t22_dst.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &bare_t22_dst.pubkey(),
                &bare_t22_mint.pubkey(),
                &vault_authority,
            ),
        ],
    );
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_mint_to_checked(
            &TOKEN_2022_ID,
            &bare_t22_mint.pubkey(),
            &bare_t22_src.pubkey(),
            &payer.pubkey(),
            100_000_000,
            6,
        )],
    );
    let t22_bare_direct_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &TOKEN_2022_ID,
            &bare_t22_src.pubkey(),
            &bare_t22_mint.pubkey(),
            &bare_t22_dst.pubkey(),
            &payer.pubkey(),
            10_000,
            6,
        )],
    );

    // Token-2022 with TransferFeeConfig (200 bps, max_fee = 50_000)
    let (t22_fee_mint_a, t22_fee_user_a, t22_fee_vault_a) = setup_t22_fee_mint_and_accounts(
        &mut svm,
        &payer,
        &vault_authority,
        200,
        50_000,
        100_000_000,
        100_000_000,
    );
    let (t22_fee_mint_b, t22_fee_user_b, t22_fee_vault_b) = setup_t22_fee_mint_and_accounts(
        &mut svm,
        &payer,
        &vault_authority,
        200,
        50_000,
        0,
        100_000_000,
    );

    let t22_fee_direct_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &TOKEN_2022_ID,
            &t22_fee_user_a.pubkey(),
            &t22_fee_mint_a.pubkey(),
            &t22_fee_vault_a.pubkey(),
            &payer.pubkey(),
            10_000,
            6,
        )],
    );

    let mut cpi_t22_data = vec![OP_CPI_TRANSFER_CHECKED];
    cpi_t22_data.extend_from_slice(&10_000u64.to_le_bytes());
    cpi_t22_data.push(6);
    cpi_t22_data.push(0);
    cpi_t22_data.push(0);
    let t22_fee_cpi_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(t22_fee_user_a.pubkey(), false),
                AccountMeta::new_readonly(t22_fee_mint_a.pubkey(), false),
                AccountMeta::new(t22_fee_vault_a.pubkey(), false),
                AccountMeta::new_readonly(payer.pubkey(), true),
                AccountMeta::new_readonly(TOKEN_2022_ID, false),
            ],
            data: cpi_t22_data,
        }],
    );

    // --- 2. Full simulated 2-leg Pinocchio Swap + zero-copy 512B state + emit_cpi! (240B SwapEvent) ---
    let make_pool_state = |svm: &mut LiteSVM, r0: u64, r1: u64| -> Address {
        let pool_addr = Address::new_unique();
        let mut data = vec![0u8; 512];
        data[344..352].copy_from_slice(&r0.to_le_bytes());
        data[352..360].copy_from_slice(&r1.to_le_bytes());
        let rent = svm.get_sysvar::<Rent>().minimum_balance(512);
        svm.set_account(
            pool_addr,
            Account {
                lamports: rent,
                data,
                owner: program_id,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        pool_addr
    };

    let build_swap_data = |amount_in: u64| -> Vec<u8> {
        let mut d = Vec::with_capacity(21);
        d.push(OP_SIMULATED_SWAP_BASELINE);
        d.extend_from_slice(&amount_in.to_le_bytes());
        d.push(6); // decimals_in
        d.push(6); // decimals_out
        d.push(vault_bump);
        d.push(event_bump);
        d.extend_from_slice(&2_500u32.to_le_bytes()); // 0.25% trade fee
        d.extend_from_slice(&1u32.to_le_bytes()); // min_out
        d
    };

    // 2A. SPL <-> SPL Swap + emit_cpi!
    let pool_spl = make_pool_state(&mut svm, 100_000_000, 100_000_000);
    let swap_spl_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(payer.pubkey(), true),
                AccountMeta::new_readonly(vault_authority, false),
                AccountMeta::new(pool_spl, false),
                AccountMeta::new(spl_user_a.pubkey(), false),
                AccountMeta::new(spl_user_b.pubkey(), false),
                AccountMeta::new(spl_vault_a.pubkey(), false),
                AccountMeta::new(spl_vault_b.pubkey(), false),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
                AccountMeta::new_readonly(spl_mint_a.pubkey(), false),
                AccountMeta::new_readonly(spl_mint_b.pubkey(), false),
                AccountMeta::new_readonly(event_authority, false),
                AccountMeta::new_readonly(program_id, false),
            ],
            data: build_swap_data(1_000_000),
        }],
    );
    assert!(read_token_amount(&svm, &spl_user_b.pubkey()) > 980_000);
    assert_eq!(swap_spl_meta.inner_instructions[0].len(), 3); // CPI 1 + CPI 2 + Self-CPI emit_cpi!
    assert!(
        swap_spl_meta.compute_units_consumed <= 35_000,
        "Pinocchio SPL <-> SPL swap + emit_cpi! must stay within Blueprint 20K-35K CU budget, got {}",
        swap_spl_meta.compute_units_consumed
    );

    // 2B. Token-2022 (TransferFeeConfig 200bps) <-> SPL Swap + emit_cpi!
    let pool_mixed = make_pool_state(&mut svm, 100_000_000, 100_000_000);
    let swap_mixed_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(payer.pubkey(), true),
                AccountMeta::new_readonly(vault_authority, false),
                AccountMeta::new(pool_mixed, false),
                AccountMeta::new(t22_fee_user_a.pubkey(), false),
                AccountMeta::new(spl_user_b.pubkey(), false),
                AccountMeta::new(t22_fee_vault_a.pubkey(), false),
                AccountMeta::new(spl_vault_b.pubkey(), false),
                AccountMeta::new_readonly(TOKEN_2022_ID, false),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
                AccountMeta::new_readonly(t22_fee_mint_a.pubkey(), false),
                AccountMeta::new_readonly(spl_mint_b.pubkey(), false),
                AccountMeta::new_readonly(event_authority, false),
                AccountMeta::new_readonly(program_id, false),
            ],
            data: build_swap_data(1_000_000),
        }],
    );
    assert_eq!(swap_mixed_meta.inner_instructions[0].len(), 3);

    // 2C. Token-2022 (TransferFeeConfig 200bps) <-> Token-2022 (TransferFeeConfig 200bps) Swap + emit_cpi!
    let pool_t22_both = make_pool_state(&mut svm, 100_000_000, 100_000_000);
    let swap_t22_both_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(payer.pubkey(), true),
                AccountMeta::new_readonly(vault_authority, false),
                AccountMeta::new(pool_t22_both, false),
                AccountMeta::new(t22_fee_user_a.pubkey(), false),
                AccountMeta::new(t22_fee_user_b.pubkey(), false),
                AccountMeta::new(t22_fee_vault_a.pubkey(), false),
                AccountMeta::new(t22_fee_vault_b.pubkey(), false),
                AccountMeta::new_readonly(TOKEN_2022_ID, false),
                AccountMeta::new_readonly(TOKEN_2022_ID, false),
                AccountMeta::new_readonly(t22_fee_mint_a.pubkey(), false),
                AccountMeta::new_readonly(t22_fee_mint_b.pubkey(), false),
                AccountMeta::new_readonly(event_authority, false),
                AccountMeta::new_readonly(program_id, false),
            ],
            data: build_swap_data(1_000_000),
        }],
    );
    assert_eq!(swap_t22_both_meta.inner_instructions[0].len(), 3);
    assert!(read_token_amount(&svm, &t22_fee_user_b.pubkey()) > 940_000);

    eprintln!(
        "[CU-TRANSFERS] SPL direct={} | SPL via Pinocchio CPI={} | T22 bare direct={} | T22 TransferFee direct={} | T22 TransferFee via Pinocchio CPI={}",
        spl_direct_meta.compute_units_consumed,
        spl_cpi_meta.compute_units_consumed,
        t22_bare_direct_meta.compute_units_consumed,
        t22_fee_direct_meta.compute_units_consumed,
        t22_fee_cpi_meta.compute_units_consumed
    );
    eprintln!(
        "[CU-SWAP-ENVELOPE] SPL<->SPL={} CU (Blueprint 20K-35K) | T22(Fee)<->SPL={} CU | T22(Fee)<->T22(Fee)={} CU",
        swap_spl_meta.compute_units_consumed,
        swap_mixed_meta.compute_units_consumed,
        swap_t22_both_meta.compute_units_consumed
    );
}
