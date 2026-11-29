mod common;

use common::{
    create_account_ix, create_spl_account, create_spl_mint, ix_approve_checked, ix_close_account,
    ix_enable_cpi_guard, ix_get_account_data_size, ix_harvest_withheld_tokens_to_mint,
    ix_initialize_account3, ix_initialize_immutable_owner, ix_initialize_mint2,
    ix_initialize_transfer_fee_config, ix_mint_to_checked, ix_revoke, ix_sync_native,
    ix_transfer_checked, ix_transfer_checked_with_fee, ix_unwrap_lamports,
    ix_withdraw_excess_lamports, read_account_withheld_amount, read_is_native,
    read_mint_withheld_amount, read_token_amount, seed_spl_native_mint, send_tx,
    setup_svm_with_probe_program, tlv_contains_extension, transfer_lamports_ix,
    ACCOUNT_IMMUTABLE_OWNER_CPI_GUARD_LEN, ACCOUNT_IMMUTABLE_OWNER_LEN,
    ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN, BASE_ACCOUNT_LEN, EXT_CPI_GUARD, EXT_IMMUTABLE_OWNER,
    EXT_TRANSFER_FEE_AMOUNT, EXT_TRANSFER_FEE_CONFIG, MINT_WITH_TRANSFER_FEE_LEN, NATIVE_MINT_ID,
    SPL_TOKEN_ID, TOKEN_2022_ID,
};
use litesvm::LiteSVM;
use runtime_probes::{OP_CPI_ENABLE_CPI_GUARD, OP_CPI_TRANSFER_CHECKED};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

/// Creates a Token-2022 mint with `TransferFeeConfig` and returns its keypair + required vault size.
fn create_transfer_fee_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    fee_bps: u16,
    maximum_fee: u64,
    decimals: u8,
) -> (Keypair, usize) {
    let mint = Keypair::new();
    let rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(MINT_WITH_TRANSFER_FEE_LEN);

    send_tx(
        svm,
        payer,
        &[&mint],
        &[
            create_account_ix(
                &payer.pubkey(),
                &mint.pubkey(),
                rent,
                MINT_WITH_TRANSFER_FEE_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_transfer_fee_config(
                &mint.pubkey(),
                Some(&payer.pubkey()),
                Some(&payer.pubkey()),
                fee_bps,
                maximum_fee,
            ),
            ix_initialize_mint2(
                &TOKEN_2022_ID,
                &mint.pubkey(),
                decimals,
                &payer.pubkey(),
                None,
            ),
        ],
    );

    let mint_acc = svm.get_account(&mint.pubkey()).unwrap();
    assert!(
        tlv_contains_extension(&mint_acc.data, EXT_TRANSFER_FEE_CONFIG),
        "mint must contain TransferFeeConfig TLV (ext=1)"
    );

    let size_meta = send_tx(
        svm,
        payer,
        &[],
        &[ix_get_account_data_size(
            &TOKEN_2022_ID,
            &mint.pubkey(),
            &[EXT_IMMUTABLE_OWNER],
        )],
    );
    let required_vault_len =
        u64::from_le_bytes(size_meta.return_data.data[..8].try_into().unwrap()) as usize;
    assert_eq!(required_vault_len, ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN);

    (mint, required_vault_len)
}

fn create_t22_immutable_vault(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    owner: &Address,
    space: usize,
    extra_lamports: u64,
) -> Keypair {
    let account = Keypair::new();
    let rent = svm.get_sysvar::<Rent>().minimum_balance(space);
    send_tx(
        svm,
        payer,
        &[&account],
        &[
            create_account_ix(
                &payer.pubkey(),
                &account.pubkey(),
                rent + extra_lamports,
                space as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &account.pubkey()),
            ix_initialize_account3(&TOKEN_2022_ID, &account.pubkey(), mint, owner),
        ],
    );

    let acc = svm.get_account(&account.pubkey()).unwrap();
    assert!(
        tlv_contains_extension(&acc.data, EXT_IMMUTABLE_OWNER),
        "vault must carry ImmutableOwner TLV (ext=7)"
    );
    account
}

#[test]
fn probe_token_2022_transfer_fee_0_200_and_10000_bps_with_cap() {
    let (mut svm, _program_id, payer) = setup_svm_with_probe_program();

    // Case A: 0 bps (0% fee, max_fee = 0)
    let (mint_0, vault_len_0) = create_transfer_fee_mint(&mut svm, &payer, 0, 0, 6);
    let src_0 = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint_0.pubkey(),
        &payer.pubkey(),
        vault_len_0,
        0,
    );
    let dst_0 = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint_0.pubkey(),
        &payer.pubkey(),
        vault_len_0,
        0,
    );
    assert!(tlv_contains_extension(
        &svm.get_account(&dst_0.pubkey()).unwrap().data,
        EXT_TRANSFER_FEE_AMOUNT
    ));
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to_checked(
                &TOKEN_2022_ID,
                &mint_0.pubkey(),
                &src_0.pubkey(),
                &payer.pubkey(),
                1_000_000,
                6,
            ),
            ix_transfer_checked(
                &TOKEN_2022_ID,
                &src_0.pubkey(),
                &mint_0.pubkey(),
                &dst_0.pubkey(),
                &payer.pubkey(),
                250_000,
                6,
            ),
        ],
    );
    assert_eq!(read_token_amount(&svm, &src_0.pubkey()), 750_000);
    assert_eq!(read_token_amount(&svm, &dst_0.pubkey()), 250_000);

    // Case B: 200 bps (2%), maximum_fee = 5_000
    //   Transfer 100_000 -> ceil(100_000 * 200 / 10_000) = 2_000 (< 5_000 cap) -> net 98_000
    //   Transfer 1_000_000 -> ceil(1_000_000 * 200 / 10_000) = 20_000 -> capped at 5_000 -> net 995_000
    //   Transfer 1 -> ceil(1 * 200 / 10_000) = 1 -> net 0
    let (mint_200, vault_len_200) = create_transfer_fee_mint(&mut svm, &payer, 200, 5_000, 6);
    let src_200 = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint_200.pubkey(),
        &payer.pubkey(),
        vault_len_200,
        0,
    );
    let dst_200 = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint_200.pubkey(),
        &payer.pubkey(),
        vault_len_200,
        0,
    );
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_mint_to_checked(
            &TOKEN_2022_ID,
            &mint_200.pubkey(),
            &src_200.pubkey(),
            &payer.pubkey(),
            2_000_000,
            6,
        )],
    );

    // Uncapped leg (100_000 -> net 98_000)
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &TOKEN_2022_ID,
            &src_200.pubkey(),
            &mint_200.pubkey(),
            &dst_200.pubkey(),
            &payer.pubkey(),
            100_000,
            6,
        )],
    );
    assert_eq!(read_token_amount(&svm, &dst_200.pubkey()), 98_000);

    // Capped leg (1_000_000 -> fee capped at 5_000 -> net +995_000 = 1_093_000)
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &TOKEN_2022_ID,
            &src_200.pubkey(),
            &mint_200.pubkey(),
            &dst_200.pubkey(),
            &payer.pubkey(),
            1_000_000,
            6,
        )],
    );
    assert_eq!(read_token_amount(&svm, &dst_200.pubkey()), 98_000 + 995_000);

    // Dust rounding leg (1 unit at 200 bps -> ceil fee = 1 -> net +0)
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &TOKEN_2022_ID,
            &src_200.pubkey(),
            &mint_200.pubkey(),
            &dst_200.pubkey(),
            &payer.pubkey(),
            1,
            6,
        )],
    );
    assert_eq!(read_token_amount(&svm, &dst_200.pubkey()), 1_093_000);

    // Case C: 10_000 bps (100% fee) with maximum_fee = 1_000
    //   Transfer 500 (<= cap): fee = 500, net = 0
    //   Transfer 10_000 (> cap): fee = 1_000 (capped!), net = 9_000
    let (mint_100pct, vault_len_100pct) =
        create_transfer_fee_mint(&mut svm, &payer, 10_000, 1_000, 6);
    let src_100 = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint_100pct.pubkey(),
        &payer.pubkey(),
        vault_len_100pct,
        0,
    );
    let dst_100 = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint_100pct.pubkey(),
        &payer.pubkey(),
        vault_len_100pct,
        0,
    );
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_mint_to_checked(
            &TOKEN_2022_ID,
            &mint_100pct.pubkey(),
            &src_100.pubkey(),
            &payer.pubkey(),
            50_000,
            6,
        )],
    );

    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &TOKEN_2022_ID,
            &src_100.pubkey(),
            &mint_100pct.pubkey(),
            &dst_100.pubkey(),
            &payer.pubkey(),
            500,
            6,
        )],
    );
    assert_eq!(read_token_amount(&svm, &dst_100.pubkey()), 0);

    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked(
            &TOKEN_2022_ID,
            &src_100.pubkey(),
            &mint_100pct.pubkey(),
            &dst_100.pubkey(),
            &payer.pubkey(),
            10_000,
            6,
        )],
    );
    assert_eq!(read_token_amount(&svm, &dst_100.pubkey()), 9_000);

    eprintln!(
        "[T22-FEE] Verified 0 bps (net 250_000/250_000), 200 bps (uncapped 98_000/100_000, capped 995_000/1_000_000, dust 0/1), and 10_000 bps w/ max_fee=1_000 (500->0, 10_000->9_000)"
    );
}

#[test]
fn probe_token_2022_cpi_guard_enforcement_and_delegate_workaround() {
    let (mut svm, program_id, payer) = setup_svm_with_probe_program();

    // Bare Token-2022 mint (0 extensions)
    let mint = Keypair::new();
    let mint_rent = svm.get_sysvar::<Rent>().minimum_balance(82);
    send_tx(
        &mut svm,
        &payer,
        &[&mint],
        &[
            create_account_ix(
                &payer.pubkey(),
                &mint.pubkey(),
                mint_rent,
                82,
                &TOKEN_2022_ID,
            ),
            ix_initialize_mint2(&TOKEN_2022_ID, &mint.pubkey(), 6, &payer.pubkey(), None),
        ],
    );

    // User account allocated with ImmutableOwner + CpiGuard (175B), vault with ImmutableOwner (170B)
    let user_acc = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint.pubkey(),
        &payer.pubkey(),
        ACCOUNT_IMMUTABLE_OWNER_CPI_GUARD_LEN,
        0,
    );
    let vault_acc = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint.pubkey(),
        &payer.pubkey(),
        ACCOUNT_IMMUTABLE_OWNER_LEN,
        0,
    );

    // 1. Prove EnableCpiGuard via CPI is REJECTED by Token-2022 (`CpiGuardSettingsLocked` = Custom(41))
    let cpi_enable_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(user_acc.pubkey(), false),
            AccountMeta::new_readonly(payer.pubkey(), true),
            AccountMeta::new_readonly(TOKEN_2022_ID, false),
        ],
        data: vec![OP_CPI_ENABLE_CPI_GUARD],
    };
    let cpi_enable_tx = Transaction::new_signed_with_payer(
        &[cpi_enable_ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );
    let err = svm
        .send_transaction(cpi_enable_tx)
        .expect_err("EnableCpiGuard via CPI must fail with CpiGuardSettingsLocked");
    assert_eq!(
        err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(41)),
        "expected TokenError::CpiGuardSettingsLocked (Custom(41)), got: {:?}",
        err.err
    );

    // 2. Enable CpiGuard at top-level (succeeds) and mint tokens to user_acc
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[
            ix_enable_cpi_guard(&user_acc.pubkey(), &payer.pubkey()),
            ix_mint_to_checked(
                &TOKEN_2022_ID,
                &mint.pubkey(),
                &user_acc.pubkey(),
                &payer.pubkey(),
                500_000,
                6,
            ),
        ],
    );
    assert!(tlv_contains_extension(
        &svm.get_account(&user_acc.pubkey()).unwrap().data,
        EXT_CPI_GUARD
    ));

    // 3. Direct CPI TransferChecked signed by user owner MUST FAIL (`CpiGuardTransferBlocked` = Custom(42))
    let mut cpi_xfer_data = vec![OP_CPI_TRANSFER_CHECKED];
    cpi_xfer_data.extend_from_slice(&100_000u64.to_le_bytes());
    cpi_xfer_data.push(6); // decimals
    cpi_xfer_data.push(0); // use_pda = false
    cpi_xfer_data.push(0); // bump unused

    let blocked_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(user_acc.pubkey(), false),
            AccountMeta::new_readonly(mint.pubkey(), false),
            AccountMeta::new(vault_acc.pubkey(), false),
            AccountMeta::new_readonly(payer.pubkey(), true),
            AccountMeta::new_readonly(TOKEN_2022_ID, false),
        ],
        data: cpi_xfer_data.clone(),
    };
    let blocked_tx = Transaction::new_signed_with_payer(
        &[blocked_ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );
    let err = svm
        .send_transaction(blocked_tx)
        .expect_err("direct owner-signed CPI transfer on CpiGuard account must fail");
    assert_eq!(
        err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(42)),
        "expected TokenError::CpiGuardTransferBlocked (Custom(42)), got: {:?}",
        err.err
    );

    // 4. Prove SDK workaround (`ApproveChecked` top-level -> CPI delegate `TransferChecked` -> `Revoke`) SUCCEEDS!
    let ephemeral_delegate = Keypair::new();
    let delegated_cpi_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(user_acc.pubkey(), false),
            AccountMeta::new_readonly(mint.pubkey(), false),
            AccountMeta::new(vault_acc.pubkey(), false),
            AccountMeta::new_readonly(ephemeral_delegate.pubkey(), true),
            AccountMeta::new_readonly(TOKEN_2022_ID, false),
        ],
        data: cpi_xfer_data,
    };
    send_tx(
        &mut svm,
        &payer,
        &[&ephemeral_delegate],
        &[
            ix_approve_checked(
                &TOKEN_2022_ID,
                &user_acc.pubkey(),
                &mint.pubkey(),
                &ephemeral_delegate.pubkey(),
                &payer.pubkey(),
                100_000,
                6,
            ),
            delegated_cpi_ix,
            ix_revoke(&TOKEN_2022_ID, &user_acc.pubkey(), &payer.pubkey()),
        ],
    );
    assert_eq!(read_token_amount(&svm, &user_acc.pubkey()), 400_000);
    assert_eq!(read_token_amount(&svm, &vault_acc.pubkey()), 100_000);

    eprintln!(
        "[CPI-GUARD] Verified EnableCpiGuard via CPI -> Custom(41), owner CPI TransferChecked -> Custom(42), top-level ApproveChecked + delegate CPI + Revoke -> OK"
    );
}

#[test]
fn probe_withdraw_excess_lamports_discriminant_38_across_t22_and_spl() {
    let (mut svm, _program_id, payer) = setup_svm_with_probe_program();

    // 1. Token-2022 non-native ImmutableOwner vault created at Pre-SIMD default rent (6,960 L/B) + 50_000 extra lamports
    let t22_mint = Keypair::new();
    let mint_rent = svm.get_sysvar::<Rent>().minimum_balance(82);
    send_tx(
        &mut svm,
        &payer,
        &[&t22_mint],
        &[
            create_account_ix(
                &payer.pubkey(),
                &t22_mint.pubkey(),
                mint_rent,
                82,
                &TOKEN_2022_ID,
            ),
            ix_initialize_mint2(&TOKEN_2022_ID, &t22_mint.pubkey(), 6, &payer.pubkey(), None),
        ],
    );

    let extra_donation = 50_000u64;
    let t22_vault = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &t22_mint.pubkey(),
        &payer.pubkey(),
        ACCOUNT_IMMUTABLE_OWNER_LEN,
        extra_donation,
    );
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_mint_to_checked(
            &TOKEN_2022_ID,
            &t22_mint.pubkey(),
            &t22_vault.pubkey(),
            &payer.pubkey(),
            777_000,
            6,
        )],
    );

    let recipient = Keypair::new();
    svm.airdrop(&recipient.pubkey(), LAMPORTS_PER_SOL).unwrap();
    let pre_recipient = svm.get_account(&recipient.pubkey()).unwrap().lamports;

    // Sweep excess donation at default rent (6,960 L/B -> min_rent(170) = 2,074,080)
    let meta_default = send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_withdraw_excess_lamports(
            &TOKEN_2022_ID,
            &t22_vault.pubkey(),
            &recipient.pubkey(),
            &payer.pubkey(),
        )],
    );
    assert_eq!(
        svm.get_account(&t22_vault.pubkey()).unwrap().lamports,
        2_074_080
    );
    assert_eq!(
        svm.get_account(&recipient.pubkey()).unwrap().lamports - pre_recipient,
        extra_donation
    );
    assert_eq!(read_token_amount(&svm, &t22_vault.pubkey()), 777_000);

    // Now drop Rent sysvar to SIMD-0437 Step 5 (696 L/B -> min_rent(170) = 207,408)
    let step5_rent = Rent::with_lamports_per_byte(696);
    svm.set_sysvar::<Rent>(&step5_rent);

    svm.expire_blockhash();
    let pre_recipient_step5 = svm.get_account(&recipient.pubkey()).unwrap().lamports;
    let meta_step5 = send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_withdraw_excess_lamports(
            &TOKEN_2022_ID,
            &t22_vault.pubkey(),
            &recipient.pubkey(),
            &payer.pubkey(),
        )],
    );
    let expected_simd_reclaim = 2_074_080 - 207_408; // 1,866,672 lamports
    assert_eq!(
        svm.get_account(&t22_vault.pubkey()).unwrap().lamports,
        207_408
    );
    assert_eq!(
        svm.get_account(&recipient.pubkey()).unwrap().lamports - pre_recipient_step5,
        expected_simd_reclaim
    );
    assert_eq!(
        read_token_amount(&svm, &t22_vault.pubkey()),
        777_000,
        "token balance must be untouched after WithdrawExcessLamports"
    );

    // 2. Legacy SPL Token (`spl_token-3.5.0.so` bundled in litesvm 0.9.1) does NOT support disc 38!
    let spl_mint = create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6);
    let spl_vault = create_spl_account(
        &mut svm,
        &payer,
        &spl_mint.pubkey(),
        &payer.pubkey(),
        50_000,
    );

    let spl_withdraw_tx = Transaction::new_signed_with_payer(
        &[ix_withdraw_excess_lamports(
            &SPL_TOKEN_ID,
            &spl_vault.pubkey(),
            &recipient.pubkey(),
            &payer.pubkey(),
        )],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );
    let spl_err = svm
        .send_transaction(spl_withdraw_tx)
        .expect_err("bundled spl_token-3.5.0.so must reject WithdrawExcessLamports (disc 38)");
    assert_eq!(
        spl_err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(12)),
        "expected TokenError::InvalidInstruction (Custom(12)) on spl_token-3.5.0.so, got: {:?}",
        spl_err.err
    );

    eprintln!(
        "[DISC-38] T22 WithdrawExcessLamports OK (CU default={}, step5={}, reclaimed={} lamports); bundled spl_token-3.5.0.so rejects disc 38 with Custom(12) InvalidInstruction",
        meta_default.compute_units_consumed,
        meta_step5.compute_units_consumed,
        expected_simd_reclaim
    );
}

#[test]
fn probe_wsol_sync_native_disc_17_unwrap_lamports_disc_45_and_fallback() {
    let (mut svm, _program_id, payer) = setup_svm_with_probe_program();

    // Empirical LiteSVM 0.9.1 genesis check: `NATIVE_MINT_ID` is NOT pre-seeded by `LiteSVM::new()`,
    // so `spl_token::TransferChecked` fails with `InvalidAccountData` unless seeded!
    assert!(
        svm.get_account(&NATIVE_MINT_ID).is_none(),
        "LiteSVM::new() does not pre-seed NATIVE_MINT_ID"
    );
    seed_spl_native_mint(&mut svm);

    let default_rent = svm.get_sysvar::<Rent>();
    let init_rent_165 = default_rent.minimum_balance(BASE_ACCOUNT_LEN);
    assert_eq!(init_rent_165, 2_039_280);

    // 1. Initialize an SPL Token wSOL vault with 1.0 wSOL balance (`lamports = init_rent + 1 SOL`).
    let initial_wsol_reserve = LAMPORTS_PER_SOL;
    let wsol_vault = create_spl_account(
        &mut svm,
        &payer,
        &NATIVE_MINT_ID,
        &payer.pubkey(),
        initial_wsol_reserve,
    );
    assert_eq!(
        read_token_amount(&svm, &wsol_vault.pubkey()),
        initial_wsol_reserve
    );
    assert_eq!(
        read_is_native(&svm, &wsol_vault.pubkey()),
        Some(init_rent_165)
    );

    // 2. Donate 250_000 extra raw SOL lamports directly to wsol_vault, then invoke SyncNative (disc 17).
    let donated_lamports = 250_000u64;
    let sync_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[
            transfer_lamports_ix(&payer.pubkey(), &wsol_vault.pubkey(), donated_lamports),
            ix_sync_native(&SPL_TOKEN_ID, &wsol_vault.pubkey()),
        ],
    );
    assert_eq!(
        read_token_amount(&svm, &wsol_vault.pubkey()),
        initial_wsol_reserve + donated_lamports,
        "SyncNative (disc 17) must credit raw lamports above stored is_native into token amount"
    );

    // 3. Lower Rent sysvar to SIMD-0437 Step 5 (696 L/B -> 203,928 lamports) and call SyncNative (17).
    //    Empirically test whether bundled `spl_token-3.5.0.so` lowers `is_native` or keeps `2,039,280`.
    let step5_rent = Rent::with_lamports_per_byte(696);
    svm.set_sysvar::<Rent>(&step5_rent);

    svm.expire_blockhash();
    let pre_sync_amount = read_token_amount(&svm, &wsol_vault.pubkey());
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_sync_native(&SPL_TOKEN_ID, &wsol_vault.pubkey())],
    );
    let post_sync_amount = read_token_amount(&svm, &wsol_vault.pubkey());
    let post_is_native = read_is_native(&svm, &wsol_vault.pubkey());
    assert_eq!(
        post_is_native,
        Some(init_rent_165),
        "bundled spl_token-3.5.0.so keeps is_native fixed at init rent (does not re-read Rent sysvar)"
    );
    assert_eq!(
        post_sync_amount, pre_sync_amount,
        "freed_rent_delta == 0 under spl_token-3.5.0.so after Rent drop"
    );

    // 4. Empirically test UnwrapLamports (discriminant 45) on BOTH bundled SPL Token AND Token-2022!
    let recipient = Keypair::new();
    svm.airdrop(&recipient.pubkey(), LAMPORTS_PER_SOL).unwrap();

    let spl_unwrap_tx = Transaction::new_signed_with_payer(
        &[ix_unwrap_lamports(
            &SPL_TOKEN_ID,
            &wsol_vault.pubkey(),
            &recipient.pubkey(),
            &payer.pubkey(),
            Some(donated_lamports),
        )],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );
    let spl_unwrap_err = svm.send_transaction(spl_unwrap_tx).expect_err(
        "bundled spl_token-3.5.0.so in litesvm 0.9.1 must reject UnwrapLamports (disc 45)",
    );
    assert_eq!(
        spl_unwrap_err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(12)),
        "expected TokenError::InvalidInstruction (Custom(12)) for disc 45 on spl_token-3.5.0.so, got: {:?}",
        spl_unwrap_err.err
    );

    let t22_unwrap_tx = Transaction::new_signed_with_payer(
        &[ix_unwrap_lamports(
            &TOKEN_2022_ID,
            &wsol_vault.pubkey(),
            &recipient.pubkey(),
            &payer.pubkey(),
            Some(donated_lamports),
        )],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );
    let t22_unwrap_err = svm
        .send_transaction(t22_unwrap_tx)
        .expect_err("bundled spl_token_2022-10.0.0.so in litesvm 0.9.1 must reject disc 45");
    assert_eq!(
        t22_unwrap_err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(12)),
        "expected TokenError::InvalidInstruction (Custom(12)) for disc 45 on spl_token_2022-10.0.0.so, got: {:?}",
        t22_unwrap_err.err
    );

    // 5. Prove universal fallback pattern for unwrapping `excess_wsol_delta` WITHOUT `UnwrapLamports (45)`:
    //    Initialize ephemeral scratch wSOL account -> TransferChecked(excess_delta) -> CloseAccount(scratch -> recipient)
    //    (keeps canonical `wsol_vault` open with exact original reserve = `initial_wsol_reserve`!).
    let scratch_wsol = Keypair::new();
    let scratch_rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_ACCOUNT_LEN); // 203,928 lamports at Step 5
    let pre_recipient_lamports = svm.get_account(&recipient.pubkey()).unwrap().lamports;

    let fallback_meta = send_tx(
        &mut svm,
        &payer,
        &[&scratch_wsol],
        &[
            create_account_ix(
                &payer.pubkey(),
                &scratch_wsol.pubkey(),
                scratch_rent,
                BASE_ACCOUNT_LEN as u64,
                &SPL_TOKEN_ID,
            ),
            ix_initialize_account3(
                &SPL_TOKEN_ID,
                &scratch_wsol.pubkey(),
                &NATIVE_MINT_ID,
                &payer.pubkey(),
            ),
            ix_transfer_checked(
                &SPL_TOKEN_ID,
                &wsol_vault.pubkey(),
                &NATIVE_MINT_ID,
                &scratch_wsol.pubkey(),
                &payer.pubkey(),
                donated_lamports,
                9,
            ),
            ix_close_account(
                &SPL_TOKEN_ID,
                &scratch_wsol.pubkey(),
                &recipient.pubkey(),
                &payer.pubkey(),
            ),
        ],
    );

    assert_eq!(
        read_token_amount(&svm, &wsol_vault.pubkey()),
        initial_wsol_reserve,
        "wsol_vault reserve must equal exact pre-donation balance after fallback unwrap"
    );
    assert_eq!(
        svm.get_account(&recipient.pubkey()).unwrap().lamports - pre_recipient_lamports,
        donated_lamports + scratch_rent,
        "recipient receives exact unwrapped excess lamports (+ refunded scratch rent)"
    );
    assert!(
        svm.get_account(&scratch_wsol.pubkey())
            .map(|a| a.lamports == 0)
            .unwrap_or(true),
        "ephemeral scratch wSOL account must be closed"
    );

    eprintln!(
        "[WSOL-17/45] SyncNative(17) OK (CU={}); UnwrapLamports(45) -> Custom(12) on BOTH spl_token-3.5.0.so and spl_token_2022-10.0.0.so; TransferChecked+CloseAccount fallback OK (CU={}, swept={} lamports)",
        sync_meta.compute_units_consumed,
        fallback_meta.compute_units_consumed,
        donated_lamports
    );
}

#[test]
fn probe_token_2022_transfer_checked_with_fee_and_harvest_withheld() {
    let (mut svm, _program_id, payer) = setup_svm_with_probe_program();

    // Token-2022 mint with 200 bps (2.00%) transfer fee, maximum_fee = 500_000 (6 decimals).
    let (mint, vault_len) = create_transfer_fee_mint(&mut svm, &payer, 200, 500_000, 6);
    let alice = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint.pubkey(),
        &payer.pubkey(),
        vault_len,
        0,
    );
    let bob = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint.pubkey(),
        &payer.pubkey(),
        vault_len,
        0,
    );
    let carol = create_t22_immutable_vault(
        &mut svm,
        &payer,
        &mint.pubkey(),
        &payer.pubkey(),
        vault_len,
        0,
    );

    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_mint_to_checked(
            &TOKEN_2022_ID,
            &mint.pubkey(),
            &alice.pubkey(),
            &payer.pubkey(),
            100_000_000,
            6,
        )],
    );
    assert_eq!(read_token_amount(&svm, &alice.pubkey()), 100_000_000);
    assert_eq!(read_account_withheld_amount(&svm, &bob.pubkey()), 0);
    assert_eq!(read_account_withheld_amount(&svm, &carol.pubkey()), 0);
    assert_eq!(read_mint_withheld_amount(&svm, &mint.pubkey()), 0);

    // 1. Uncapped explicit TransferCheckedWithFee (disc [26, 1]):
    //    gross = 10_000_000 -> fee = 200_000 -> bob spendable = 9_800_000, bob withheld = 200_000.
    let uncapped_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_transfer_checked_with_fee(
            &alice.pubkey(),
            &mint.pubkey(),
            &bob.pubkey(),
            &payer.pubkey(),
            10_000_000,
            6,
            200_000,
        )],
    );
    assert_eq!(read_token_amount(&svm, &alice.pubkey()), 90_000_000);
    assert_eq!(read_token_amount(&svm, &bob.pubkey()), 9_800_000);
    assert_eq!(read_account_withheld_amount(&svm, &bob.pubkey()), 200_000);
    assert_eq!(read_mint_withheld_amount(&svm, &mint.pubkey()), 0);

    // 2. Capped TransferCheckedWithFee + 1-unit dust ceil fee:
    //    gross = 50_000_000 (2% = 1_000_000 -> capped at 500_000) -> carol spendable = 49_500_000, withheld = 500_000.
    //    gross = 1 (ceil = 1) -> bob spendable stays 9_800_000, bob withheld = 200_001.
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[
            ix_transfer_checked_with_fee(
                &alice.pubkey(),
                &mint.pubkey(),
                &carol.pubkey(),
                &payer.pubkey(),
                50_000_000,
                6,
                500_000,
            ),
            ix_transfer_checked_with_fee(
                &alice.pubkey(),
                &mint.pubkey(),
                &bob.pubkey(),
                &payer.pubkey(),
                1,
                6,
                1,
            ),
        ],
    );
    assert_eq!(read_token_amount(&svm, &alice.pubkey()), 39_999_999);
    assert_eq!(read_token_amount(&svm, &bob.pubkey()), 9_800_000);
    assert_eq!(read_token_amount(&svm, &carol.pubkey()), 49_500_000);
    assert_eq!(read_account_withheld_amount(&svm, &bob.pubkey()), 200_001);
    assert_eq!(read_account_withheld_amount(&svm, &carol.pubkey()), 500_000);
    assert_eq!(read_mint_withheld_amount(&svm, &mint.pubkey()), 0);

    // 3. Negative fee-mismatch enforcement: off-by-1 expected fee MUST revert with Custom(32) (`FeeMismatch`) and mutate zero state.
    for bad_fee in [199_999u64, 200_001u64] {
        svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[ix_transfer_checked_with_fee(
                &alice.pubkey(),
                &mint.pubkey(),
                &bob.pubkey(),
                &payer.pubkey(),
                10_000_000,
                6,
                bad_fee,
            )],
            Some(&payer.pubkey()),
            &[&payer],
            svm.latest_blockhash(),
        );
        let err = svm
            .send_transaction(tx)
            .expect_err("TransferCheckedWithFee must revert when supplied fee != calculated fee");
        assert_eq!(
            err.err,
            TransactionError::InstructionError(0, InstructionError::Custom(32)),
            "expected Custom(32) TokenError::FeeMismatch for bad_fee={bad_fee}, got: {:?}",
            err.err
        );
    }
    assert_eq!(read_token_amount(&svm, &alice.pubkey()), 39_999_999);
    assert_eq!(read_account_withheld_amount(&svm, &bob.pubkey()), 200_001);

    // 4. Permissionless HarvestWithheldTokensToMint (disc [26, 4]) run by unrelated crank keypair:
    //    Sweeps bob (200_001) + carol (500_000) -> mint withheld (700_001) with spendable balances untouched.
    let crank = Keypair::new();
    svm.airdrop(&crank.pubkey(), LAMPORTS_PER_SOL).unwrap();
    let harvest_meta = send_tx(
        &mut svm,
        &crank,
        &[],
        &[ix_harvest_withheld_tokens_to_mint(
            &mint.pubkey(),
            &[&bob.pubkey(), &carol.pubkey()],
        )],
    );
    assert_eq!(read_account_withheld_amount(&svm, &bob.pubkey()), 0);
    assert_eq!(read_account_withheld_amount(&svm, &carol.pubkey()), 0);
    assert_eq!(read_mint_withheld_amount(&svm, &mint.pubkey()), 700_001);
    assert_eq!(read_token_amount(&svm, &alice.pubkey()), 39_999_999);
    assert_eq!(read_token_amount(&svm, &bob.pubkey()), 9_800_000);
    assert_eq!(read_token_amount(&svm, &carol.pubkey()), 49_500_000);

    // Advance blockhash and re-harvest empty accounts as a safe idempotent no-op.
    svm.expire_blockhash();
    send_tx(
        &mut svm,
        &crank,
        &[],
        &[ix_harvest_withheld_tokens_to_mint(
            &mint.pubkey(),
            &[&bob.pubkey(), &carol.pubkey()],
        )],
    );
    assert_eq!(read_mint_withheld_amount(&svm, &mint.pubkey()), 700_001);

    eprintln!(
        "[T22-26/1,4] TransferCheckedWithFee CU={}; HarvestWithheldTokensToMint (2 accts -> mint) CU={}, harvested=700001",
        uncapped_meta.compute_units_consumed,
        harvest_meta.compute_units_consumed
    );
}
