use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use universal_amm_litesvm_tests::setup_svm_with_universal_amm;

#[test]
fn invokes_compiled_universal_amm_sbf_program_in_litesvm() {
    let (mut svm, program_id) = setup_svm_with_universal_amm();

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 2 * LAMPORTS_PER_SOL)
        .expect("airdrop to payer must succeed");

    let ping_ix = Instruction {
        program_id,
        accounts: vec![],
        data: vec![universal_amm::IX_PING],
    };

    let tx = Transaction::new_signed_with_payer(
        &[ping_ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let meta = svm
        .send_transaction(tx)
        .expect("Pinocchio SBF ping instruction must execute cleanly in LiteSVM");

    assert!(
        meta.logs
            .iter()
            .any(|line| line.contains("universal-amm: ping ok")),
        "expected SBF program log in transaction logs, got: {:?}",
        meta.logs
    );
    assert!(
        meta.compute_units_consumed > 0 && meta.compute_units_consumed < 5_000,
        "expected lean Pinocchio entrypoint CU footprint (<5,000 CU), got: {}",
        meta.compute_units_consumed
    );
}

#[test]
fn rejects_empty_instruction_data_in_sbf_runtime() {
    let (mut svm, program_id) = setup_svm_with_universal_amm();

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 2 * LAMPORTS_PER_SOL)
        .expect("airdrop to payer must succeed");

    let malformed_ix = Instruction {
        program_id,
        accounts: vec![],
        data: vec![],
    };

    let tx = Transaction::new_signed_with_payer(
        &[malformed_ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let err = svm
        .send_transaction(tx)
        .expect_err("empty instruction payload must fail in SBF program");

    assert_eq!(
        err.err,
        TransactionError::InstructionError(0, InstructionError::InvalidInstructionData)
    );
}
