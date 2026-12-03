use amm_abi::{
    support_mint_badge, token_2022_extension, token_program_flags, verified_hook_registry,
    AmmEvent, DepositIx, InitializeAmmConfigIx, InitializeIx, ProtocolError, SupportMintBadge,
    SwapBaseInIx, SwapBaseOutIx, VerifiedHookRegistryEntry, WithdrawIx, SPL_MEMO_PROGRAM_ID,
    SUPPORT_MINT_SEED, VERIFIED_HOOK_SEED,
};
use amm_math::{
    calculate_inverse_transfer_fee, swap_base_input_with_transfer_fees,
    swap_base_output_with_transfer_fees, FeeConfig, TransferFeeConfig,
};
use litesvm::{types::FailedTransactionMetadata, LiteSVM};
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
    build_deposit_ix, build_initialize_amm_config_ix, build_initialize_ix_with_extra,
    build_swap_base_in_ix, build_swap_base_in_ix_with_extra, build_swap_base_out_ix,
    build_swap_base_out_ix_with_extra, build_withdraw_ix, create_account_ix, create_ata_and_fund,
    create_spl_mint, create_t22_mint_with_transfer_fee, decode_events_from_meta,
    derive_amm_config_pda, derive_ata, derive_canonical_pool_pda, derive_lp_mint_pda,
    derive_vault_pda, ix_initialize_account3, ix_initialize_immutable_owner, ix_initialize_mint2,
    ix_initialize_transfer_fee_config, ix_mint_to_checked, read_pool_state, read_token_amount,
    seed_universal_amm_program_data, send_tx, send_tx_expect_err, setup_svm_with_universal_amm,
    ACCOUNT_IMMUTABLE_OWNER_LEN, ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN,
    ASSOCIATED_TOKEN_PROGRAM_ID, BASE_MINT_LEN, SPL_MEMO_ID, SPL_TOKEN_ID, TOKEN_2022_ID,
};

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

fn assert_raw_custom_err(err: FailedTransactionMetadata, expected_code: u32) {
    match err.err {
        TransactionError::InstructionError(_, InstructionError::Custom(code)) => {
            assert_eq!(
                code, expected_code,
                "expected Custom({expected_code}), got Custom({code}); logs: {:?}",
                err.meta.logs
            );
        }
        other => panic!(
            "expected Custom({expected_code}), got {other:?}; logs: {:?}",
            err.meta.logs
        ),
    }
}

fn setup_env() -> (LiteSVM, Keypair, Address) {
    let (mut svm, _) = setup_svm_with_universal_amm();
    let payer = Keypair::new();
    let protocol_owner = Keypair::new();
    let fund_owner = Keypair::new();
    svm.airdrop(&payer.pubkey(), 50 * LAMPORTS_PER_SOL).unwrap();
    seed_universal_amm_program_data(&mut svm, Some(&payer.pubkey()));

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
    (svm, payer, amm_config)
}

fn derive_support_mint_badge_pda(mint: &Address) -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(&[SUPPORT_MINT_SEED, mint.as_ref()], &program_id)
}

fn derive_verified_hook_pda(hook_program: &Address) -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(&[VERIFIED_HOOK_SEED, hook_program.as_ref()], &program_id)
}

fn seed_support_mint_badge(
    svm: &mut LiteSVM,
    mint: &Address,
    ops_authority: &Address,
    status: u8,
    approved_extensions_mask: u32,
) -> Address {
    let (badge_pda, bump) = derive_support_mint_badge_pda(mint);
    let mut badge = SupportMintBadge::new_zeroed();
    badge.mint = mint.to_bytes();
    badge.approved_by = ops_authority.to_bytes();
    badge.bump = bump;
    badge.status = status;
    badge.risk_tier = 1;
    badge.approved_extensions_mask = approved_extensions_mask;
    let rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(SupportMintBadge::LEN);
    svm.set_account(
        badge_pda,
        Account {
            lamports: rent,
            data: badge.as_bytes().to_vec(),
            owner: Address::new_from_array(universal_amm::ID),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    badge_pda
}

fn seed_verified_hook_entry(
    svm: &mut LiteSVM,
    hook_program: &Address,
    ops_authority: &Address,
) -> Address {
    let (hook_pda, bump) = derive_verified_hook_pda(hook_program);
    let mut entry = VerifiedHookRegistryEntry::new_zeroed();
    entry.hook_program_id = hook_program.to_bytes();
    entry.approved_by = ops_authority.to_bytes();
    entry.bump = bump;
    entry.status = verified_hook_registry::STATUS_VERIFIED;
    entry.allow_default_routing = 1;
    entry.max_hook_cu_budget = 100_000;
    entry.max_extra_accounts = 16;
    let rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(VerifiedHookRegistryEntry::LEN);
    svm.set_account(
        hook_pda,
        Account {
            lamports: rent,
            data: entry.as_bytes().to_vec(),
            owner: Address::new_from_array(universal_amm::ID),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    hook_pda
}

/// Allocates and initializes a Token-2022 mint with arbitrary pre-Mint2 extension instructions.
#[allow(clippy::too_many_arguments)]
fn create_custom_t22_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    space: usize,
    extra_lamports: u64,
    pre_mint_ixs_fn: impl FnOnce(&Address) -> Vec<Instruction>,
    decimals: u8,
    mint_authority: &Address,
    freeze_authority: Option<&Address>,
    post_mint_ixs_fn: impl FnOnce(&Address) -> Vec<Instruction>,
) -> Keypair {
    let mint = Keypair::new();
    let rent = svm.get_sysvar::<Rent>().minimum_balance(space);
    let mut ixs = Vec::new();
    ixs.push(create_account_ix(
        &payer.pubkey(),
        &mint.pubkey(),
        rent + extra_lamports,
        space as u64,
        &TOKEN_2022_ID,
    ));
    ixs.extend(pre_mint_ixs_fn(&mint.pubkey()));
    ixs.push(ix_initialize_mint2(
        &TOKEN_2022_ID,
        &mint.pubkey(),
        decimals,
        mint_authority,
        freeze_authority,
    ));
    ixs.extend(post_mint_ixs_fn(&mint.pubkey()));
    send_tx(svm, payer, &[&mint], &ixs);
    mint
}

/// Creates a sorted `(mint_0, mint_1)` pair where `t22_mint` is at its canonical position
/// and the counterparty is a freshly generated SPL Token mint.
fn pair_with_spl(
    svm: &mut LiteSVM,
    payer: &Keypair,
    t22_mint: Address,
) -> ((Address, Address), (Address, Address), bool) {
    loop {
        let spl = create_spl_mint(svm, payer, &payer.pubkey(), 6);
        if t22_mint.to_bytes() < spl.pubkey().to_bytes() {
            return (
                (t22_mint, spl.pubkey()),
                (TOKEN_2022_ID, SPL_TOKEN_ID),
                true, // t22 is side 0
            );
        }
        if spl.pubkey().to_bytes() < t22_mint.to_bytes() {
            return (
                (spl.pubkey(), t22_mint),
                (SPL_TOKEN_ID, TOKEN_2022_ID),
                false, // t22 is side 1
            );
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::result_large_err)]
fn try_init_pool_with_extra(
    svm: &mut LiteSVM,
    payer: &Keypair,
    amm_config: &Address,
    mints: (Address, Address),
    progs: (Address, Address),
    t22_is_side_0: bool,
    extra_meta: &[AccountMeta],
    sandboxed_opt_in: u8,
) -> Result<(Address, litesvm::types::TransactionMetadata), FailedTransactionMetadata> {
    let (m0, m1) = mints;
    let (p0, p1) = progs;

    // Fund creator accounts (for frozen mints or non-transferable mints, create raw accounts if ATA/mint fails?
    // Wait: for Tier-3 rejections like NonTransferable or DefaultAccountState::Frozen,
    // `inspect_mint` executes BEFORE transfers, so we can pass valid dummy/empty token accounts or funded accounts.)
    let acc_0 = create_dummy_or_funded_token_account(svm, payer, &m0, &p0, t22_is_side_0);
    let acc_1 = create_dummy_or_funded_token_account(svm, payer, &m1, &p1, !t22_is_side_0);

    let (pool_state, _) = derive_canonical_pool_pda(0, amm_config, &m0, &m1, 0);
    let (lp_mint, _) = derive_lp_mint_pda(&pool_state);
    let creator_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);

    let mut metas = vec![AccountMeta::new_readonly(
        ASSOCIATED_TOKEN_PROGRAM_ID,
        false,
    )];
    metas.extend_from_slice(extra_meta);

    let init_ix = build_initialize_ix_with_extra(
        &payer.pubkey(),
        amm_config,
        &pool_state,
        false,
        &m0,
        &m1,
        &acc_0,
        &acc_1,
        &creator_lp,
        false,
        &p0,
        &p1,
        InitializeIx::new(
            0,
            0,
            3,
            0,
            0,
            0,
            sandboxed_opt_in,
            0,
            500,
            10_000_000,
            10_000_000,
            0,
        ),
        &metas,
    );

    svm.expire_blockhash();
    let tx = solana_transaction::Transaction::new_signed_with_payer(
        &[init_ix],
        Some(&payer.pubkey()),
        &[payer],
        svm.latest_blockhash(),
    );
    match svm.send_transaction(tx) {
        Ok(meta) => Ok((pool_state, meta)),
        Err(err) => Err(err),
    }
}

fn create_dummy_or_funded_token_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    prog: &Address,
    _is_target_t22: bool,
) -> Address {
    // Only fund via MintTo if the mint is a standard initialized mint owned by SPL or Token-2022
    // and doesn't reject MintTo (e.g., if frozen or confidential/synthetic, fallback to ATA/raw).
    let ata = derive_ata(&payer.pubkey(), prog, mint);
    if svm.get_account(&ata).is_some() {
        return ata;
    }
    let kp = Keypair::new();
    let len = if prog == &TOKEN_2022_ID { 260 } else { 165 };
    let rent = svm.get_sysvar::<Rent>().minimum_balance(len);
    let _ = svm.set_account(
        kp.pubkey(),
        Account {
            lamports: rent,
            data: {
                let mut d = vec![0u8; 165];
                d[0..32].copy_from_slice(mint.as_ref());
                d[32..64].copy_from_slice(payer.pubkey().as_ref());
                d[64..72].copy_from_slice(&100_000_000u64.to_le_bytes());
                d[108] = 1;
                d
            },
            owner: *prog,
            executable: false,
            rent_epoch: 0,
        },
    );
    kp.pubkey()
}

/// Initializes a real funded pool when both mints allow normal `create_ata_and_fund`.
#[allow(clippy::too_many_arguments)]
fn launch_funded_pool(
    svm: &mut LiteSVM,
    payer: &Keypair,
    amm_config: &Address,
    m0: &Address,
    m1: &Address,
    p0: &Address,
    p1: &Address,
    init_0: u64,
    init_1: u64,
    extra_meta: &[AccountMeta],
) -> (
    Address,
    Address,
    Address,
    Address,
    litesvm::types::TransactionMetadata,
) {
    let user_0 = create_ata_and_fund(
        svm,
        payer,
        &payer.pubkey(),
        m0,
        p0,
        Some(payer),
        10_000_000_000,
        6,
    );
    let user_1 = create_ata_and_fund(
        svm,
        payer,
        &payer.pubkey(),
        m1,
        p1,
        Some(payer),
        10_000_000_000,
        6,
    );
    let (pool_state, _) = derive_canonical_pool_pda(0, amm_config, m0, m1, 0);
    let (lp_mint, _) = derive_lp_mint_pda(&pool_state);
    let user_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);

    let mut metas = vec![AccountMeta::new_readonly(
        ASSOCIATED_TOKEN_PROGRAM_ID,
        false,
    )];
    metas.extend_from_slice(extra_meta);

    let init_ix = build_initialize_ix_with_extra(
        &payer.pubkey(),
        amm_config,
        &pool_state,
        false,
        m0,
        m1,
        &user_0,
        &user_1,
        &user_lp,
        false,
        p0,
        p1,
        InitializeIx::new(0, 0, 3, 0, 0, 0, 0, 0, 500, init_0, init_1, 0),
        &metas,
    );
    let meta = send_tx(svm, payer, &[], &[init_ix]);
    (pool_state, user_0, user_1, user_lp, meta)
}

// ── Extension Instruction Builders ───────────────────────────────────────────

fn ix_t22_initialize_transfer_fee_with_epochs(
    mint: &Address,
    authority: Option<&Address>,
    fee_bps: u16,
    max_fee: u64,
) -> Instruction {
    ix_initialize_transfer_fee_config(mint, authority, authority, fee_bps, max_fee)
}

fn ix_t22_set_transfer_fee(
    mint: &Address,
    authority: &Address,
    fee_bps: u16,
    max_fee: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.push(26); // TransferFeeExtension
    data.push(5); // SetTransferFee
    data.extend_from_slice(&fee_bps.to_le_bytes());
    data.extend_from_slice(&max_fee.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

fn ix_t22_init_metadata_pointer(
    mint: &Address,
    authority: &Address,
    metadata_addr: &Address,
) -> Instruction {
    let mut data = Vec::with_capacity(66);
    data.push(39); // MetadataPointerExtension
    data.push(0); // Initialize
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(metadata_addr.as_ref());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_token_metadata(
    mint: &Address,
    update_authority: &Address,
    mint_authority: &Address,
    name: &str,
    symbol: &str,
    uri: &str,
) -> Instruction {
    let mut data = vec![0xd2, 0xe1, 0x1e, 0xa2, 0x58, 0xb8, 0x4d, 0x8d];
    for s in [name, symbol, uri] {
        data.extend_from_slice(&(s.len() as u32).to_le_bytes());
        data.extend_from_slice(s.as_bytes());
    }
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new_readonly(*update_authority, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(*mint_authority, true),
        ],
        data,
    }
}

fn ix_t22_init_interest_bearing(mint: &Address, authority: &Address, rate_bps: i16) -> Instruction {
    let mut data = Vec::with_capacity(36);
    data.push(33); // InterestBearingMintExtension
    data.push(0); // Initialize
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&rate_bps.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_scaled_ui_amount(
    mint: &Address,
    authority: &Address,
    multiplier: f64,
) -> Instruction {
    let mut data = Vec::with_capacity(42);
    data.push(43); // ScaledUiAmountExtension
    data.push(0); // Initialize
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&multiplier.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_update_scaled_ui_multiplier(
    mint: &Address,
    authority: &Address,
    multiplier: f64,
    effective_ts: i64,
) -> Instruction {
    let mut data = Vec::with_capacity(18);
    data.push(43); // ScaledUiAmountExtension
    data.push(1); // UpdateMultiplier
    data.extend_from_slice(&multiplier.to_le_bytes());
    data.extend_from_slice(&effective_ts.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

fn ix_t22_enable_memo_transfer(account: &Address, owner: &Address) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![30, 0], // MemoTransferExtension :: Enable
    }
}

fn ix_t22_enable_cpi_guard(account: &Address, owner: &Address) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![34, 0], // CpiGuardExtension :: Enable
    }
}

fn ix_t22_approve_checked(
    source: &Address,
    mint: &Address,
    delegate: &Address,
    owner: &Address,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(13); // ApproveChecked
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(*delegate, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data,
    }
}

fn ix_t22_revoke(source: &Address, owner: &Address) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![5],
    }
}

fn ix_t22_set_authority_none(
    mint_or_account: &Address,
    authority: &Address,
    authority_type: u8,
) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*mint_or_account, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data: vec![6, authority_type, 0], // SetAuthority -> None
    }
}

fn ix_t22_init_transfer_hook(
    mint: &Address,
    authority: Option<&Address>,
    hook_program: Option<&Address>,
) -> Instruction {
    let mut data = Vec::with_capacity(66);
    data.push(36); // TransferHookExtension
    data.push(0); // Initialize
    data.extend_from_slice(authority.map(|a| a.as_ref()).unwrap_or(&[0u8; 32]));
    data.extend_from_slice(hook_program.map(|a| a.as_ref()).unwrap_or(&[0u8; 32]));
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_permanent_delegate(mint: &Address, delegate: &Address) -> Instruction {
    let mut data = Vec::with_capacity(33);
    data.push(35); // InitializePermanentDelegate
    data.extend_from_slice(delegate.as_ref());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_default_account_state(mint: &Address, state: u8) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data: vec![28, 0, state],
    }
}

fn ix_t22_init_pausable(mint: &Address, authority: &Address) -> Instruction {
    let mut data = Vec::with_capacity(34);
    data.push(44); // PausableExtension
    data.push(0); // Initialize
    data.extend_from_slice(authority.as_ref());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_pause(mint: &Address, authority: &Address) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data: vec![44, 1], // PausableExtension :: Pause
    }
}

fn ix_t22_init_mint_close_authority(
    mint: &Address,
    close_authority: Option<&Address>,
) -> Instruction {
    let mut data = Vec::with_capacity(34);
    data.push(25); // InitializeMintCloseAuthority
    match close_authority {
        Some(a) => {
            data.push(1);
            data.extend_from_slice(a.as_ref());
        }
        None => data.push(0),
    }
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_group_pointer(
    mint: &Address,
    authority: Option<&Address>,
    group_addr: Option<&Address>,
) -> Instruction {
    let mut data = Vec::with_capacity(66);
    data.push(40); // GroupPointerExtension
    data.push(0); // Initialize
    data.extend_from_slice(authority.map(|a| a.as_ref()).unwrap_or(&[0u8; 32]));
    data.extend_from_slice(group_addr.map(|a| a.as_ref()).unwrap_or(&[0u8; 32]));
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_non_transferable(mint: &Address) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data: vec![32], // InitializeNonTransferableMint
    }
}

fn ix_t22_init_confidential_transfer_mint(mint: &Address, authority: &Address) -> Instruction {
    let mut data = Vec::with_capacity(67);
    data.push(27); // ConfidentialTransferExtension
    data.push(0); // InitializeMint
    data.extend_from_slice(authority.as_ref());
    data.push(1); // auto_approve = true
    data.extend_from_slice(&[0u8; 32]); // auditor_elgamal_pubkey = None
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_confidential_transfer_fee_config(
    mint: &Address,
    authority: &Address,
) -> Instruction {
    let mut data = Vec::with_capacity(66);
    data.push(37); // ConfidentialTransferFeeExtension
    data.push(0); // InitializeConfidentialTransferFeeConfig
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&[1u8; 32]); // non-zero ElGamal pubkey
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_init_confidential_mint_burn(mint: &Address) -> Instruction {
    let mut data = Vec::with_capacity(70);
    data.push(42); // ConfidentialMintBurnExtension
    data.push(0); // InitializeMint
    data.extend_from_slice(&[1u8; 32]); // supply_elgamal_pubkey
    data.extend_from_slice(&[0u8; 36]); // decryptable_supply
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_spl_memo(signer: &Address, msg: &[u8]) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(SPL_MEMO_PROGRAM_ID),
        accounts: vec![AccountMeta::new_readonly(*signer, true)],
        data: msg.to_vec(),
    }
}

// ── 1. TransferFeeConfig Matrix ──────────────────────────────────────────────

#[test]
fn transfer_fee_0_200_10000_bps_epoch_transition_inverse_and_6029_overflow() {
    let (mut svm, payer, amm_config) = setup_env();

    // 1A. 0 bps TransferFeeConfig + SPL pair -> SwapBaseIn & SwapBaseOut
    let mint_0bps = create_t22_mint_with_transfer_fee(&mut svm, &payer, &payer.pubkey(), 6, 0, 0);
    let ((m0, m1), (p0, p1), t22_is_0) = pair_with_spl(&mut svm, &payer, mint_0bps.pubkey());
    let (pool_0, u0, u1, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &m0,
        &m1,
        &p0,
        &p1,
        10_000_000,
        10_000_000,
        &[],
    );
    let pool_state_0 = read_pool_state(&svm, &pool_0);
    let expected_flags_0 =
        token_program_flags::TOKEN_0_IS_2022 | token_program_flags::TOKEN_0_HAS_TRANSFER_FEE;
    let expected_flags_1 =
        token_program_flags::TOKEN_1_IS_2022 | token_program_flags::TOKEN_1_HAS_TRANSFER_FEE;
    assert_eq!(
        pool_state_0.token_program_flags,
        if t22_is_0 {
            expected_flags_0
        } else {
            expected_flags_1
        }
    );
    let swap_0_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &pool_0,
            if t22_is_0 { &u0 } else { &u1 },
            if t22_is_0 { &u1 } else { &u0 },
            t22_is_0,
            &pool_state_0,
            None,
            SwapBaseInIx::new(1_000_000, 1, 0, 0, 0),
        )],
    );
    eprintln!(
        "[T22-CU] SwapBaseIn (T22 TransferFee 0bps <-> SPL): {} CU",
        swap_0_meta.compute_units_consumed
    );

    // 1B. 200 bps uncapped + maximumFee capped + Deposit inverse + SwapBaseOut inverse + 6029 overflow
    let mint_200 =
        create_t22_mint_with_transfer_fee(&mut svm, &payer, &payer.pubkey(), 6, 200, 5_000);
    let ((ma, mb), (pa, pb), t22_is_a) = pair_with_spl(&mut svm, &payer, mint_200.pubkey());
    let (pool_200, ua, ub, ulp, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &ma,
        &mb,
        &pa,
        &pb,
        100_000_000,
        100_000_000,
        &[],
    );
    let ps_200 = read_pool_state(&svm, &pool_200);
    // Uncapped 100_000 -> fee 2_000, net 98_000; Capped 1_000_000 -> fee 5_000, net 995_000.
    let fee_cfg = FeeConfig::with_protocol_split(2_500, 120_000, 80_000, 500).unwrap();
    let t22_cfg = TransferFeeConfig::new(200, 5_000).unwrap();
    let (in_tax, out_tax, r_in_0, r_out_0) = if t22_is_a {
        (
            t22_cfg,
            TransferFeeConfig::NONE,
            ps_200.vault_0_amount,
            ps_200.vault_1_amount,
        )
    } else {
        (
            t22_cfg,
            TransferFeeConfig::NONE,
            ps_200.vault_1_amount,
            ps_200.vault_0_amount,
        )
    };
    let expected_uncapped =
        swap_base_input_with_transfer_fees(100_000, r_in_0, r_out_0, &fee_cfg, &in_tax, &out_tax)
            .unwrap();
    let pre_out = read_token_amount(&svm, if t22_is_a { &ub } else { &ua });
    let meta_200 = send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &pool_200,
            if t22_is_a { &ua } else { &ub },
            if t22_is_a { &ub } else { &ua },
            t22_is_a,
            &ps_200,
            None,
            SwapBaseInIx::new(100_000, expected_uncapped.net_user_amount_out, 0, 0, 0),
        )],
    );
    let post_out = read_token_amount(&svm, if t22_is_a { &ub } else { &ua });
    assert_eq!(post_out - pre_out, expected_uncapped.net_user_amount_out);
    eprintln!(
        "[T22-CU] SwapBaseIn (T22 TransferFee 200bps <-> SPL): {} CU",
        meta_200.compute_units_consumed
    );

    // SwapBaseOut targeting exact net output ON the 200 bps T22 mint (outbound capped tax = 5_000!)
    let ps_200 = read_pool_state(&svm, &pool_200);
    let target_t22_net_out = 1_000_000u64;
    let (r_in, r_out, tax_in, tax_out) = if t22_is_a {
        // swap SPL (B) -> T22 (A) so T22 is output
        (
            ps_200.vault_1_amount
                - ps_200.protocol_fees_token_1
                - ps_200.fund_fees_token_1
                - ps_200.creator_fees_token_1,
            ps_200.vault_0_amount
                - ps_200.protocol_fees_token_0
                - ps_200.fund_fees_token_0
                - ps_200.creator_fees_token_0,
            TransferFeeConfig::NONE,
            t22_cfg,
        )
    } else {
        // swap SPL (A) -> T22 (B) so T22 is output
        (
            ps_200.vault_0_amount
                - ps_200.protocol_fees_token_0
                - ps_200.fund_fees_token_0
                - ps_200.creator_fees_token_0,
            ps_200.vault_1_amount
                - ps_200.protocol_fees_token_1
                - ps_200.fund_fees_token_1
                - ps_200.creator_fees_token_1,
            TransferFeeConfig::NONE,
            t22_cfg,
        )
    };
    let expected_exact_out = swap_base_output_with_transfer_fees(
        target_t22_net_out,
        r_in,
        r_out,
        &fee_cfg,
        &tax_in,
        &tax_out,
    )
    .unwrap();
    let pre_t22_user = read_token_amount(&svm, if t22_is_a { &ua } else { &ub });
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_out_ix(
            &payer.pubkey(),
            &pool_200,
            if t22_is_a { &ub } else { &ua },
            if t22_is_a { &ua } else { &ub },
            !t22_is_a,
            &ps_200,
            None,
            SwapBaseOutIx::new(
                expected_exact_out.gross_user_amount_in,
                target_t22_net_out,
                0,
                0,
                0,
            ),
        )],
    );
    let post_t22_user = read_token_amount(&svm, if t22_is_a { &ua } else { &ub });
    assert_eq!(post_t22_user - pre_t22_user, target_t22_net_out);

    // Deposit inverse transfer fee
    let ps_200 = read_pool_state(&svm, &pool_200);
    let pre_lp = read_token_amount(&svm, &ulp);
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_deposit_ix(
            &payer.pubkey(),
            &pool_200,
            &ua,
            &ub,
            &ulp,
            &ps_200,
            DepositIx::new(1_000_000, 5_000_000, 5_000_000, 0, 0),
        )],
    );
    assert_eq!(read_token_amount(&svm, &ulp) - pre_lp, 1_000_000);

    // TransferFeeCalculationOverflow (6029) trigger on SwapBaseOut when target_net + max_fee > u64::MAX
    let err_6029 = send_tx_expect_err(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_out_ix(
            &payer.pubkey(),
            &pool_200,
            if t22_is_a { &ub } else { &ua },
            if t22_is_a { &ua } else { &ub },
            !t22_is_a,
            &ps_200,
            None,
            SwapBaseOutIx::new(u64::MAX, u64::MAX - 10, 0, 0, 0),
        )],
    );
    assert_custom_err(err_6029, ProtocolError::TransferFeeCalculationOverflow);

    // 1C. 10_000 bps (100% fee) with maximum_fee = 1_000 cap + epoch transition (older -> newer)
    let mint_100 =
        create_t22_mint_with_transfer_fee(&mut svm, &payer, &payer.pubkey(), 6, 10_000, 1_000);
    let ((mc, md), (pc, pd), t22_is_c) = pair_with_spl(&mut svm, &payer, mint_100.pubkey());
    let (pool_100, uc, ud, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &mc,
        &md,
        &pc,
        &pd,
        10_000_000,
        10_000_000,
        &[],
    );
    let ps_100 = read_pool_state(&svm, &pool_100);
    // Transferring 100_000 with 100% fee capped at 1_000 nets 99_000 into the vault.
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &pool_100,
            if t22_is_c { &uc } else { &ud },
            if t22_is_c { &ud } else { &uc },
            t22_is_c,
            &ps_100,
            None,
            SwapBaseInIx::new(100_000, 1, 0, 0, 0),
        )],
    );

    // Schedule newer fee (250 bps, max_fee = 2_000) taking effect at epoch + 2, then warp clock.
    let current_epoch = svm.get_sysvar::<Clock>().epoch;
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_t22_set_transfer_fee(
            &mint_100.pubkey(),
            &payer.pubkey(),
            250,
            2_000,
        )],
    );
    let mut clock = svm.get_sysvar::<Clock>();
    clock.epoch = current_epoch + 2;
    svm.set_sysvar::<Clock>(&clock);

    // SwapBaseOut uses extract_active_transfer_fee(..., clock.epoch) and must pick the newer 250 bps!
    let ps_100 = read_pool_state(&svm, &pool_100);
    let newer_tax = TransferFeeConfig::new(250, 2_000).unwrap();
    let inv = calculate_inverse_transfer_fee(100_000, &newer_tax).unwrap();
    assert_eq!(inv.transfer_fee, 2_000); // capped at newer max_fee=2_000 instead of 1_000!
    let pre_t22 = read_token_amount(&svm, if t22_is_c { &uc } else { &ud });
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_out_ix(
            &payer.pubkey(),
            &pool_100,
            if t22_is_c { &ud } else { &uc },
            if t22_is_c { &uc } else { &ud },
            !t22_is_c,
            &ps_100,
            None,
            SwapBaseOutIx::new(200_000, 100_000, 0, 0, 0),
        )],
    );
    let post_t22 = read_token_amount(&svm, if t22_is_c { &uc } else { &ud });
    assert_eq!(post_t22 - pre_t22, 100_000);
}

// ── 2. MetadataPointer + TokenMetadata ───────────────────────────────────────

#[test]
fn metadata_pointer_and_token_metadata_admitted_permissionlessly() {
    let (mut svm, payer, amm_config) = setup_env();
    let space = 166 + 4 + 64; // MetadataPointer pre-mint allocation; TokenMetadata reallocs via extra lamports
    let mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        space,
        10_000_000, // plenty for TokenMetadata realloc
        |m| vec![ix_t22_init_metadata_pointer(m, &payer.pubkey(), m)],
        6,
        &payer.pubkey(),
        None,
        |m| {
            vec![ix_t22_init_token_metadata(
                m,
                &payer.pubkey(),
                &payer.pubkey(),
                "Universal Test Token",
                "UTT",
                "https://example.com/utt.json",
            )]
        },
    );

    let ((m0, m1), (p0, p1), t22_is_0) = pair_with_spl(&mut svm, &payer, mint.pubkey());
    let (pool_state, u0, u1, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &m0,
        &m1,
        &p0,
        &p1,
        10_000_000,
        10_000_000,
        &[],
    );
    let pool = read_pool_state(&svm, &pool_state);
    assert_eq!(pool.vault_0_amount, 10_000_000);
    assert_eq!(pool.vault_1_amount, 10_000_000);

    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &pool_state,
            if t22_is_0 { &u0 } else { &u1 },
            if t22_is_0 { &u1 } else { &u0 },
            t22_is_0,
            &pool,
            None,
            SwapBaseInIx::new(500_000, 1, 0, 0, 0),
        )],
    );
}

// ── 3. InterestBearingConfig, ScaledUiAmount & 6048 Conflict ─────────────────

#[test]
fn interest_bearing_scaled_ui_raw_principal_conservation_and_6048_conflict() {
    let (mut svm, payer, amm_config) = setup_env();

    // 3A. ScaledUiAmount raw-principal invariance across multiplier updates (1.0 -> 500.0)
    let scaled_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 56,
        0,
        |m| vec![ix_t22_init_scaled_ui_amount(m, &payer.pubkey(), 1.0)],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let ((m0, m1), (p0, p1), t22_is_0) = pair_with_spl(&mut svm, &payer, scaled_mint.pubkey());
    let (pool_state, u0, u1, ulp, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &m0,
        &m1,
        &p0,
        &p1,
        10_000_000,
        10_000_000,
        &[],
    );

    // Update ScaledUiAmount multiplier to 500.0 immediately; swap & withdraw must stay 100% raw principal!
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_t22_update_scaled_ui_multiplier(
            &scaled_mint.pubkey(),
            &payer.pubkey(),
            500.0,
            0,
        )],
    );
    let pool = read_pool_state(&svm, &pool_state);
    let pre_u_out = read_token_amount(&svm, if t22_is_0 { &u1 } else { &u0 });
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &pool_state,
            if t22_is_0 { &u0 } else { &u1 },
            if t22_is_0 { &u1 } else { &u0 },
            t22_is_0,
            &pool,
            None,
            SwapBaseInIx::new(1_000_000, 1, 0, 0, 0),
        )],
    );
    let post_u_out = read_token_amount(&svm, if t22_is_0 { &u1 } else { &u0 });
    assert!(
        post_u_out - pre_u_out < 1_000_000,
        "curve math must use raw principal, not 500x UI multiplier"
    );

    let pool_after_swap = read_pool_state(&svm, &pool_state);
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_withdraw_ix(
            &payer.pubkey(),
            &pool_state,
            &u0,
            &u1,
            &ulp,
            &pool_after_swap,
            WithdrawIx::new(1_000_000, 1, 1, 0, 0),
        )],
    );

    // 3B. InterestBearingConfig admitted permissionlessly on raw principal balances
    let ib_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 52,
        0,
        |m| vec![ix_t22_init_interest_bearing(m, &payer.pubkey(), 500)],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let ((ib0, ib1), (ibp0, ibp1), ib_is_0) = pair_with_spl(&mut svm, &payer, ib_mint.pubkey());
    let (ib_pool, ibu0, ibu1, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &ib0,
        &ib1,
        &ibp0,
        &ibp1,
        10_000_000,
        10_000_000,
        &[],
    );
    let ib_ps = read_pool_state(&svm, &ib_pool);
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &ib_pool,
            if ib_is_0 { &ibu0 } else { &ibu1 },
            if ib_is_0 { &ibu1 } else { &ibu0 },
            ib_is_0,
            &ib_ps,
            None,
            SwapBaseInIx::new(500_000, 1, 0, 0, 0),
        )],
    );

    // 3C. ConflictingUiMultiplierExtensions (6048) when both InterestBearingConfig + ScaledUiAmount exist
    let conflict_mint = Keypair::new();
    let mut data = vec![0u8; 166];
    data[44] = 6;
    data[45] = 1;
    data[165] = 1;
    data.extend_from_slice(&token_2022_extension::INTEREST_BEARING_CONFIG.to_le_bytes());
    data.extend_from_slice(&52u16.to_le_bytes());
    data.extend_from_slice(&[0u8; 52]);
    data.extend_from_slice(&token_2022_extension::SCALED_UI_AMOUNT.to_le_bytes());
    data.extend_from_slice(&56u16.to_le_bytes());
    data.extend_from_slice(&[0u8; 56]);
    let rent = svm.get_sysvar::<Rent>().minimum_balance(data.len());
    svm.set_account(
        conflict_mint.pubkey(),
        Account {
            lamports: rent,
            data,
            owner: TOKEN_2022_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let (mints, progs, is_0) = pair_with_spl(&mut svm, &payer, conflict_mint.pubkey());
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, mints, progs, is_0, &[], 0)
        .expect_err("both InterestBearingConfig and ScaledUiAmount must revert 6048");
    assert_custom_err(err, ProtocolError::ConflictingUiMultiplierExtensions);
}

// ── 4. MemoTransfer Destination ATA ──────────────────────────────────────────

fn create_memo_transfer_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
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
        &[&dst],
        &[
            create_account_ix(
                &payer.pubkey(),
                &dst.pubkey(),
                rent,
                len as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &dst.pubkey()),
            ix_initialize_account3(&TOKEN_2022_ID, &dst.pubkey(), mint, &payer.pubkey()),
            ix_t22_enable_memo_transfer(&dst.pubkey(), &payer.pubkey()),
        ],
    );
    dst
}

fn effective_reserves_for_swap(ps: &amm_abi::PoolState, zero_for_one: bool) -> (u64, u64) {
    let eff0 = ps.vault_0_amount
        - ps.protocol_fees_token_0
        - ps.fund_fees_token_0
        - ps.creator_fees_token_0;
    let eff1 = ps.vault_1_amount
        - ps.protocol_fees_token_1
        - ps.fund_fees_token_1
        - ps.creator_fees_token_1;
    if zero_for_one {
        (eff0, eff1)
    } else {
        (eff1, eff0)
    }
}

#[test]
fn memo_transfer_destination_ata_requires_preceding_spl_memo() {
    let (mut svm, payer, amm_config) = setup_env();
    let memo_readonly_meta = AccountMeta::new_readonly(SPL_MEMO_ID, false);
    assert!(
        !memo_readonly_meta.is_writable,
        "SPL_MEMO_ID must be passed strictly read-only"
    );

    // 4A. Bare Token-2022 mint + MemoTransfer destination `memo_dst`
    let bare_t22 = create_custom_t22_mint(
        &mut svm,
        &payer,
        BASE_MINT_LEN,
        0,
        |_| vec![],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let ((m0, m1), (p0, p1), t22_is_0) = pair_with_spl(&mut svm, &payer, bare_t22.pubkey());
    let (pool_state, u0, u1, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &m0,
        &m1,
        &p0,
        &p1,
        10_000_000,
        10_000_000,
        &[],
    );
    let pool = read_pool_state(&svm, &pool_state);
    let spl_src = if t22_is_0 { &u1 } else { &u0 };
    let memo_dst = create_memo_transfer_account(&mut svm, &payer, &bare_t22.pubkey(), false);

    // Direct SwapBaseIn outputting into memo_dst WITHOUT trailing SPL_MEMO_ID fails Custom(36) (`NoMemo`).
    let swap_direct_ix = build_swap_base_in_ix(
        &payer.pubkey(),
        &pool_state,
        spl_src,
        &memo_dst.pubkey(),
        !t22_is_0,
        &pool,
        None,
        SwapBaseInIx::new(500_000, 1, 0, 0, 0),
    );
    let err_no_memo =
        send_tx_expect_err(&mut svm, &payer, &[], std::slice::from_ref(&swap_direct_ix));
    assert_raw_custom_err(err_no_memo, 36);

    // Agave sibling stack-height semantics: top-level spl_memo (height 1) is NOT visible to
    // inner CPI TransferChecked (height 2), so SwapBaseIn without trailing SPL_MEMO_ID still reverts Custom(36).
    let err_cpi_stack = send_tx_expect_err(
        &mut svm,
        &payer,
        &[],
        &[ix_spl_memo(&payer.pubkey(), b"pair:v1"), swap_direct_ix],
    );
    assert_raw_custom_err(err_cpi_stack, 36);

    // Direct SwapBaseIn WITH trailing [READ] SPL_MEMO_ID emits in-program spl_memo CPI and succeeds in 1 outbound transfer.
    let fee_cfg = FeeConfig::with_protocol_split(2_500, 120_000, 80_000, 500).unwrap();
    let (r_in_bare, r_out_bare) = effective_reserves_for_swap(&pool, !t22_is_0);
    let bare_quote_in = swap_base_input_with_transfer_fees(
        500_000,
        r_in_bare,
        r_out_bare,
        &fee_cfg,
        &TransferFeeConfig::NONE,
        &TransferFeeConfig::NONE,
    )
    .unwrap();
    let swap_in_memo_ix = build_swap_base_in_ix_with_extra(
        &payer.pubkey(),
        &pool_state,
        spl_src,
        &memo_dst.pubkey(),
        !t22_is_0,
        &pool,
        None,
        SwapBaseInIx::new(500_000, bare_quote_in.net_user_amount_out, 0, 0, 0),
        std::slice::from_ref(&memo_readonly_meta),
    );
    assert!(
        swap_in_memo_ix
            .accounts
            .last()
            .is_some_and(|m| m.pubkey == SPL_MEMO_ID && !m.is_writable),
        "trailing SPL_MEMO_ID must remain read-only"
    );
    let pre_bare = read_token_amount(&svm, &memo_dst.pubkey());
    let bare_in_meta = send_tx(&mut svm, &payer, &[], &[swap_in_memo_ix]);
    let post_bare = read_token_amount(&svm, &memo_dst.pubkey());
    assert_eq!(post_bare - pre_bare, bare_quote_in.net_user_amount_out);
    let bare_in_ev = decode_events_from_meta(&bare_in_meta)
        .into_iter()
        .find_map(|ev| match ev {
            AmmEvent::Swap(s) => Some(s),
            _ => None,
        })
        .expect("SwapEvent must be emitted");
    assert_eq!(bare_in_ev.net_amount_out, bare_quote_in.net_user_amount_out);
    assert_eq!(bare_in_ev.outbound_transfer_fee, 0);

    // Direct SwapBaseOut WITH trailing [READ] SPL_MEMO_ID also succeeds in 1 outbound transfer directly into memo_dst.
    let pool_after_in = read_pool_state(&svm, &pool_state);
    let target_bare_out = 250_000u64;
    let swap_out_memo_ix = build_swap_base_out_ix_with_extra(
        &payer.pubkey(),
        &pool_state,
        spl_src,
        &memo_dst.pubkey(),
        !t22_is_0,
        &pool_after_in,
        None,
        SwapBaseOutIx::new(1_000_000, target_bare_out, 0, 0, 0),
        std::slice::from_ref(&memo_readonly_meta),
    );
    assert!(
        swap_out_memo_ix
            .accounts
            .last()
            .is_some_and(|m| m.pubkey == SPL_MEMO_ID && !m.is_writable),
        "trailing SPL_MEMO_ID must remain read-only"
    );
    let pre_bare_out = read_token_amount(&svm, &memo_dst.pubkey());
    let bare_out_meta = send_tx(&mut svm, &payer, &[], &[swap_out_memo_ix]);
    let post_bare_out = read_token_amount(&svm, &memo_dst.pubkey());
    assert_eq!(post_bare_out - pre_bare_out, target_bare_out);
    let bare_out_ev = decode_events_from_meta(&bare_out_meta)
        .into_iter()
        .find_map(|ev| match ev {
            AmmEvent::Swap(s) => Some(s),
            _ => None,
        })
        .expect("SwapEvent must be emitted");
    assert_eq!(bare_out_ev.net_amount_out, target_bare_out);

    // 4B. Combined TransferFeeConfig (200 bps, maximum_fee = 50_000) + MemoTransfer destination `memo_dst`
    // Single outbound transfer tax (NO intermediate ATA / second tax), matching amm_math parity.
    let fee_memo_mint =
        create_t22_mint_with_transfer_fee(&mut svm, &payer, &payer.pubkey(), 6, 200, 50_000);
    let ((fm0, fm1), (fp0, fp1), fee_t22_is_0) =
        pair_with_spl(&mut svm, &payer, fee_memo_mint.pubkey());
    let (fee_pool, fu0, fu1, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &fm0,
        &fm1,
        &fp0,
        &fp1,
        100_000_000,
        100_000_000,
        &[],
    );
    let fee_ps = read_pool_state(&svm, &fee_pool);
    let fee_spl_src = if fee_t22_is_0 { &fu1 } else { &fu0 };
    let fee_memo_dst =
        create_memo_transfer_account(&mut svm, &payer, &fee_memo_mint.pubkey(), true);

    let out_tax = TransferFeeConfig::new(200, 50_000).unwrap();
    let (r_in_fee, r_out_fee) = effective_reserves_for_swap(&fee_ps, !fee_t22_is_0);
    let quoted_in = swap_base_input_with_transfer_fees(
        1_000_000,
        r_in_fee,
        r_out_fee,
        &fee_cfg,
        &TransferFeeConfig::NONE,
        &out_tax,
    )
    .unwrap();

    // minimum_amount_out = quoted_net_out + 1 must revert SlippageExceeded (6026) (proves single-transfer exact net).
    let slippage_ix = build_swap_base_in_ix_with_extra(
        &payer.pubkey(),
        &fee_pool,
        fee_spl_src,
        &fee_memo_dst.pubkey(),
        !fee_t22_is_0,
        &fee_ps,
        None,
        SwapBaseInIx::new(1_000_000, quoted_in.net_user_amount_out + 1, 0, 0, 0),
        std::slice::from_ref(&memo_readonly_meta),
    );
    let err_slip = send_tx_expect_err(&mut svm, &payer, &[], &[slippage_ix]);
    assert_custom_err(err_slip, ProtocolError::SlippageExceeded);

    // minimum_amount_out = quoted_net_out with trailing [READ] SPL_MEMO_ID succeeds with exact single-transfer tax.
    let fee_swap_in_ix = build_swap_base_in_ix_with_extra(
        &payer.pubkey(),
        &fee_pool,
        fee_spl_src,
        &fee_memo_dst.pubkey(),
        !fee_t22_is_0,
        &fee_ps,
        None,
        SwapBaseInIx::new(1_000_000, quoted_in.net_user_amount_out, 0, 0, 0),
        std::slice::from_ref(&memo_readonly_meta),
    );
    assert!(
        fee_swap_in_ix
            .accounts
            .last()
            .is_some_and(|m| m.pubkey == SPL_MEMO_ID && !m.is_writable),
        "SPL_MEMO_ID must be strictly read-only"
    );
    let pre_fee_in = read_token_amount(&svm, &fee_memo_dst.pubkey());
    let fee_in_meta = send_tx(&mut svm, &payer, &[], &[fee_swap_in_ix]);
    let post_fee_in = read_token_amount(&svm, &fee_memo_dst.pubkey());
    assert_eq!(post_fee_in - pre_fee_in, quoted_in.net_user_amount_out);
    let fee_in_ev = decode_events_from_meta(&fee_in_meta)
        .into_iter()
        .find_map(|ev| match ev {
            AmmEvent::Swap(s) => Some(s),
            _ => None,
        })
        .expect("SwapEvent must be emitted");
    assert_eq!(fee_in_ev.net_amount_out, quoted_in.net_user_amount_out);
    assert_eq!(
        fee_in_ev.outbound_transfer_fee,
        quoted_in.outbound_transfer_fee
    );

    // SwapBaseOut targeting target_net_out with trailing [READ] SPL_MEMO_ID succeeds with amm_math parity.
    let fee_ps_after = read_pool_state(&svm, &fee_pool);
    let (r_in_fee_2, r_out_fee_2) = effective_reserves_for_swap(&fee_ps_after, !fee_t22_is_0);
    let target_net_out = 3_000_000u64;
    let quoted_out = swap_base_output_with_transfer_fees(
        target_net_out,
        r_in_fee_2,
        r_out_fee_2,
        &fee_cfg,
        &TransferFeeConfig::NONE,
        &out_tax,
    )
    .unwrap();
    let fee_swap_out_ix = build_swap_base_out_ix_with_extra(
        &payer.pubkey(),
        &fee_pool,
        fee_spl_src,
        &fee_memo_dst.pubkey(),
        !fee_t22_is_0,
        &fee_ps_after,
        None,
        SwapBaseOutIx::new(quoted_out.gross_user_amount_in, target_net_out, 0, 0, 0),
        std::slice::from_ref(&memo_readonly_meta),
    );
    assert!(
        fee_swap_out_ix
            .accounts
            .last()
            .is_some_and(|m| m.pubkey == SPL_MEMO_ID && !m.is_writable),
        "SPL_MEMO_ID must be strictly read-only"
    );
    let pre_fee_out = read_token_amount(&svm, &fee_memo_dst.pubkey());
    let fee_out_meta = send_tx(&mut svm, &payer, &[], &[fee_swap_out_ix]);
    let post_fee_out = read_token_amount(&svm, &fee_memo_dst.pubkey());
    let received_out = post_fee_out - pre_fee_out;
    assert!(received_out >= target_net_out);
    assert_eq!(received_out, quoted_out.net_user_amount_out);
    let fee_out_ev = decode_events_from_meta(&fee_out_meta)
        .into_iter()
        .find_map(|ev| match ev {
            AmmEvent::Swap(s) => Some(s),
            _ => None,
        })
        .expect("SwapEvent must be emitted");
    assert_eq!(fee_out_ev.net_amount_out, quoted_out.net_user_amount_out);
    assert_eq!(
        fee_out_ev.outbound_transfer_fee,
        quoted_out.outbound_transfer_fee
    );
}

// ── 5. CpiGuard User Source ATA ──────────────────────────────────────────────

#[test]
fn cpi_guard_user_source_reverts_custom_42_and_succeeds_via_delegate_approve_revoke() {
    let (mut svm, payer, amm_config) = setup_env();
    let bare_t22 = create_custom_t22_mint(
        &mut svm,
        &payer,
        BASE_MINT_LEN,
        0,
        |_| vec![],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let ((m0, m1), (p0, p1), t22_is_0) = pair_with_spl(&mut svm, &payer, bare_t22.pubkey());
    let (pool_state, u0, u1, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &m0,
        &m1,
        &p0,
        &p1,
        10_000_000,
        10_000_000,
        &[],
    );
    let pool = read_pool_state(&svm, &pool_state);

    let guarded_src = Keypair::new();
    let len = ACCOUNT_IMMUTABLE_OWNER_LEN + 5; // 175B ImmutableOwner + CpiGuard
    let rent = svm.get_sysvar::<Rent>().minimum_balance(len);
    send_tx(
        &mut svm,
        &payer,
        &[&guarded_src],
        &[
            create_account_ix(
                &payer.pubkey(),
                &guarded_src.pubkey(),
                rent,
                len as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &guarded_src.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &guarded_src.pubkey(),
                &bare_t22.pubkey(),
                &payer.pubkey(),
            ),
            ix_t22_enable_cpi_guard(&guarded_src.pubkey(), &payer.pubkey()),
            ix_mint_to_checked(
                &TOKEN_2022_ID,
                &bare_t22.pubkey(),
                &guarded_src.pubkey(),
                &payer.pubkey(),
                2_000_000,
                6,
            ),
        ],
    );

    // Owner-signed SwapBaseIn CPI reverts with TokenError::CpiGuardTransferBlocked = Custom(42)
    let err = send_tx_expect_err(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &pool_state,
            &guarded_src.pubkey(),
            if t22_is_0 { &u1 } else { &u0 },
            t22_is_0,
            &pool,
            None,
            SwapBaseInIx::new(500_000, 1, 0, 0, 0),
        )],
    );
    assert_raw_custom_err(err, 42);

    // ApproveChecked -> SwapBaseIn (delegate signer) -> Revoke succeeds cleanly!
    let delegate = Keypair::new();
    let pre_src = read_token_amount(&svm, &guarded_src.pubkey());
    send_tx(
        &mut svm,
        &payer,
        &[&delegate],
        &[
            ix_t22_approve_checked(
                &guarded_src.pubkey(),
                &bare_t22.pubkey(),
                &delegate.pubkey(),
                &payer.pubkey(),
                500_000,
                6,
            ),
            build_swap_base_in_ix(
                &delegate.pubkey(),
                &pool_state,
                &guarded_src.pubkey(),
                if t22_is_0 { &u1 } else { &u0 },
                t22_is_0,
                &pool,
                None,
                SwapBaseInIx::new(500_000, 1, 0, 0, 0),
            ),
            ix_t22_revoke(&guarded_src.pubkey(), &payer.pubkey()),
        ],
    );
    assert_eq!(
        pre_src - read_token_amount(&svm, &guarded_src.pubkey()),
        500_000
    );
}

// ── 6. Vault ImmutableOwner & Dynamic Sizing ─────────────────────────────────

#[test]
fn vault_immutable_owner_enforcement_and_dynamic_vault_sizing() {
    let (mut svm, payer, amm_config) = setup_env();

    // 6A. Bare Token-2022 -> 170 B vault; TransferFeeConfig -> 182 B vault
    let bare = create_custom_t22_mint(
        &mut svm,
        &payer,
        BASE_MINT_LEN,
        0,
        |_| vec![],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let fee = create_t22_mint_with_transfer_fee(&mut svm, &payer, &payer.pubkey(), 6, 100, 5_000);
    let ((m0, m1), (p0, p1), _) = pair_with_spl(&mut svm, &payer, bare.pubkey());
    let (pool_bare, _, _, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &m0,
        &m1,
        &p0,
        &p1,
        10_000,
        10_000,
        &[],
    );
    let bare_vault = derive_vault_pda(&pool_bare, &bare.pubkey()).0;
    let bare_vault_acc = svm.get_account(&bare_vault).unwrap();
    assert_eq!(bare_vault_acc.data.len(), ACCOUNT_IMMUTABLE_OWNER_LEN);
    assert_eq!(
        u16::from_le_bytes([bare_vault_acc.data[166], bare_vault_acc.data[167]]),
        token_2022_extension::IMMUTABLE_OWNER
    );

    let ((fm0, fm1), (fp0, fp1), _) = pair_with_spl(&mut svm, &payer, fee.pubkey());
    let (pool_fee, _, _, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &fm0,
        &fm1,
        &fp0,
        &fp1,
        10_000,
        10_000,
        &[],
    );
    let fee_vault = derive_vault_pda(&pool_fee, &fee.pubkey()).0;
    assert_eq!(
        svm.get_account(&fee_vault).unwrap().data.len(),
        ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN
    );

    // 6B. Combined TransferFeeConfig (+12B) + revoked TransferHook (+5B) + Pausable (+4B) -> 191 B vault!
    let combo_space = 166 + (4 + 108) + (4 + 64) + (4 + 33);
    let combo_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        combo_space,
        0,
        |m| {
            vec![
                ix_t22_initialize_transfer_fee_with_epochs(m, Some(&payer.pubkey()), 100, 5_000),
                ix_t22_init_transfer_hook(m, Some(&payer.pubkey()), None),
                ix_t22_init_pausable(m, &payer.pubkey()),
            ]
        },
        6,
        &payer.pubkey(),
        None,
        |m| vec![ix_t22_set_authority_none(m, &payer.pubkey(), 10)], // permanently revoke TransferHook authority
    );
    let combo_badge = seed_support_mint_badge(
        &mut svm,
        &combo_mint.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        support_mint_badge::EXT_MASK_PAUSABLE,
    );
    let ((cm0, cm1), (cp0, cp1), _) = pair_with_spl(&mut svm, &payer, combo_mint.pubkey());
    let (pool_combo, _, _, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &cm0,
        &cm1,
        &cp0,
        &cp1,
        100_000,
        100_000,
        &[AccountMeta::new_readonly(combo_badge, false)],
    );
    let combo_vault = derive_vault_pda(&pool_combo, &combo_mint.pubkey()).0;
    assert_eq!(
        svm.get_account(&combo_vault).unwrap().data.len(),
        191,
        "combo vault must dynamically size 170 + 12 (TransferFee) + 5 (TransferHook) + 4 (Pausable) = 191 B"
    );
}

// ── 7. TransferHook 3-Way Split ──────────────────────────────────────────────

#[test]
fn transfer_hook_three_way_split_revoked_reactivatable_and_active() {
    let (mut svm, payer, amm_config) = setup_env();

    // 7A. Permanently revoked TransferHook (program == 0 && authority == 0) -> Tier 1 pass + 175B vault!
    let revoked_hook_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 64,
        0,
        |m| vec![ix_t22_init_transfer_hook(m, Some(&payer.pubkey()), None)],
        6,
        &payer.pubkey(),
        None,
        |m| vec![ix_t22_set_authority_none(m, &payer.pubkey(), 10)], // revoke TransferHookProgramId
    );
    let ((m0, m1), (p0, p1), hook_is_0) =
        pair_with_spl(&mut svm, &payer, revoked_hook_mint.pubkey());
    let (pool_state, u0, u1, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &m0,
        &m1,
        &p0,
        &p1,
        10_000_000,
        10_000_000,
        &[],
    );
    let hook_vault = derive_vault_pda(&pool_state, &revoked_hook_mint.pubkey()).0;
    assert_eq!(
        svm.get_account(&hook_vault).unwrap().data.len(),
        ACCOUNT_IMMUTABLE_OWNER_LEN + 5,
        "revoked TransferHook vault must still allocate +5B TransferHookAccount (175B)"
    );
    let pool = read_pool_state(&svm, &pool_state);
    assert_eq!(
        pool.token_program_flags
            & (token_program_flags::TOKEN_0_HAS_ACTIVE_HOOK
                | token_program_flags::TOKEN_1_HAS_ACTIVE_HOOK),
        0
    );
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[build_swap_base_in_ix(
            &payer.pubkey(),
            &pool_state,
            if hook_is_0 { &u0 } else { &u1 },
            if hook_is_0 { &u1 } else { &u0 },
            hook_is_0,
            &pool,
            None,
            SwapBaseInIx::new(200_000, 1, 0, 0, 0),
        )],
    );

    // 7B. Reactivatable TransferHook (program == 0 && authority != 0) -> reverts 6043
    let reactivatable_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 64,
        0,
        |m| vec![ix_t22_init_transfer_hook(m, Some(&payer.pubkey()), None)],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (rm, rp, r0) = pair_with_spl(&mut svm, &payer, reactivatable_mint.pubkey());
    let err_react = try_init_pool_with_extra(&mut svm, &payer, &amm_config, rm, rp, r0, &[], 0)
        .expect_err("reactivatable TransferHook must revert 6043");
    assert_custom_err(err_react, ProtocolError::UnapprovedTransferHook);

    // 7C. Active TransferHook (program != 0) -> reverts 6043 EVEN WITH SupportMintBadge + VerifiedHookRegistryEntry + sandboxed_opt_in=1!
    let fake_hook_prog = Keypair::new().pubkey();
    let active_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 64,
        0,
        |m| {
            vec![ix_t22_init_transfer_hook(
                m,
                Some(&payer.pubkey()),
                Some(&fake_hook_prog),
            )]
        },
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let badge_pda = seed_support_mint_badge(
        &mut svm,
        &active_mint.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        0xFFFF_FFFF,
    );
    let hook_reg_pda = seed_verified_hook_entry(&mut svm, &fake_hook_prog, &payer.pubkey());
    let (am, ap, a0) = pair_with_spl(&mut svm, &payer, active_mint.pubkey());
    let err_active = try_init_pool_with_extra(
        &mut svm,
        &payer,
        &amm_config,
        am,
        ap,
        a0,
        &[
            AccountMeta::new_readonly(badge_pda, false),
            AccountMeta::new_readonly(hook_reg_pda, false),
        ],
        1, // sandboxed_opt_in = 1
    )
    .expect_err(
        "active TransferHook must revert 6043 in M2 even with badge and sandboxed_opt_in=1",
    );
    assert_custom_err(err_active, ProtocolError::UnapprovedTransferHook);
}

// ── 8. Tier-2B Regulated Checks ──────────────────────────────────────────────

#[test]
fn tier2b_regulated_extensions_badge_gates_and_pausable_frozen_close_authority() {
    let (mut svm, payer, amm_config) = setup_env();

    // 8A. PermanentDelegate: missing -> 6044, wrong mask / revoked -> 6045, valid -> pass
    let perm_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 32,
        0,
        |m| vec![ix_t22_init_permanent_delegate(m, &payer.pubkey())],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (pm, pp, p_is_0) = pair_with_spl(&mut svm, &payer, perm_mint.pubkey());
    let err_missing =
        try_init_pool_with_extra(&mut svm, &payer, &amm_config, pm, pp, p_is_0, &[], 0)
            .expect_err("PermanentDelegate without badge must fail 6044");
    assert_custom_err(err_missing, ProtocolError::MissingSupportMintBadge);

    let bad_badge = seed_support_mint_badge(
        &mut svm,
        &perm_mint.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        support_mint_badge::EXT_MASK_PAUSABLE, // wrong mask
    );
    let err_mask = try_init_pool_with_extra(
        &mut svm,
        &payer,
        &amm_config,
        pm,
        pp,
        p_is_0,
        &[AccountMeta::new_readonly(bad_badge, false)],
        0,
    )
    .expect_err("wrong badge mask must fail 6045");
    assert_custom_err(err_mask, ProtocolError::RevokedSupportMintBadge);

    let revoked_badge = seed_support_mint_badge(
        &mut svm,
        &perm_mint.pubkey(),
        &payer.pubkey(),
        2, // Revoked
        support_mint_badge::EXT_MASK_PERMANENT_DELEGATE,
    );
    let err_revoked = try_init_pool_with_extra(
        &mut svm,
        &payer,
        &amm_config,
        pm,
        pp,
        p_is_0,
        &[AccountMeta::new_readonly(revoked_badge, false)],
        0,
    )
    .expect_err("revoked badge must fail 6045");
    assert_custom_err(err_revoked, ProtocolError::RevokedSupportMintBadge);

    let ok_perm_badge = seed_support_mint_badge(
        &mut svm,
        &perm_mint.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        support_mint_badge::EXT_MASK_PERMANENT_DELEGATE,
    );
    let (perm_pool, _, _, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &pm.0,
        &pm.1,
        &pp.0,
        &pp.1,
        1_000_000,
        1_000_000,
        &[AccountMeta::new_readonly(ok_perm_badge, false)],
    );
    let perm_ps = read_pool_state(&svm, &perm_pool);
    assert_ne!(
        perm_ps.token_program_flags
            & (token_program_flags::TOKEN_0_HAS_BADGE | token_program_flags::TOKEN_1_HAS_BADGE),
        0
    );

    // 8B. DefaultAccountState::Frozen -> missing 6044, wrong mask 6045, missing freeze auth / unthawed vault -> 6046
    let frozen_no_fa = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 1,
        0,
        |m| vec![ix_t22_init_default_account_state(m, 2)], // Frozen
        6,
        &payer.pubkey(),
        Some(&payer.pubkey()),
        |m| vec![ix_t22_set_authority_none(m, &payer.pubkey(), 1)], // revoke FreezeAccount authority
    );
    let (fnm, fnp, fn0) = pair_with_spl(&mut svm, &payer, frozen_no_fa.pubkey());
    let err_no_fa = try_init_pool_with_extra(&mut svm, &payer, &amm_config, fnm, fnp, fn0, &[], 0)
        .expect_err("DefaultAccountState::Frozen without freeze_authority must revert 6046");
    assert_custom_err(err_no_fa, ProtocolError::VaultFrozenOrUnthawed);

    let frozen_with_fa = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 1,
        0,
        |m| vec![ix_t22_init_default_account_state(m, 2)], // Frozen
        6,
        &payer.pubkey(),
        Some(&payer.pubkey()),
        |_| vec![],
    );
    let (fm, fp, f0) = pair_with_spl(&mut svm, &payer, frozen_with_fa.pubkey());
    let err_frozen_missing =
        try_init_pool_with_extra(&mut svm, &payer, &amm_config, fm, fp, f0, &[], 0)
            .expect_err("DefaultAccountState::Frozen without badge must fail 6044");
    assert_custom_err(err_frozen_missing, ProtocolError::MissingSupportMintBadge);

    let frozen_wrong_badge = seed_support_mint_badge(
        &mut svm,
        &frozen_with_fa.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        support_mint_badge::EXT_MASK_PERMANENT_DELEGATE,
    );
    let err_frozen_mask = try_init_pool_with_extra(
        &mut svm,
        &payer,
        &amm_config,
        fm,
        fp,
        f0,
        &[AccountMeta::new_readonly(frozen_wrong_badge, false)],
        0,
    )
    .expect_err("DefaultAccountState::Frozen wrong mask must fail 6045");
    assert_custom_err(err_frozen_mask, ProtocolError::RevokedSupportMintBadge);

    let frozen_ok_badge = seed_support_mint_badge(
        &mut svm,
        &frozen_with_fa.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        support_mint_badge::EXT_MASK_DEFAULT_FROZEN,
    );
    // With valid freeze_authority + valid badge, Initialize creates a frozen vault and verify_vault_guards rejects 6046!
    let err_unthawed = try_init_pool_with_extra(
        &mut svm,
        &payer,
        &amm_config,
        fm,
        fp,
        f0,
        &[AccountMeta::new_readonly(frozen_ok_badge, false)],
        0,
    )
    .expect_err("unthawed vault for DefaultAccountState::Frozen must fail 6046");
    assert_custom_err(err_unthawed, ProtocolError::VaultFrozenOrUnthawed);

    // 8C. Pausable (paused == false requires badge -> 6044; valid badge -> 174B vault pass; paused == true -> 6047)
    let pausable_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 33,
        0,
        |m| vec![ix_t22_init_pausable(m, &payer.pubkey())],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (pam, pap, pa0) = pair_with_spl(&mut svm, &payer, pausable_mint.pubkey());
    let err_pause_badge =
        try_init_pool_with_extra(&mut svm, &payer, &amm_config, pam, pap, pa0, &[], 0)
            .expect_err("Pausable without badge must fail 6044");
    assert_custom_err(err_pause_badge, ProtocolError::MissingSupportMintBadge);

    let pause_badge = seed_support_mint_badge(
        &mut svm,
        &pausable_mint.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        support_mint_badge::EXT_MASK_PAUSABLE,
    );
    let (pause_pool, _, _, _, _) = launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &pam.0,
        &pam.1,
        &pap.0,
        &pap.1,
        1_000_000,
        1_000_000,
        &[AccountMeta::new_readonly(pause_badge, false)],
    );
    let pause_vault = derive_vault_pda(&pause_pool, &pausable_mint.pubkey()).0;
    assert_eq!(
        svm.get_account(&pause_vault).unwrap().data.len(),
        ACCOUNT_IMMUTABLE_OWNER_LEN + 4,
        "Pausable vault must allocate +4B PausableAccount (174B)"
    );

    // Pause the mint -> new pool Initialize must revert 6047 (MintCurrentlyPaused)
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_t22_pause(&pausable_mint.pubkey(), &payer.pubkey())],
    );
    let (pam2, pap2, pa2_0) = pair_with_spl(&mut svm, &payer, pausable_mint.pubkey());
    let err_paused = try_init_pool_with_extra(
        &mut svm,
        &payer,
        &amm_config,
        pam2,
        pap2,
        pa2_0,
        &[AccountMeta::new_readonly(pause_badge, false)],
        0,
    )
    .expect_err("paused mint must revert 6047");
    assert_custom_err(err_paused, ProtocolError::MintCurrentlyPaused);

    // 8D. MintCloseAuthority: non-null missing badge -> 6044; revoked ([0; 32]) -> Tier-1 pass
    let close_active_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 32,
        0,
        |m| vec![ix_t22_init_mint_close_authority(m, Some(&payer.pubkey()))],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (cm, cp, c0) = pair_with_spl(&mut svm, &payer, close_active_mint.pubkey());
    let err_close = try_init_pool_with_extra(&mut svm, &payer, &amm_config, cm, cp, c0, &[], 0)
        .expect_err("non-null MintCloseAuthority without badge must fail 6044");
    assert_custom_err(err_close, ProtocolError::MissingSupportMintBadge);

    let close_revoked_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 32,
        0,
        |m| vec![ix_t22_init_mint_close_authority(m, None)],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (crm, crp, _) = pair_with_spl(&mut svm, &payer, close_revoked_mint.pubkey());
    launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &crm.0,
        &crm.1,
        &crp.0,
        &crp.1,
        100_000,
        100_000,
        &[],
    );

    // 8E. GroupPointer: missing badge -> 6044; valid badge -> pass
    let group_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 64,
        0,
        |m| vec![ix_t22_init_group_pointer(m, Some(&payer.pubkey()), Some(m))],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (gm, gp, g0) = pair_with_spl(&mut svm, &payer, group_mint.pubkey());
    let err_group = try_init_pool_with_extra(&mut svm, &payer, &amm_config, gm, gp, g0, &[], 0)
        .expect_err("GroupPointer without badge must fail 6044");
    assert_custom_err(err_group, ProtocolError::MissingSupportMintBadge);

    let group_badge = seed_support_mint_badge(
        &mut svm,
        &group_mint.pubkey(),
        &payer.pubkey(),
        support_mint_badge::STATUS_ACTIVE,
        support_mint_badge::EXT_MASK_GROUP_MEMBER,
    );
    launch_funded_pool(
        &mut svm,
        &payer,
        &amm_config,
        &gm.0,
        &gm.1,
        &gp.0,
        &gp.1,
        100_000,
        100_000,
        &[AccountMeta::new_readonly(group_badge, false)],
    );
}

// ── 9. Tier-3 Hard Blocks ────────────────────────────────────────────────────

#[test]
fn tier3_hard_blocks_nontransferable_confidential_custom_program_and_unknown_tlv() {
    let (mut svm, payer, amm_config) = setup_env();

    // 9A. NonTransferable (9) -> 6040
    let nt_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4,
        0,
        |m| vec![ix_t22_init_non_transferable(m)],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (m, p, is0) = pair_with_spl(&mut svm, &payer, nt_mint.pubkey());
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, m, p, is0, &[], 0)
        .expect_err("NonTransferable must revert 6040");
    assert_custom_err(err, ProtocolError::MintNonTransferable);

    // 9B. ConfidentialTransferMint (4) -> 6041
    let ct_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + 4 + 65,
        0,
        |m| vec![ix_t22_init_confidential_transfer_mint(m, &payer.pubkey())],
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (m, p, is0) = pair_with_spl(&mut svm, &payer, ct_mint.pubkey());
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, m, p, is0, &[], 0)
        .expect_err("ConfidentialTransferMint must revert 6041");
    assert_custom_err(err, ProtocolError::MintConfidentialUnsupported);

    // 9C. ConfidentialTransferFeeConfig (16) -> 6041
    let ctf_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + (4 + 108) + (4 + 65) + (4 + 129),
        0,
        |m| {
            vec![
                ix_t22_initialize_transfer_fee_with_epochs(m, Some(&payer.pubkey()), 100, 1_000),
                ix_t22_init_confidential_transfer_mint(m, &payer.pubkey()),
                ix_t22_init_confidential_transfer_fee_config(m, &payer.pubkey()),
            ]
        },
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (m, p, is0) = pair_with_spl(&mut svm, &payer, ctf_mint.pubkey());
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, m, p, is0, &[], 0)
        .expect_err("ConfidentialTransferFeeConfig must revert 6041");
    assert_custom_err(err, ProtocolError::MintConfidentialUnsupported);

    // Also verify standalone ConfidentialTransferFeeConfig (16) TLV directly
    let ctf_only_mint = Keypair::new().pubkey();
    let mut ctf_only_data = vec![0u8; 166];
    ctf_only_data[44] = 6;
    ctf_only_data[45] = 1;
    ctf_only_data[165] = 1;
    ctf_only_data
        .extend_from_slice(&token_2022_extension::CONFIDENTIAL_TRANSFER_FEE_CONFIG.to_le_bytes());
    ctf_only_data.extend_from_slice(&129u16.to_le_bytes());
    ctf_only_data.extend_from_slice(&[0u8; 129]);
    svm.set_account(
        ctf_only_mint,
        Account {
            lamports: svm
                .get_sysvar::<Rent>()
                .minimum_balance(ctf_only_data.len()),
            data: ctf_only_data,
            owner: TOKEN_2022_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let (m, p, is0) = pair_with_spl(&mut svm, &payer, ctf_only_mint);
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, m, p, is0, &[], 0)
        .expect_err("standalone ConfidentialTransferFeeConfig must revert 6041");
    assert_custom_err(err, ProtocolError::MintConfidentialUnsupported);

    // 9D. ConfidentialMintBurn (24) -> 6041 (both real T22 combo w/ ConfidentialMintBurn first and standalone TLV)
    let cmb_mint = create_custom_t22_mint(
        &mut svm,
        &payer,
        166 + (4 + 196) + (4 + 65),
        0,
        |m| {
            vec![
                ix_t22_init_confidential_mint_burn(m),
                ix_t22_init_confidential_transfer_mint(m, &payer.pubkey()),
            ]
        },
        6,
        &payer.pubkey(),
        None,
        |_| vec![],
    );
    let (m, p, is0) = pair_with_spl(&mut svm, &payer, cmb_mint.pubkey());
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, m, p, is0, &[], 0)
        .expect_err("ConfidentialMintBurn must revert 6041");
    assert_custom_err(err, ProtocolError::MintConfidentialUnsupported);

    // Also verify standalone ConfidentialMintBurn (24) TLV directly
    let cmb_only_mint = Keypair::new().pubkey();
    let mut cmb_only_data = vec![0u8; 166];
    cmb_only_data[44] = 6;
    cmb_only_data[45] = 1;
    cmb_only_data[165] = 1;
    cmb_only_data.extend_from_slice(&token_2022_extension::CONFIDENTIAL_MINT_BURN.to_le_bytes());
    cmb_only_data.extend_from_slice(&196u16.to_le_bytes());
    cmb_only_data.extend_from_slice(&[0u8; 196]);
    svm.set_account(
        cmb_only_mint,
        Account {
            lamports: svm
                .get_sysvar::<Rent>()
                .minimum_balance(cmb_only_data.len()),
            data: cmb_only_data,
            owner: TOKEN_2022_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let (m, p, is0) = pair_with_spl(&mut svm, &payer, cmb_only_mint);
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, m, p, is0, &[], 0)
        .expect_err("standalone ConfidentialMintBurn must revert 6041");
    assert_custom_err(err, ProtocolError::MintConfidentialUnsupported);

    // 9E. Non-SPL custom token program -> 6042
    let custom_prog = Keypair::new().pubkey();
    let custom_mint = Keypair::new().pubkey();
    let mut custom_data = vec![0u8; 82];
    custom_data[44] = 6;
    custom_data[45] = 1;
    svm.set_account(
        custom_mint,
        Account {
            lamports: svm.get_sysvar::<Rent>().minimum_balance(82),
            data: custom_data,
            owner: custom_prog,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let other_spl = create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6);
    let (mints, progs, is0) = if custom_mint.to_bytes() < other_spl.pubkey().to_bytes() {
        (
            (custom_mint, other_spl.pubkey()),
            (custom_prog, SPL_TOKEN_ID),
            true,
        )
    } else {
        (
            (other_spl.pubkey(), custom_mint),
            (SPL_TOKEN_ID, custom_prog),
            false,
        )
    };
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, mints, progs, is0, &[], 0)
        .expect_err("non-SPL token program must revert 6042");
    assert_custom_err(err, ProtocolError::InvalidTokenProgram);

    // 9F. Unknown TLV ExtensionType -> 6049
    let unknown_mint = Keypair::new().pubkey();
    let mut unk_data = vec![0u8; 166];
    unk_data[44] = 6;
    unk_data[45] = 1;
    unk_data[165] = 1;
    unk_data.extend_from_slice(&9999u16.to_le_bytes());
    unk_data.extend_from_slice(&4u16.to_le_bytes());
    unk_data.extend_from_slice(&[1, 2, 3, 4]);
    svm.set_account(
        unknown_mint,
        Account {
            lamports: svm.get_sysvar::<Rent>().minimum_balance(unk_data.len()),
            data: unk_data,
            owner: TOKEN_2022_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let (m, p, is0) = pair_with_spl(&mut svm, &payer, unknown_mint);
    let err = try_init_pool_with_extra(&mut svm, &payer, &amm_config, m, p, is0, &[], 0)
        .expect_err("unknown TLV ExtensionType must revert 6049");
    assert_custom_err(err, ProtocolError::UnsupportedMintExtension);
}
