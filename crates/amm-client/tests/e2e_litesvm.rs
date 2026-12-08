use amm_abi::{
    ClaimLockedFeeIx, DepositIx, InitializeAmmConfigIx, InitializeIx, LockLpIx, SwapBaseInIx,
    SwapBaseOutIx, UnlockVestedLpIx, UpdatePoolStatusIx, WithdrawIx, ZapInIx, ZapOutIx,
};
use amm_client::generated::accounts::{AmmConfig, PoolState};
use amm_math::{calculate_net_received, effective_reserves, FeeConfig, TransferFeeConfig};
use borsh::BorshDeserialize;
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::{address, Address};
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_system_interface::instruction as system_ix;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction::Transaction;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use amm_client::{
    build_claim_locked_fee_ix, build_deposit_ixs, build_initialize_amm_config_ix,
    build_initialize_pool_ix, build_lock_lp_ix, build_swap_base_in_ixs, build_swap_base_out_ixs,
    build_unlock_vested_lp_ix, build_update_pool_status_ix, build_v0_compute_budget_message,
    build_v1_transaction_message, build_withdraw_ix, build_zap_in_ixs, build_zap_out_ix,
    classify_mint_data, compute_compounded_effective_fee, compute_cu_limit_with_buffer,
    derive_amm_config_pda, derive_associated_token_address, derive_canonical_pool_pda,
    derive_escrow_lp_vault_pda, derive_lp_escrow_pda, derive_lp_mint_pda, derive_pool_vault_pda,
    estimate_loaded_accounts_data_size_limit, interest_bearing_raw_to_ui_amount,
    parse_strict_ascii_base58_address, quote_swap_base_input, quote_swap_base_output,
    scaled_ui_raw_to_ui_amount, sort_mint_addresses_canonical, ClaimLockedFeeParams, DepositParams,
    InitializeAmmConfigParams, InitializePoolParams, InterestBearingInfo, LockLpParams,
    ScaledUiAmountInfo, SwapBaseInParams, SwapBaseOutParams, TokenAccountStateInput,
    TokenCompatibilityTier, UnlockVestedLpParams, WithdrawParams, ZapInParams, ZapOutParams,
    COMPUTE_BUDGET_PROGRAM_ID, LP_ESCROW_ID, SOLANA_TX_V0_MAX_ACCOUNTS, SOLANA_TX_V0_MAX_BYTES,
    SOLANA_TX_V1_MAX_ACCOUNTS, SOLANA_TX_V1_MAX_BYTES, SPL_MEMO_PROGRAM_ID,
    SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, UNIVERSAL_AMM_ID,
};

const BPF_LOADER_UPGRADEABLE_ID: Address = address!("BPFLoaderUpgradeab1e11111111111111111111111");
const BASE_MINT_LEN: usize = 82;
const BASE_ACCOUNT_LEN: usize = 165;
const MINT_WITH_TRANSFER_FEE_LEN: usize = 278;
const ACCOUNT_IMMUTABLE_OWNER_LEN: usize = 170;
const ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN: usize = 182;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/amm-client must reside two directories below workspace root")
        .to_path_buf()
}

fn ensure_sbf_binary(program_dir: &str, so_name: &str) -> PathBuf {
    let root = workspace_root();
    let deploy_dir = env::var("SBF_OUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("target").join("deploy"));
    let so_path = deploy_dir.join(so_name);
    if so_path.exists() {
        return so_path;
    }
    let mut cmd = Command::new(if cfg!(windows) {
        "cargo-build-sbf.exe"
    } else {
        "cargo-build-sbf"
    });
    cmd.current_dir(&root)
        .arg("--manifest-path")
        .arg(root.join("programs").join(program_dir).join("Cargo.toml"))
        .arg("--sbf-out-dir")
        .arg(&deploy_dir);
    if env::var_os("HOME").is_none() {
        if let Some(profile) = env::var_os("USERPROFILE") {
            cmd.env("HOME", profile);
        }
    }
    let status = cmd.status().expect("spawn cargo-build-sbf");
    assert!(status.success(), "cargo-build-sbf failed for {program_dir}");
    so_path
}

fn setup_svm() -> LiteSVM {
    let mut svm = LiteSVM::new();
    let amm_bytes = fs::read(ensure_sbf_binary("universal-amm", "universal_amm.so")).unwrap();
    let escrow_bytes = fs::read(ensure_sbf_binary("lp-escrow", "lp_escrow.so")).unwrap();
    svm.add_program(UNIVERSAL_AMM_ID, &amm_bytes).unwrap();
    svm.add_program(LP_ESCROW_ID, &escrow_bytes).unwrap();
    svm
}

fn send_legacy(svm: &mut LiteSVM, payer: &Keypair, signers: &[&Keypair], ixs: &[Instruction]) {
    let mut all = vec![payer];
    for s in signers {
        if s.pubkey() != payer.pubkey() {
            all.push(*s);
        }
    }
    svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(
        ixs,
        Some(&payer.pubkey()),
        &all,
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .unwrap_or_else(|e| panic!("transaction failed: {e:?}"));
}

fn send_v0(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: &[Instruction],
    loaded_lengths: &[usize],
) {
    svm.expire_blockhash();
    let loaded_limit = estimate_loaded_accounts_data_size_limit(loaded_lengths, 64 * 1024);
    let built = build_v0_compute_budget_message(
        &payer.pubkey(),
        svm.latest_blockhash(),
        ixs,
        &[],
        350_000,
        loaded_limit,
        Some(1_000),
    )
    .expect("v0 message builds within bounds");
    assert!(built.serialized_byte_size <= SOLANA_TX_V0_MAX_BYTES);
    assert!(built.unique_account_count <= SOLANA_TX_V0_MAX_ACCOUNTS);
    assert_eq!(built.compute_unit_limit, 385_000);

    let mut all = vec![payer];
    for s in signers {
        if s.pubkey() != payer.pubkey() {
            all.push(*s);
        }
    }
    let tx = VersionedTransaction::try_new(built.message, &all).expect("sign v0 transaction");
    svm.send_transaction(tx)
        .unwrap_or_else(|e| panic!("v0 transaction failed: {e:?}"));
}

fn ix_init_mint2(
    token_program: &Address,
    mint: &Address,
    decimals: u8,
    authority: &Address,
) -> Instruction {
    let mut data = vec![20, decimals];
    data.extend_from_slice(authority.as_ref());
    data.push(0); // no freeze authority
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_init_transfer_fee_config(
    mint: &Address,
    auth: &Address,
    bps: u16,
    max_fee: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(78);
    data.extend_from_slice(&[26, 0, 1]);
    data.extend_from_slice(auth.as_ref());
    data.push(1);
    data.extend_from_slice(auth.as_ref());
    data.extend_from_slice(&bps.to_le_bytes());
    data.extend_from_slice(&max_fee.to_le_bytes());
    Instruction {
        program_id: SPL_TOKEN_2022_PROGRAM_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_init_imm_owner(account: &Address) -> Instruction {
    Instruction {
        program_id: SPL_TOKEN_2022_PROGRAM_ID,
        accounts: vec![AccountMeta::new(*account, false)],
        data: vec![22],
    }
}

fn ix_init_account3(
    token_program: &Address,
    account: &Address,
    mint: &Address,
    owner: &Address,
) -> Instruction {
    let mut data = Vec::with_capacity(33);
    data.push(18);
    data.extend_from_slice(owner.as_ref());
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*mint, false),
        ],
        data,
    }
}

fn ix_mint_to(
    token_program: &Address,
    mint: &Address,
    dst: &Address,
    auth: &Address,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(14);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new(*dst, false),
            AccountMeta::new_readonly(*auth, true),
        ],
        data,
    }
}

fn create_t22_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    owner: &Keypair,
    with_transfer_fee: bool,
    enable_memo: bool,
    enable_cpi_guard: bool,
) -> Keypair {
    let acc = Keypair::new();
    let mut len = if with_transfer_fee {
        ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN
    } else {
        ACCOUNT_IMMUTABLE_OWNER_LEN
    };
    if enable_memo {
        len += 5;
    }
    if enable_cpi_guard {
        len += 5;
    }
    let rent = svm.get_sysvar::<Rent>().minimum_balance(len);
    let mut ixs = vec![
        system_ix::create_account(
            &payer.pubkey(),
            &acc.pubkey(),
            rent,
            len as u64,
            &SPL_TOKEN_2022_PROGRAM_ID,
        ),
        ix_init_imm_owner(&acc.pubkey()),
        ix_init_account3(
            &SPL_TOKEN_2022_PROGRAM_ID,
            &acc.pubkey(),
            mint,
            &owner.pubkey(),
        ),
    ];
    let mut signers = vec![&acc];
    if enable_memo {
        signers.push(owner);
        ixs.push(Instruction {
            program_id: SPL_TOKEN_2022_PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(acc.pubkey(), false),
                AccountMeta::new_readonly(owner.pubkey(), true),
            ],
            data: vec![30, 0], // MemoTransfer::Enable
        });
    }
    if enable_cpi_guard {
        if !enable_memo {
            signers.push(owner);
        }
        ixs.push(Instruction {
            program_id: SPL_TOKEN_2022_PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(acc.pubkey(), false),
                AccountMeta::new_readonly(owner.pubkey(), true),
            ],
            data: vec![34, 0], // CpiGuard::Enable
        });
    }
    send_legacy(svm, payer, &signers, &ixs);
    acc
}

fn create_spl_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    owner: &Address,
) -> Keypair {
    let acc = Keypair::new();
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_ACCOUNT_LEN);
    send_legacy(
        svm,
        payer,
        &[&acc],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &acc.pubkey(),
                rent,
                BASE_ACCOUNT_LEN as u64,
                &SPL_TOKEN_PROGRAM_ID,
            ),
            ix_init_account3(&SPL_TOKEN_PROGRAM_ID, &acc.pubkey(), mint, owner),
        ],
    );
    acc
}

fn token_amount(svm: &LiteSVM, addr: &Address) -> u64 {
    let data = &svm.get_account(addr).unwrap().data;
    u64::from_le_bytes(data[64..72].try_into().unwrap())
}

#[test]
fn end_to_end_litesvm_lifecycle_via_amm_client_and_v0_v1_builders() {
    let mut svm = setup_svm();
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = 1_700_000_000;
    svm.set_sysvar::<Clock>(&clock);

    let payer = Keypair::new();
    let ops = Keypair::new();
    let user = Keypair::new();
    let delegate = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100 * LAMPORTS_PER_SOL)
        .unwrap();
    svm.airdrop(&ops.pubkey(), 20 * LAMPORTS_PER_SOL).unwrap();
    svm.airdrop(&user.pubkey(), 20 * LAMPORTS_PER_SOL).unwrap();
    svm.airdrop(&delegate.pubkey(), 5 * LAMPORTS_PER_SOL)
        .unwrap();

    // Seed ProgramData PDA for universal-amm with `ops` upgrade authority
    let (program_data_pda, _) =
        Address::find_program_address(&[UNIVERSAL_AMM_ID.as_ref()], &BPF_LOADER_UPGRADEABLE_ID);
    let mut pd_data = vec![0u8; 45];
    pd_data[0..4].copy_from_slice(&3u32.to_le_bytes());
    pd_data[12] = 1;
    pd_data[13..45].copy_from_slice(ops.pubkey().as_ref());
    let pd_rent = svm.get_sysvar::<Rent>().minimum_balance(pd_data.len());
    svm.set_account(
        program_data_pda,
        Account {
            lamports: pd_rent,
            data: pd_data,
            owner: BPF_LOADER_UPGRADEABLE_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    // Create two mints: one legacy SPL Token mint, one Token-2022 TransferFeeConfig (100 bps) mint
    let mint_a = Keypair::new();
    let rent_a = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    send_legacy(
        &mut svm,
        &payer,
        &[&mint_a],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &mint_a.pubkey(),
                rent_a,
                BASE_MINT_LEN as u64,
                &SPL_TOKEN_PROGRAM_ID,
            ),
            ix_init_mint2(&SPL_TOKEN_PROGRAM_ID, &mint_a.pubkey(), 6, &payer.pubkey()),
        ],
    );

    let mint_b = Keypair::new();
    let rent_b = svm
        .get_sysvar::<Rent>()
        .minimum_balance(MINT_WITH_TRANSFER_FEE_LEN);
    send_legacy(
        &mut svm,
        &payer,
        &[&mint_b],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &mint_b.pubkey(),
                rent_b,
                MINT_WITH_TRANSFER_FEE_LEN as u64,
                &SPL_TOKEN_2022_PROGRAM_ID,
            ),
            ix_init_transfer_fee_config(&mint_b.pubkey(), &payer.pubkey(), 100, 1_000_000_000),
            ix_init_mint2(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint_b.pubkey(),
                6,
                &payer.pubkey(),
            ),
        ],
    );

    // Pre-flight classifier on real on-chain accounts
    let cls_a = classify_mint_data(
        &svm.get_account(&mint_a.pubkey()).unwrap().data,
        &SPL_TOKEN_PROGRAM_ID,
        0,
    );
    let cls_b = classify_mint_data(
        &svm.get_account(&mint_b.pubkey()).unwrap().data,
        &SPL_TOKEN_2022_PROGRAM_ID,
        0,
    );
    assert_eq!(
        cls_a.tier,
        TokenCompatibilityTier::Tier1PermissionlessNative
    );
    assert_eq!(
        cls_b.tier,
        TokenCompatibilityTier::Tier1PermissionlessNative
    );
    assert!(cls_b.has_transfer_fee);
    assert_eq!(cls_b.transfer_fee_config.transfer_fee_basis_points, 100);

    // Canonical mint sort
    let ord = sort_mint_addresses_canonical(mint_a.pubkey(), mint_b.pubkey()).unwrap();
    let (token0_mint, token1_mint) = (ord.token0_mint, ord.token1_mint);
    let (token0_prog, token1_prog, t0_has_fee, t1_has_fee) = if ord.swapped {
        (SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, true, false)
    } else {
        (SPL_TOKEN_PROGRAM_ID, SPL_TOKEN_2022_PROGRAM_ID, false, true)
    };

    // 1. InitializeAmmConfig via v0 builder
    let (amm_config, _) = derive_amm_config_pda(0, &UNIVERSAL_AMM_ID);
    let init_cfg_ix = build_initialize_amm_config_ix(&InitializeAmmConfigParams {
        authority: ops.pubkey(),
        amm_config,
        protocol_fee_recipient: ops.pubkey(),
        fund_fee_recipient: ops.pubkey(),
        emergency_pause_authority: ops.pubkey(),
        governance_proof: program_data_pda,
        ops_authority: ops.pubkey(),
        disable_create_pool: 0,
        index: 0,
        trade_fee_rate: 2_500,
        protocol_fee_rate: 120_000,
        fund_fee_rate: 40_000,
        default_creator_fee_rate: 5_000,
        referral_carveout_rate: 0,
        curve_support_mask: 1,
        create_pool_fee_lamports: 0,
        program_id: None,
    });
    send_v0(&mut svm, &ops, &[], &[init_cfg_ix], &[45, 256]);
    let cfg_bytes = svm.get_account(&amm_config).unwrap().data;
    let decoded_cfg = AmmConfig::deserialize(&mut &cfg_bytes[..]).unwrap();
    assert_eq!(decoded_cfg.trade_fee_rate, 2_500);

    // Creator token accounts & pool init
    let creator_t0 = if t0_has_fee {
        create_t22_account(&mut svm, &payer, &token0_mint, &payer, true, false, false).pubkey()
    } else {
        create_spl_account(&mut svm, &payer, &token0_mint, &payer.pubkey()).pubkey()
    };
    let creator_t1 = if t1_has_fee {
        create_t22_account(&mut svm, &payer, &token1_mint, &payer, true, false, false).pubkey()
    } else {
        create_spl_account(&mut svm, &payer, &token1_mint, &payer.pubkey()).pubkey()
    };
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &token0_prog,
                &token0_mint,
                &creator_t0,
                &payer.pubkey(),
                100_000_000,
                6,
            ),
            ix_mint_to(
                &token1_prog,
                &token1_mint,
                &creator_t1,
                &payer.pubkey(),
                100_000_000,
                6,
            ),
        ],
    );

    let (pool_state, _) = derive_canonical_pool_pda(
        0,
        &amm_config,
        &token0_mint,
        &token1_mint,
        0,
        &UNIVERSAL_AMM_ID,
    )
    .unwrap();
    let (lp_mint, _) = derive_lp_mint_pda(&pool_state, &UNIVERSAL_AMM_ID);
    let (token0_vault, _) = derive_pool_vault_pda(&pool_state, &token0_mint, &UNIVERSAL_AMM_ID);
    let (token1_vault, _) = derive_pool_vault_pda(&pool_state, &token1_mint, &UNIVERSAL_AMM_ID);
    let (creator_lp_ata, _) =
        derive_associated_token_address(&payer.pubkey(), &lp_mint, &SPL_TOKEN_PROGRAM_ID);

    // 2. Initialize pool
    let init_pool_ix = build_initialize_pool_ix(&InitializePoolParams {
        creator: payer.pubkey(),
        amm_config,
        pool_state,
        pool_state_is_signer: false,
        token0_mint,
        token1_mint,
        creator_token0: creator_t0,
        creator_token1: creator_t1,
        creator_lp_ata,
        creator_lp_ata_is_signer: false,
        token0_program: token0_prog,
        token1_program: token1_prog,
        curve_type: 0,
        addressing_mode: 0,
        fee_collection_mode: 0,
        enable_twap: false,
        sandboxed_hook_opt_in: false,
        pool_nonce: 0,
        creator_fee_rate: 0,
        init_amount0: 10_000_000,
        init_amount1: 10_000_000,
        open_time: 1_700_000_000,
        include_associated_token_program: true,
        badge_or_registry_accounts: vec![],
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        program_id: None,
    });
    send_v0(&mut svm, &payer, &[], &[init_pool_ix], &[512, 182, 182]);

    let pool_before =
        PoolState::deserialize(&mut &svm.get_account(&pool_state).unwrap().data[..]).unwrap();
    assert_eq!(pool_before.token0_mint, token0_mint);

    // Activate pool if needed (initial pool opens immediately at 1_700_000_000)
    let _ = build_update_pool_status_ix(ops.pubkey(), amm_config, pool_state, 0, None);

    // 3. Deposit via amm_client
    let pre_lp = token_amount(&svm, &creator_lp_ata);
    let dep_ixs = build_deposit_ixs(&DepositParams {
        depositor: payer.pubkey(),
        pool_state,
        lp_mint,
        user_token0: creator_t0,
        user_token1: creator_t1,
        user_lp_token: creator_lp_ata,
        token0_vault,
        token1_vault,
        token0_mint,
        token1_mint,
        token0_program: token0_prog,
        token1_program: token1_prog,
        mint0_decimals: 6,
        mint1_decimals: 6,
        lp_token_amount: 1_000_000,
        maximum_token0_amount: 2_000_000,
        maximum_token1_amount: 2_000_000,
        pool_open_time: None,
        current_unix_timestamp: None,
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: None,
        user_token1_state: None,
        cpi_guard_delegate: None,
        program_id: None,
    })
    .unwrap();
    send_v0(&mut svm, &payer, &[], &dep_ixs, &[512, 182, 182]);
    assert!(token_amount(&svm, &creator_lp_ata) > pre_lp);

    // 4. SwapBaseIn with CpiGuard source (if T22) + MemoTransfer destination (T22)!
    // Put T22 as output when testing MemoTransfer, and T22 as input when testing CpiGuard!
    let t22_mint = mint_b.pubkey();
    let spl_mint = mint_a.pubkey();
    let (t22_vault, spl_vault) = if ord.swapped {
        (token0_vault, token1_vault)
    } else {
        (token1_vault, token0_vault)
    };

    // User SPL input + User T22 MemoTransfer output
    let user_spl_acc = create_spl_account(&mut svm, &payer, &spl_mint, &user.pubkey()).pubkey();
    let user_t22_memo_kp =
        create_t22_account(&mut svm, &payer, &t22_mint, &user, true, true, false);
    let user_t22_cpi_guard_kp =
        create_t22_account(&mut svm, &payer, &t22_mint, &user, true, false, true);
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &SPL_TOKEN_PROGRAM_ID,
                &spl_mint,
                &user_spl_acc,
                &payer.pubkey(),
                10_000_000,
                6,
            ),
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &t22_mint,
                &user_t22_cpi_guard_kp.pubkey(),
                &payer.pubkey(),
                10_000_000,
                6,
            ),
        ],
    );

    let ps_now =
        PoolState::deserialize(&mut &svm.get_account(&pool_state).unwrap().data[..]).unwrap();
    let (r0, r1) = (
        effective_reserves(
            ps_now.vault0_amount,
            ps_now.protocol_fees_token0,
            ps_now.fund_fees_token0,
            ps_now.creator_fees_token0,
        )
        .unwrap(),
        effective_reserves(
            ps_now.vault1_amount,
            ps_now.protocol_fees_token1,
            ps_now.fund_fees_token1,
            ps_now.creator_fees_token1,
        )
        .unwrap(),
    );
    let (r_spl, r_t22) = if ord.swapped { (r1, r0) } else { (r0, r1) };
    let fee_cfg = FeeConfig::with_protocol_split(
        ps_now.trade_fee_rate as u64,
        ps_now.protocol_fee_rate as u64,
        ps_now.fund_fee_rate as u64,
        ps_now.creator_fee_rate as u64,
    )
    .unwrap();
    let t22_tax = TransferFeeConfig::new(100, 1_000_000_000).unwrap();
    let quote_in = quote_swap_base_input(
        500_000,
        r_spl,
        r_t22,
        fee_cfg,
        TransferFeeConfig::default(),
        t22_tax,
    )
    .unwrap();

    let memo_acc_bytes = svm.get_account(&user_t22_memo_kp.pubkey()).unwrap().data;
    let swap_memo_ixs = build_swap_base_in_ixs(&SwapBaseInParams {
        payer: user.pubkey(),
        pool_state,
        user_input_token: user_spl_acc,
        user_output_token: user_t22_memo_kp.pubkey(),
        input_vault: spl_vault,
        output_vault: t22_vault,
        input_token_program: SPL_TOKEN_PROGRAM_ID,
        output_token_program: SPL_TOKEN_2022_PROGRAM_ID,
        input_token_mint: spl_mint,
        output_token_mint: t22_mint,
        input_token_decimals: 6,
        amount_in: 500_000,
        minimum_amount_out: quote_in.net_user_amount_out,
        referral_token_account: None,
        hook_in_extra_accounts: vec![],
        hook_out_extra_accounts: vec![],
        user_input_token_state: None,
        user_output_token_state: Some(TokenAccountStateInput {
            data: &memo_acc_bytes,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        referral_token_account_state: None,
        cpi_guard_delegate: None,
        program_id: None,
    })
    .unwrap();
    // Verify mandatory MemoTransfer: trailing readonly SPL_MEMO_PROGRAM_ID, ZERO standalone spl_memo ix!
    assert_eq!(swap_memo_ixs.len(), 1);
    assert_eq!(
        swap_memo_ixs[0].accounts.last().unwrap(),
        &AccountMeta::new_readonly(SPL_MEMO_PROGRAM_ID, false)
    );
    send_v0(&mut svm, &user, &[], &swap_memo_ixs, &[512, 187]);
    let actual_out = token_amount(&svm, &user_t22_memo_kp.pubkey());
    assert_eq!(
        actual_out, quote_in.net_user_amount_out,
        "exact 1-unit quote parity with T22 fee & MemoTransfer"
    );

    // 5. SwapBaseOut using CpiGuard-protected T22 source -> ApproveChecked + SwapBaseOut + Revoke!
    let cpi_acc_bytes = svm
        .get_account(&user_t22_cpi_guard_kp.pubkey())
        .unwrap()
        .data;
    let pre_spl_bal = token_amount(&svm, &user_spl_acc);
    let swap_out_ixs = build_swap_base_out_ixs(&SwapBaseOutParams {
        payer: user.pubkey(),
        pool_state,
        user_input_token: user_t22_cpi_guard_kp.pubkey(),
        user_output_token: user_spl_acc,
        input_vault: t22_vault,
        output_vault: spl_vault,
        input_token_program: SPL_TOKEN_2022_PROGRAM_ID,
        output_token_program: SPL_TOKEN_PROGRAM_ID,
        input_token_mint: t22_mint,
        output_token_mint: spl_mint,
        input_token_decimals: 6,
        maximum_amount_in: 1_000_000,
        amount_out: 200_000,
        referral_token_account: None,
        hook_in_extra_accounts: vec![],
        hook_out_extra_accounts: vec![],
        user_input_token_state: Some(TokenAccountStateInput {
            data: &cpi_acc_bytes,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        user_output_token_state: None,
        referral_token_account_state: None,
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap();
    assert_eq!(
        swap_out_ixs.len(),
        3,
        "CpiGuard emits ApproveChecked -> SwapBaseOut -> Revoke"
    );
    send_v0(&mut svm, &user, &[&delegate], &swap_out_ixs, &[512, 187]);
    assert_eq!(token_amount(&svm, &user_spl_acc), pre_spl_bal + 200_000);

    // 6. ZapIn & ZapOut (including MemoTransfer destination on ZapOut!)
    let user_lp = create_spl_account(&mut svm, &payer, &lp_mint, &user.pubkey()).pubkey();
    let zap_in_ixs = build_zap_in_ixs(&ZapInParams {
        user: user.pubkey(),
        pool_state,
        lp_mint,
        user_token: user_spl_acc,
        user_lp_token: user_lp,
        token0_vault,
        token1_vault,
        token_mint: spl_mint,
        token_program: SPL_TOKEN_PROGRAM_ID,
        token_decimals: 6,
        input_side: if ord.swapped { 1 } else { 0 },
        amount_in: 400_000,
        minimum_lp_out: 1,
        user_token_state: None,
        cpi_guard_delegate: None,
        program_id: None,
    })
    .unwrap();
    send_v0(&mut svm, &user, &[], &zap_in_ixs, &[512, 182]);
    let zapped_lp = token_amount(&svm, &user_lp);
    assert!(zapped_lp > 0);

    let pre_memo_t22 = token_amount(&svm, &user_t22_memo_kp.pubkey());
    let zap_out_ix = build_zap_out_ix(&ZapOutParams {
        user: user.pubkey(),
        pool_state,
        lp_mint,
        user_token: user_t22_memo_kp.pubkey(),
        user_lp_token: user_lp,
        token0_vault,
        token1_vault,
        token_mint: t22_mint,
        token_program: SPL_TOKEN_2022_PROGRAM_ID,
        output_side: if ord.swapped { 0 } else { 1 },
        lp_token_amount: zapped_lp / 2,
        minimum_amount_out: 1,
        user_token_state: Some(TokenAccountStateInput {
            data: &memo_acc_bytes,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        program_id: None,
    })
    .unwrap();
    send_v0(&mut svm, &user, &[], &[zap_out_ix], &[512, 187]);
    assert!(token_amount(&svm, &user_t22_memo_kp.pubkey()) > pre_memo_t22);

    // 7. LockLp & ClaimLockedFee (with MemoTransfer!) -> Withdraw (with MemoTransfer!)
    let fee_key_mint = Keypair::new();
    let (lp_escrow, _) = derive_lp_escrow_pda(&pool_state, &fee_key_mint.pubkey(), &LP_ESCROW_ID);
    let (escrow_lp_vault, _) = derive_escrow_lp_vault_pda(&lp_escrow, &LP_ESCROW_ID);
    let fk_mint_rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    send_legacy(
        &mut svm,
        &payer,
        &[&fee_key_mint],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &fee_key_mint.pubkey(),
                fk_mint_rent,
                BASE_MINT_LEN as u64,
                &SPL_TOKEN_PROGRAM_ID,
            ),
            ix_init_mint2(&SPL_TOKEN_PROGRAM_ID, &fee_key_mint.pubkey(), 0, &lp_escrow),
        ],
    );
    let fee_key_ata =
        create_spl_account(&mut svm, &payer, &fee_key_mint.pubkey(), &payer.pubkey()).pubkey();
    let lock_amt = token_amount(&svm, &creator_lp_ata) / 4;

    let lock_ix = build_lock_lp_ix(&LockLpParams {
        locker: payer.pubkey(),
        pool_state,
        fee_key_mint: fee_key_mint.pubkey(),
        fee_key_token_account: fee_key_ata,
        user_lp_token: creator_lp_ata,
        lp_mint,
        nft_token_program: None,
        lock_mode: 0, // Permanent
        lp_amount: lock_amt,
        cliff_timestamp: 0,
        end_timestamp: 0,
        vesting_beneficiary: Address::default(),
        clmm_position: None,
        escrow_program_id: None,
    });
    send_v0(&mut svm, &payer, &[&fee_key_mint], &[lock_ix], &[512, 256]);
    assert_eq!(token_amount(&svm, &fee_key_ata), 1);

    // Generate substantial bidirectional swap fees for ClaimLockedFee
    let swap_fee_ixs = build_swap_base_in_ixs(&SwapBaseInParams {
        payer: user.pubkey(),
        pool_state,
        user_input_token: user_spl_acc,
        user_output_token: user_t22_memo_kp.pubkey(),
        input_vault: spl_vault,
        output_vault: t22_vault,
        input_token_program: SPL_TOKEN_PROGRAM_ID,
        output_token_program: SPL_TOKEN_2022_PROGRAM_ID,
        input_token_mint: spl_mint,
        output_token_mint: t22_mint,
        input_token_decimals: 6,
        amount_in: 5_000_000,
        minimum_amount_out: 1,
        referral_token_account: None,
        hook_in_extra_accounts: vec![],
        hook_out_extra_accounts: vec![],
        user_input_token_state: None,
        user_output_token_state: Some(TokenAccountStateInput {
            data: &memo_acc_bytes,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        referral_token_account_state: None,
        cpi_guard_delegate: None,
        program_id: None,
    })
    .unwrap();
    send_v0(&mut svm, &user, &[], &swap_fee_ixs, &[512, 187]);

    let swap_back_ixs = build_swap_base_in_ixs(&SwapBaseInParams {
        payer: user.pubkey(),
        pool_state,
        user_input_token: user_t22_cpi_guard_kp.pubkey(),
        user_output_token: user_spl_acc,
        input_vault: t22_vault,
        output_vault: spl_vault,
        input_token_program: SPL_TOKEN_2022_PROGRAM_ID,
        output_token_program: SPL_TOKEN_PROGRAM_ID,
        input_token_mint: t22_mint,
        output_token_mint: spl_mint,
        input_token_decimals: 6,
        amount_in: 5_000_000,
        minimum_amount_out: 1,
        referral_token_account: None,
        hook_in_extra_accounts: vec![],
        hook_out_extra_accounts: vec![],
        user_input_token_state: Some(TokenAccountStateInput {
            data: &cpi_acc_bytes,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        user_output_token_state: None,
        referral_token_account_state: None,
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap();
    send_v0(&mut svm, &user, &[&delegate], &swap_back_ixs, &[512, 187]);

    // ClaimLockedFee paying T22 yield into payer's MemoTransfer account
    let payer_memo_kp = create_t22_account(&mut svm, &payer, &t22_mint, &payer, true, true, false);
    let payer_memo_bytes = svm.get_account(&payer_memo_kp.pubkey()).unwrap().data;
    let (rec0, rec1, st0, st1) = if ord.swapped {
        (
            payer_memo_kp.pubkey(),
            creator_t1,
            Some(TokenAccountStateInput {
                data: &payer_memo_bytes,
                owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
            }),
            None,
        )
    } else {
        (
            creator_t0,
            payer_memo_kp.pubkey(),
            None,
            Some(TokenAccountStateInput {
                data: &payer_memo_bytes,
                owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
            }),
        )
    };
    let claim_ix = build_claim_locked_fee_ix(&ClaimLockedFeeParams {
        fee_key_holder: payer.pubkey(),
        fee_key_token_account: fee_key_ata,
        pool_state,
        lp_escrow,
        escrow_lp_vault,
        lp_mint,
        recipient_token0: rec0,
        recipient_token1: rec1,
        token0_vault,
        token1_vault,
        token0_mint,
        token1_mint,
        token0_program: token0_prog,
        token1_program: token1_prog,
        max_lp_fee_shares: u64::MAX,
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        recipient_token0_state: st0,
        recipient_token1_state: st1,
        universal_amm_program_id: None,
        escrow_program_id: None,
    })
    .unwrap();
    send_v0(&mut svm, &payer, &[], &[claim_ix], &[512, 256, 187]);
    assert!(token_amount(&svm, &payer_memo_kp.pubkey()) > 0);

    // Withdraw remaining unlocked LP into MemoTransfer T22 destination
    let pre_wdr_memo = token_amount(&svm, &payer_memo_kp.pubkey());
    let wdr_ix = build_withdraw_ix(&WithdrawParams {
        withdrawer: payer.pubkey(),
        pool_state,
        lp_mint,
        user_token0: rec0,
        user_token1: rec1,
        user_lp_token: creator_lp_ata,
        token0_vault,
        token1_vault,
        token0_mint,
        token1_mint,
        token0_program: token0_prog,
        token1_program: token1_prog,
        lp_token_amount: 500_000,
        minimum_token0_amount: 1,
        minimum_token1_amount: 1,
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: st0,
        user_token1_state: st1,
        program_id: None,
    })
    .unwrap();
    send_v0(&mut svm, &payer, &[], &[wdr_ix], &[512, 187]);
    assert!(token_amount(&svm, &payer_memo_kp.pubkey()) > pre_wdr_memo);
}

#[test]
fn abi_wire_parity_v1_builder_and_firewall_edge_cases() {
    let dummy_key = Keypair::new().pubkey();
    let cfg_ix = build_initialize_amm_config_ix(&InitializeAmmConfigParams {
        authority: dummy_key,
        amm_config: dummy_key,
        protocol_fee_recipient: dummy_key,
        fund_fee_recipient: dummy_key,
        emergency_pause_authority: dummy_key,
        governance_proof: dummy_key,
        ops_authority: dummy_key,
        disable_create_pool: 0,
        index: 1,
        trade_fee_rate: 2500,
        protocol_fee_rate: 120_000,
        fund_fee_rate: 40_000,
        default_creator_fee_rate: 0,
        referral_carveout_rate: 0,
        curve_support_mask: 1,
        create_pool_fee_lamports: 0,
        program_id: None,
    });
    assert_eq!(
        cfg_ix.data,
        InitializeAmmConfigIx::new(1, 0, 2500, 120_000, 40_000, 0, 0, 1, 0).encode()
    );

    let init_ix = build_initialize_pool_ix(&InitializePoolParams {
        creator: dummy_key,
        amm_config: dummy_key,
        pool_state: dummy_key,
        pool_state_is_signer: false,
        token0_mint: dummy_key,
        token1_mint: dummy_key,
        creator_token0: dummy_key,
        creator_token1: dummy_key,
        creator_lp_ata: dummy_key,
        creator_lp_ata_is_signer: false,
        token0_program: SPL_TOKEN_PROGRAM_ID,
        token1_program: SPL_TOKEN_PROGRAM_ID,
        curve_type: 0,
        addressing_mode: 0,
        fee_collection_mode: 0,
        enable_twap: true,
        sandboxed_hook_opt_in: false,
        pool_nonce: 3,
        creator_fee_rate: 500,
        init_amount0: 1000,
        init_amount1: 2000,
        open_time: 100,
        include_associated_token_program: true,
        badge_or_registry_accounts: vec![],
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        program_id: None,
    });
    assert_eq!(
        init_ix.data,
        InitializeIx::new(0, 0, 0, 1, 0, 0, 0, 3, 500, 1000, 2000, 100).encode()
    );

    assert_eq!(
        build_swap_base_in_ixs(&SwapBaseInParams {
            payer: dummy_key,
            pool_state: dummy_key,
            user_input_token: dummy_key,
            user_output_token: dummy_key,
            input_vault: dummy_key,
            output_vault: dummy_key,
            input_token_program: SPL_TOKEN_PROGRAM_ID,
            output_token_program: SPL_TOKEN_PROGRAM_ID,
            input_token_mint: dummy_key,
            output_token_mint: dummy_key,
            input_token_decimals: 6,
            amount_in: 123,
            minimum_amount_out: 45,
            referral_token_account: None,
            hook_in_extra_accounts: vec![],
            hook_out_extra_accounts: vec![],
            user_input_token_state: None,
            user_output_token_state: None,
            referral_token_account_state: None,
            cpi_guard_delegate: None,
            program_id: None,
        })
        .unwrap()[0]
            .data,
        SwapBaseInIx::new(123, 45, 0, 0, 0).encode()
    );

    assert_eq!(
        build_swap_base_out_ixs(&SwapBaseOutParams {
            payer: dummy_key,
            pool_state: dummy_key,
            user_input_token: dummy_key,
            user_output_token: dummy_key,
            input_vault: dummy_key,
            output_vault: dummy_key,
            input_token_program: SPL_TOKEN_PROGRAM_ID,
            output_token_program: SPL_TOKEN_PROGRAM_ID,
            input_token_mint: dummy_key,
            output_token_mint: dummy_key,
            input_token_decimals: 6,
            maximum_amount_in: 999,
            amount_out: 45,
            referral_token_account: None,
            hook_in_extra_accounts: vec![],
            hook_out_extra_accounts: vec![],
            user_input_token_state: None,
            user_output_token_state: None,
            referral_token_account_state: None,
            cpi_guard_delegate: None,
            program_id: None,
        })
        .unwrap()[0]
            .data,
        SwapBaseOutIx::new(999, 45, 0, 0, 0).encode()
    );

    assert_eq!(
        build_deposit_ixs(&DepositParams {
            depositor: dummy_key,
            pool_state: dummy_key,
            lp_mint: dummy_key,
            user_token0: dummy_key,
            user_token1: dummy_key,
            user_lp_token: dummy_key,
            token0_vault: dummy_key,
            token1_vault: dummy_key,
            token0_mint: dummy_key,
            token1_mint: dummy_key,
            token0_program: SPL_TOKEN_PROGRAM_ID,
            token1_program: SPL_TOKEN_PROGRAM_ID,
            mint0_decimals: 6,
            mint1_decimals: 6,
            lp_token_amount: 100,
            maximum_token0_amount: 200,
            maximum_token1_amount: 300,
            pool_open_time: None,
            current_unix_timestamp: None,
            hook0_extra_accounts: vec![],
            hook1_extra_accounts: vec![],
            user_token0_state: None,
            user_token1_state: None,
            cpi_guard_delegate: None,
            program_id: None,
        })
        .unwrap()[0]
            .data,
        DepositIx::new(100, 200, 300, 0, 0).encode()
    );

    assert_eq!(
        build_withdraw_ix(&WithdrawParams {
            withdrawer: dummy_key,
            pool_state: dummy_key,
            lp_mint: dummy_key,
            user_token0: dummy_key,
            user_token1: dummy_key,
            user_lp_token: dummy_key,
            token0_vault: dummy_key,
            token1_vault: dummy_key,
            token0_mint: dummy_key,
            token1_mint: dummy_key,
            token0_program: SPL_TOKEN_PROGRAM_ID,
            token1_program: SPL_TOKEN_PROGRAM_ID,
            lp_token_amount: 50,
            minimum_token0_amount: 10,
            minimum_token1_amount: 20,
            hook0_extra_accounts: vec![],
            hook1_extra_accounts: vec![],
            user_token0_state: None,
            user_token1_state: None,
            program_id: None,
        })
        .unwrap()
        .data,
        WithdrawIx::new(50, 10, 20, 0, 0).encode()
    );

    assert_eq!(
        build_zap_in_ixs(&ZapInParams {
            user: dummy_key,
            pool_state: dummy_key,
            lp_mint: dummy_key,
            user_token: dummy_key,
            user_lp_token: dummy_key,
            token0_vault: dummy_key,
            token1_vault: dummy_key,
            token_mint: dummy_key,
            token_program: SPL_TOKEN_PROGRAM_ID,
            token_decimals: 6,
            input_side: 1,
            amount_in: 500,
            minimum_lp_out: 10,
            user_token_state: None,
            cpi_guard_delegate: None,
            program_id: None,
        })
        .unwrap()[0]
            .data,
        ZapInIx::new(1, 500, 10).encode()
    );

    assert_eq!(
        build_zap_out_ix(&ZapOutParams {
            user: dummy_key,
            pool_state: dummy_key,
            lp_mint: dummy_key,
            user_token: dummy_key,
            user_lp_token: dummy_key,
            token0_vault: dummy_key,
            token1_vault: dummy_key,
            token_mint: dummy_key,
            token_program: SPL_TOKEN_PROGRAM_ID,
            output_side: 0,
            lp_token_amount: 100,
            minimum_amount_out: 25,
            user_token_state: None,
            program_id: None,
        })
        .unwrap()
        .data,
        ZapOutIx::new(0, 100, 25).encode()
    );

    assert_eq!(
        build_lock_lp_ix(&LockLpParams {
            locker: dummy_key,
            pool_state: dummy_key,
            fee_key_mint: dummy_key,
            fee_key_token_account: dummy_key,
            user_lp_token: dummy_key,
            lp_mint: dummy_key,
            nft_token_program: None,
            lock_mode: 1,
            lp_amount: 500,
            cliff_timestamp: 10,
            end_timestamp: 20,
            vesting_beneficiary: dummy_key,
            clmm_position: None,
            escrow_program_id: None,
        })
        .data,
        LockLpIx::new(1, 500, 10, 20, dummy_key.to_bytes()).encode()
    );

    assert_eq!(
        build_claim_locked_fee_ix(&ClaimLockedFeeParams {
            fee_key_holder: dummy_key,
            fee_key_token_account: dummy_key,
            pool_state: dummy_key,
            lp_escrow: dummy_key,
            escrow_lp_vault: dummy_key,
            lp_mint: dummy_key,
            recipient_token0: dummy_key,
            recipient_token1: dummy_key,
            token0_vault: dummy_key,
            token1_vault: dummy_key,
            token0_mint: dummy_key,
            token1_mint: dummy_key,
            token0_program: SPL_TOKEN_PROGRAM_ID,
            token1_program: SPL_TOKEN_PROGRAM_ID,
            max_lp_fee_shares: 777,
            hook0_extra_accounts: vec![],
            hook1_extra_accounts: vec![],
            recipient_token0_state: None,
            recipient_token1_state: None,
            universal_amm_program_id: None,
            escrow_program_id: None,
        })
        .unwrap()
        .data,
        ClaimLockedFeeIx::new(777, 0, 0).encode()
    );

    assert_eq!(
        build_unlock_vested_lp_ix(&UnlockVestedLpParams {
            vesting_beneficiary: dummy_key,
            pool_state: dummy_key,
            lp_escrow: dummy_key,
            escrow_lp_vault: dummy_key,
            beneficiary_lp_token: dummy_key,
            lp_mint: dummy_key,
            max_unlock_lp: 333,
            escrow_program_id: None,
        })
        .data,
        UnlockVestedLpIx::new(333).encode()
    );

    assert_eq!(
        build_update_pool_status_ix(dummy_key, dummy_key, dummy_key, 2, None).data,
        UpdatePoolStatusIx::new(2).encode()
    );

    // Solana Transaction v1 abstraction & CVE-2025-27611 & UI helpers
    let v1 = build_v1_transaction_message(
        &dummy_key,
        solana_hash::Hash::default(),
        &[init_ix],
        100_000,
        4_096,
        Some(5_000),
        None,
    )
    .unwrap();
    assert_eq!(
        v1.config.compute_unit_limit,
        compute_cu_limit_with_buffer(100_000).unwrap()
    );
    assert_eq!(v1.config.loaded_accounts_data_size_limit, 4_096);
    assert!(v1.estimated_wire_bytes <= SOLANA_TX_V1_MAX_BYTES);
    assert!(v1.unique_account_count <= SOLANA_TX_V1_MAX_ACCOUNTS);
    assert!(!v1
        .instructions
        .iter()
        .any(|ix| ix.program_id == COMPUTE_BUDGET_PROGRAM_ID));

    assert!(
        parse_strict_ascii_base58_address("So11111111111111111111111111111111111111112").is_ok()
    );
    assert!(parse_strict_ascii_base58_address(
        "So1111111111111111111111111111111111111111\u{0430}"
    )
    .is_err());

    let compounded = compute_compounded_effective_fee(
        FeeConfig::with_protocol_split(2500, 120_000, 40_000, 0).unwrap(),
        TransferFeeConfig::new(100, 1_000_000).unwrap(),
        TransferFeeConfig::new(200, 1_000_000).unwrap(),
    );
    assert!(compounded.effective_fee_ppm > 32_000);

    // Mutual exclusion InterestBearing + ScaledUiAmount -> 6048
    let mut ib_plus_scaled = vec![0u8; 166 + 4 + 52 + 4 + 56];
    ib_plus_scaled[44] = 6;
    ib_plus_scaled[45] = 1;
    ib_plus_scaled[165] = 1;
    ib_plus_scaled[166..170].copy_from_slice(&[10, 0, 52, 0]);
    ib_plus_scaled[222..226].copy_from_slice(&[25, 0, 56, 0]);
    assert_eq!(
        classify_mint_data(&ib_plus_scaled, &SPL_TOKEN_2022_PROGRAM_ID, 0).block_reason_code,
        Some(6048)
    );

    let ib_ui = interest_bearing_raw_to_ui_amount(
        1_000_000,
        6,
        &InterestBearingInfo {
            rate_authority: dummy_key,
            initialization_timestamp: 0,
            pre_update_average_rate_bps: 0,
            last_update_timestamp: 0,
            current_rate_bps: 500,
        },
        31_557_600,
    );
    assert!(ib_ui > 1.05 && ib_ui < 1.052);
    let sc_ui = scaled_ui_raw_to_ui_amount(
        1_000_000,
        6,
        &ScaledUiAmountInfo {
            authority: dummy_key,
            multiplier: 2.0,
            new_multiplier_effective_timestamp: 100,
            new_multiplier: 3.0,
        },
        200,
    );
    assert!((sc_ui - 3.0).abs() < 1e-9);

    let _ = (
        calculate_net_received(1_000, &TransferFeeConfig::default()),
        quote_swap_base_output,
    );
}

fn token_delegation(svm: &LiteSVM, addr: &Address) -> (Option<Address>, u64) {
    let data = &svm.get_account(addr).unwrap().data;
    let tag = u32::from_le_bytes(data[72..76].try_into().unwrap());
    let delegate = if tag == 1 {
        Some(Address::new_from_array(data[76..108].try_into().unwrap()))
    } else {
        None
    };
    let delegated_amount = u64::from_le_bytes(data[121..129].try_into().unwrap());
    (delegate, delegated_amount)
}

fn send_v0_result(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: &[Instruction],
    loaded_lengths: &[usize],
) -> Result<(), Box<litesvm::types::FailedTransactionMetadata>> {
    svm.expire_blockhash();
    let loaded_limit = estimate_loaded_accounts_data_size_limit(loaded_lengths, 64 * 1024);
    let built = build_v0_compute_budget_message(
        &payer.pubkey(),
        svm.latest_blockhash(),
        ixs,
        &[],
        350_000,
        loaded_limit,
        Some(1_000),
    )
    .expect("v0 message builds within bounds");
    let mut all = vec![payer];
    for s in signers {
        if s.pubkey() != payer.pubkey() {
            all.push(*s);
        }
    }
    let tx = VersionedTransaction::try_new(built.message, &all).expect("sign v0 transaction");
    svm.send_transaction(tx).map(|_| ()).map_err(Box::new)
}

fn setup_spl_mint(svm: &mut LiteSVM, payer: &Keypair, decimals: u8, mint: Keypair) -> Keypair {
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    send_legacy(
        svm,
        payer,
        &[&mint],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &mint.pubkey(),
                rent,
                BASE_MINT_LEN as u64,
                &SPL_TOKEN_PROGRAM_ID,
            ),
            ix_init_mint2(
                &SPL_TOKEN_PROGRAM_ID,
                &mint.pubkey(),
                decimals,
                &payer.pubkey(),
            ),
        ],
    );
    mint
}

fn setup_t22_mint(svm: &mut LiteSVM, payer: &Keypair, decimals: u8, mint: Keypair) -> Keypair {
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    send_legacy(
        svm,
        payer,
        &[&mint],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &mint.pubkey(),
                rent,
                BASE_MINT_LEN as u64,
                &SPL_TOKEN_2022_PROGRAM_ID,
            ),
            ix_init_mint2(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint.pubkey(),
                decimals,
                &payer.pubkey(),
            ),
        ],
    );
    mint
}

fn ordered_keypair_pair(first_less_than_second: bool) -> (Keypair, Keypair) {
    let a = Keypair::new();
    loop {
        let b = Keypair::new();
        let a_lt_b = a.pubkey().to_bytes() < b.pubkey().to_bytes();
        if first_less_than_second == a_lt_b {
            return (a, b);
        }
    }
}

#[test]
fn mixed_cpi_guard_deposit_regressions() {
    let mut svm = setup_svm();
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = 1_700_000_000;
    svm.set_sysvar::<Clock>(&clock);

    let payer = Keypair::new();
    let ops = Keypair::new();
    let depositor = Keypair::new();
    let delegate = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100 * LAMPORTS_PER_SOL)
        .unwrap();
    svm.airdrop(&ops.pubkey(), 20 * LAMPORTS_PER_SOL).unwrap();
    svm.airdrop(&depositor.pubkey(), 20 * LAMPORTS_PER_SOL)
        .unwrap();
    svm.airdrop(&delegate.pubkey(), 5 * LAMPORTS_PER_SOL)
        .unwrap();

    let (program_data_pda, _) =
        Address::find_program_address(&[UNIVERSAL_AMM_ID.as_ref()], &BPF_LOADER_UPGRADEABLE_ID);
    let mut pd_data = vec![0u8; 45];
    pd_data[0..4].copy_from_slice(&3u32.to_le_bytes());
    pd_data[12] = 1;
    pd_data[13..45].copy_from_slice(ops.pubkey().as_ref());
    let pd_rent = svm.get_sysvar::<Rent>().minimum_balance(pd_data.len());
    svm.set_account(
        program_data_pda,
        Account {
            lamports: pd_rent,
            data: pd_data,
            owner: BPF_LOADER_UPGRADEABLE_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    let (amm_config, _) = derive_amm_config_pda(0, &UNIVERSAL_AMM_ID);
    let init_cfg_ix = build_initialize_amm_config_ix(&InitializeAmmConfigParams {
        authority: ops.pubkey(),
        amm_config,
        protocol_fee_recipient: ops.pubkey(),
        fund_fee_recipient: ops.pubkey(),
        emergency_pause_authority: ops.pubkey(),
        governance_proof: program_data_pda,
        ops_authority: ops.pubkey(),
        disable_create_pool: 0,
        index: 0,
        trade_fee_rate: 2_500,
        protocol_fee_rate: 120_000,
        fund_fee_rate: 40_000,
        default_creator_fee_rate: 0,
        referral_carveout_rate: 0,
        curve_support_mask: 1,
        create_pool_fee_lamports: 0,
        program_id: None,
    });
    send_v0(&mut svm, &ops, &[], &[init_cfg_ix], &[45, 256]);

    // Case (a): token_0 = guarded Token-2022 (decimals=6) + token_1 = ordinary SPL (decimals=8)
    let (kp_t22_a, kp_spl_a) = ordered_keypair_pair(true);
    let mint0_a = setup_t22_mint(&mut svm, &payer, 6, kp_t22_a).pubkey();
    let mint1_a = setup_spl_mint(&mut svm, &payer, 8, kp_spl_a).pubkey();

    let creator_t0_a =
        create_t22_account(&mut svm, &payer, &mint0_a, &payer, false, false, false).pubkey();
    let creator_t1_a = create_spl_account(&mut svm, &payer, &mint1_a, &payer.pubkey()).pubkey();
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint0_a,
                &creator_t0_a,
                &payer.pubkey(),
                100_000_000,
                6,
            ),
            ix_mint_to(
                &SPL_TOKEN_PROGRAM_ID,
                &mint1_a,
                &creator_t1_a,
                &payer.pubkey(),
                10_000_000_000,
                8,
            ),
        ],
    );
    let (pool_a, _) =
        derive_canonical_pool_pda(0, &amm_config, &mint0_a, &mint1_a, 0, &UNIVERSAL_AMM_ID)
            .unwrap();
    let (lp_mint_a, _) = derive_lp_mint_pda(&pool_a, &UNIVERSAL_AMM_ID);
    let (v0_a, _) = derive_pool_vault_pda(&pool_a, &mint0_a, &UNIVERSAL_AMM_ID);
    let (v1_a, _) = derive_pool_vault_pda(&pool_a, &mint1_a, &UNIVERSAL_AMM_ID);
    let (creator_lp_a, _) =
        derive_associated_token_address(&payer.pubkey(), &lp_mint_a, &SPL_TOKEN_PROGRAM_ID);
    let init_pool_a = build_initialize_pool_ix(&InitializePoolParams {
        creator: payer.pubkey(),
        amm_config,
        pool_state: pool_a,
        pool_state_is_signer: false,
        token0_mint: mint0_a,
        token1_mint: mint1_a,
        creator_token0: creator_t0_a,
        creator_token1: creator_t1_a,
        creator_lp_ata: creator_lp_a,
        creator_lp_ata_is_signer: false,
        token0_program: SPL_TOKEN_2022_PROGRAM_ID,
        token1_program: SPL_TOKEN_PROGRAM_ID,
        curve_type: 0,
        addressing_mode: 0,
        fee_collection_mode: 0,
        enable_twap: false,
        sandboxed_hook_opt_in: false,
        pool_nonce: 0,
        creator_fee_rate: 0,
        init_amount0: 10_000_000,
        init_amount1: 1_000_000_000,
        open_time: 1_700_000_000,
        include_associated_token_program: true,
        badge_or_registry_accounts: vec![],
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        program_id: None,
    });
    send_v0(&mut svm, &payer, &[], &[init_pool_a], &[512, 182, 182]);

    let dep_t0_a =
        create_t22_account(&mut svm, &payer, &mint0_a, &depositor, false, false, true).pubkey();
    let dep_t1_a = create_spl_account(&mut svm, &payer, &mint1_a, &depositor.pubkey()).pubkey();
    let dep_lp_a = create_spl_account(&mut svm, &payer, &lp_mint_a, &depositor.pubkey()).pubkey();
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint0_a,
                &dep_t0_a,
                &payer.pubkey(),
                20_000_000,
                6,
            ),
            ix_mint_to(
                &SPL_TOKEN_PROGRAM_ID,
                &mint1_a,
                &dep_t1_a,
                &payer.pubkey(),
                2_000_000_000,
                8,
            ),
        ],
    );
    let st0_a = svm.get_account(&dep_t0_a).unwrap().data;
    let st1_a = svm.get_account(&dep_t1_a).unwrap().data;
    let pre_src0_a = token_amount(&svm, &dep_t0_a);
    let pre_src1_a = token_amount(&svm, &dep_t1_a);
    let pre_v0_a = token_amount(&svm, &v0_a);
    let pre_v1_a = token_amount(&svm, &v1_a);

    // Negative regression: an unapproved second leg with a distinct delegate fails on-chain
    // with SPL Token InvalidOwner / OwnerMismatch (`Custom(4)`).
    let dep_ixs_a = build_deposit_ixs(&DepositParams {
        depositor: depositor.pubkey(),
        pool_state: pool_a,
        lp_mint: lp_mint_a,
        user_token0: dep_t0_a,
        user_token1: dep_t1_a,
        user_lp_token: dep_lp_a,
        token0_vault: v0_a,
        token1_vault: v1_a,
        token0_mint: mint0_a,
        token1_mint: mint1_a,
        token0_program: SPL_TOKEN_2022_PROGRAM_ID,
        token1_program: SPL_TOKEN_PROGRAM_ID,
        mint0_decimals: 6,
        mint1_decimals: 8,
        lp_token_amount: 1_000_000,
        maximum_token0_amount: 5_000_000,
        maximum_token1_amount: 500_000_000,
        pool_open_time: None,
        current_unix_timestamp: None,
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: Some(TokenAccountStateInput {
            data: &st0_a,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        user_token1_state: Some(TokenAccountStateInput {
            data: &st1_a,
            owner_program: &SPL_TOKEN_PROGRAM_ID,
        }),
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap();
    assert_eq!(
        dep_ixs_a.len(),
        5,
        "ApproveChecked(0,1) -> Deposit -> Revoke(0,1)"
    );

    let unapproved_leg1_err = send_v0_result(
        &mut svm,
        &depositor,
        &[&delegate],
        &[
            dep_ixs_a[0].clone(),
            dep_ixs_a[2].clone(),
            dep_ixs_a[3].clone(),
        ],
        &[512, 182, 182],
    )
    .expect_err("omitting leg-1 ApproveChecked must fail on-chain");
    assert!(
        matches!(
            unapproved_leg1_err.err,
            solana_transaction_error::TransactionError::InstructionError(
                _,
                solana_instruction_error::InstructionError::Custom(4)
                    | solana_instruction_error::InstructionError::MissingRequiredSignature
            )
        ),
        "expected InvalidOwner(4) or MissingRequiredSignature, got {:?}",
        unapproved_leg1_err.err
    );
    // Clean up any leftover leg-0 approval if the failed tx rolled back (tx is atomic, verify clean).
    assert_eq!(token_delegation(&svm, &dep_t0_a), (None, 0));
    assert_eq!(token_delegation(&svm, &dep_t1_a), (None, 0));

    // Case (a) fixed: both states passed -> LP credit, exact deltas, zero lingering delegation
    send_v0(
        &mut svm,
        &depositor,
        &[&delegate],
        &dep_ixs_a,
        &[512, 182, 182],
    );
    assert_eq!(token_amount(&svm, &dep_lp_a), 1_000_000);
    let spent0_a = pre_src0_a - token_amount(&svm, &dep_t0_a);
    let spent1_a = pre_src1_a - token_amount(&svm, &dep_t1_a);
    assert_eq!(token_amount(&svm, &v0_a) - pre_v0_a, spent0_a);
    assert_eq!(token_amount(&svm, &v1_a) - pre_v1_a, spent1_a);
    assert!(spent0_a > 0 && spent1_a > 0);
    assert_eq!(token_delegation(&svm, &dep_t0_a), (None, 0));
    assert_eq!(token_delegation(&svm, &dep_t1_a), (None, 0));

    // Case (a2): ONLY user_token0_state passed (user_token1_state = None) -> STILL authorizes both!
    let pre_src0_a2 = token_amount(&svm, &dep_t0_a);
    let pre_src1_a2 = token_amount(&svm, &dep_t1_a);
    let pre_v0_a2 = token_amount(&svm, &v0_a);
    let pre_v1_a2 = token_amount(&svm, &v1_a);
    let dep_ixs_a_only0 = build_deposit_ixs(&DepositParams {
        depositor: depositor.pubkey(),
        pool_state: pool_a,
        lp_mint: lp_mint_a,
        user_token0: dep_t0_a,
        user_token1: dep_t1_a,
        user_lp_token: dep_lp_a,
        token0_vault: v0_a,
        token1_vault: v1_a,
        token0_mint: mint0_a,
        token1_mint: mint1_a,
        token0_program: SPL_TOKEN_2022_PROGRAM_ID,
        token1_program: SPL_TOKEN_PROGRAM_ID,
        mint0_decimals: 6,
        mint1_decimals: 8,
        lp_token_amount: 500_000,
        maximum_token0_amount: 5_000_000,
        maximum_token1_amount: 500_000_000,
        pool_open_time: None,
        current_unix_timestamp: None,
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: Some(TokenAccountStateInput {
            data: &st0_a,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        user_token1_state: None,
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap();
    assert_eq!(dep_ixs_a_only0.len(), 5);
    send_v0(
        &mut svm,
        &depositor,
        &[&delegate],
        &dep_ixs_a_only0,
        &[512, 182, 182],
    );
    assert_eq!(token_amount(&svm, &dep_lp_a), 1_500_000);
    assert_eq!(
        token_amount(&svm, &v0_a) - pre_v0_a2,
        pre_src0_a2 - token_amount(&svm, &dep_t0_a)
    );
    assert_eq!(
        token_amount(&svm, &v1_a) - pre_v1_a2,
        pre_src1_a2 - token_amount(&svm, &dep_t1_a)
    );
    assert_eq!(token_delegation(&svm, &dep_t0_a), (None, 0));
    assert_eq!(token_delegation(&svm, &dep_t1_a), (None, 0));

    // Case (b): token_0 = ordinary SPL (decimals=8) + token_1 = guarded Token-2022 (decimals=6)
    let (kp_spl_b, kp_t22_b) = ordered_keypair_pair(true);
    let mint0_b = setup_spl_mint(&mut svm, &payer, 8, kp_spl_b).pubkey();
    let mint1_b = setup_t22_mint(&mut svm, &payer, 6, kp_t22_b).pubkey();
    let creator_t0_b = create_spl_account(&mut svm, &payer, &mint0_b, &payer.pubkey()).pubkey();
    let creator_t1_b =
        create_t22_account(&mut svm, &payer, &mint1_b, &payer, false, false, false).pubkey();
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &SPL_TOKEN_PROGRAM_ID,
                &mint0_b,
                &creator_t0_b,
                &payer.pubkey(),
                10_000_000_000,
                8,
            ),
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint1_b,
                &creator_t1_b,
                &payer.pubkey(),
                100_000_000,
                6,
            ),
        ],
    );
    let (pool_b, _) =
        derive_canonical_pool_pda(0, &amm_config, &mint0_b, &mint1_b, 0, &UNIVERSAL_AMM_ID)
            .unwrap();
    let (lp_mint_b, _) = derive_lp_mint_pda(&pool_b, &UNIVERSAL_AMM_ID);
    let (v0_b, _) = derive_pool_vault_pda(&pool_b, &mint0_b, &UNIVERSAL_AMM_ID);
    let (v1_b, _) = derive_pool_vault_pda(&pool_b, &mint1_b, &UNIVERSAL_AMM_ID);
    let (creator_lp_b, _) =
        derive_associated_token_address(&payer.pubkey(), &lp_mint_b, &SPL_TOKEN_PROGRAM_ID);
    let init_pool_b = build_initialize_pool_ix(&InitializePoolParams {
        creator: payer.pubkey(),
        amm_config,
        pool_state: pool_b,
        pool_state_is_signer: false,
        token0_mint: mint0_b,
        token1_mint: mint1_b,
        creator_token0: creator_t0_b,
        creator_token1: creator_t1_b,
        creator_lp_ata: creator_lp_b,
        creator_lp_ata_is_signer: false,
        token0_program: SPL_TOKEN_PROGRAM_ID,
        token1_program: SPL_TOKEN_2022_PROGRAM_ID,
        curve_type: 0,
        addressing_mode: 0,
        fee_collection_mode: 0,
        enable_twap: false,
        sandboxed_hook_opt_in: false,
        pool_nonce: 0,
        creator_fee_rate: 0,
        init_amount0: 1_000_000_000,
        init_amount1: 10_000_000,
        open_time: 1_700_000_000,
        include_associated_token_program: true,
        badge_or_registry_accounts: vec![],
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        program_id: None,
    });
    send_v0(&mut svm, &payer, &[], &[init_pool_b], &[512, 182, 182]);

    let dep_t0_b = create_spl_account(&mut svm, &payer, &mint0_b, &depositor.pubkey()).pubkey();
    let dep_t1_b =
        create_t22_account(&mut svm, &payer, &mint1_b, &depositor, false, false, true).pubkey();
    let dep_lp_b = create_spl_account(&mut svm, &payer, &lp_mint_b, &depositor.pubkey()).pubkey();
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &SPL_TOKEN_PROGRAM_ID,
                &mint0_b,
                &dep_t0_b,
                &payer.pubkey(),
                2_000_000_000,
                8,
            ),
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint1_b,
                &dep_t1_b,
                &payer.pubkey(),
                20_000_000,
                6,
            ),
        ],
    );
    let st1_b = svm.get_account(&dep_t1_b).unwrap().data;
    let pre_src0_b = token_amount(&svm, &dep_t0_b);
    let pre_src1_b = token_amount(&svm, &dep_t1_b);
    let pre_v0_b = token_amount(&svm, &v0_b);
    let pre_v1_b = token_amount(&svm, &v1_b);
    let dep_ixs_b = build_deposit_ixs(&DepositParams {
        depositor: depositor.pubkey(),
        pool_state: pool_b,
        lp_mint: lp_mint_b,
        user_token0: dep_t0_b,
        user_token1: dep_t1_b,
        user_lp_token: dep_lp_b,
        token0_vault: v0_b,
        token1_vault: v1_b,
        token0_mint: mint0_b,
        token1_mint: mint1_b,
        token0_program: SPL_TOKEN_PROGRAM_ID,
        token1_program: SPL_TOKEN_2022_PROGRAM_ID,
        mint0_decimals: 8,
        mint1_decimals: 6,
        lp_token_amount: 1_000_000,
        maximum_token0_amount: 500_000_000,
        maximum_token1_amount: 5_000_000,
        pool_open_time: None,
        current_unix_timestamp: None,
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: None,
        user_token1_state: Some(TokenAccountStateInput {
            data: &st1_b,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap();
    assert_eq!(dep_ixs_b.len(), 5);
    send_v0(
        &mut svm,
        &depositor,
        &[&delegate],
        &dep_ixs_b,
        &[512, 182, 182],
    );
    assert_eq!(token_amount(&svm, &dep_lp_b), 1_000_000);
    assert_eq!(
        token_amount(&svm, &v0_b) - pre_v0_b,
        pre_src0_b - token_amount(&svm, &dep_t0_b)
    );
    assert_eq!(
        token_amount(&svm, &v1_b) - pre_v1_b,
        pre_src1_b - token_amount(&svm, &dep_t1_b)
    );
    assert_eq!(token_delegation(&svm, &dep_t0_b), (None, 0));
    assert_eq!(token_delegation(&svm, &dep_t1_b), (None, 0));

    // Case (c): BOTH token_0 (decimals=6) and token_1 (decimals=8) are guarded Token-2022
    let (kp_c0, kp_c1) = ordered_keypair_pair(true);
    let mint0_c = setup_t22_mint(&mut svm, &payer, 6, kp_c0).pubkey();
    let mint1_c = setup_t22_mint(&mut svm, &payer, 8, kp_c1).pubkey();
    let creator_t0_c =
        create_t22_account(&mut svm, &payer, &mint0_c, &payer, false, false, false).pubkey();
    let creator_t1_c =
        create_t22_account(&mut svm, &payer, &mint1_c, &payer, false, false, false).pubkey();
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint0_c,
                &creator_t0_c,
                &payer.pubkey(),
                100_000_000,
                6,
            ),
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint1_c,
                &creator_t1_c,
                &payer.pubkey(),
                10_000_000_000,
                8,
            ),
        ],
    );
    let (pool_c, _) =
        derive_canonical_pool_pda(0, &amm_config, &mint0_c, &mint1_c, 0, &UNIVERSAL_AMM_ID)
            .unwrap();
    let (lp_mint_c, _) = derive_lp_mint_pda(&pool_c, &UNIVERSAL_AMM_ID);
    let (v0_c, _) = derive_pool_vault_pda(&pool_c, &mint0_c, &UNIVERSAL_AMM_ID);
    let (v1_c, _) = derive_pool_vault_pda(&pool_c, &mint1_c, &UNIVERSAL_AMM_ID);
    let (creator_lp_c, _) =
        derive_associated_token_address(&payer.pubkey(), &lp_mint_c, &SPL_TOKEN_PROGRAM_ID);
    let init_pool_c = build_initialize_pool_ix(&InitializePoolParams {
        creator: payer.pubkey(),
        amm_config,
        pool_state: pool_c,
        pool_state_is_signer: false,
        token0_mint: mint0_c,
        token1_mint: mint1_c,
        creator_token0: creator_t0_c,
        creator_token1: creator_t1_c,
        creator_lp_ata: creator_lp_c,
        creator_lp_ata_is_signer: false,
        token0_program: SPL_TOKEN_2022_PROGRAM_ID,
        token1_program: SPL_TOKEN_2022_PROGRAM_ID,
        curve_type: 0,
        addressing_mode: 0,
        fee_collection_mode: 0,
        enable_twap: false,
        sandboxed_hook_opt_in: false,
        pool_nonce: 0,
        creator_fee_rate: 0,
        init_amount0: 10_000_000,
        init_amount1: 1_000_000_000,
        open_time: 1_700_010_000, // Future open_time (< 30d) for Case (d) pre-open check!
        include_associated_token_program: true,
        badge_or_registry_accounts: vec![],
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        program_id: None,
    });
    send_v0(&mut svm, &payer, &[], &[init_pool_c], &[512, 182, 182]);

    let dep_t0_c =
        create_t22_account(&mut svm, &payer, &mint0_c, &depositor, false, false, true).pubkey();
    let dep_t1_c =
        create_t22_account(&mut svm, &payer, &mint1_c, &depositor, false, false, true).pubkey();
    let dep_lp_c = create_spl_account(&mut svm, &payer, &lp_mint_c, &depositor.pubkey()).pubkey();
    send_legacy(
        &mut svm,
        &payer,
        &[],
        &[
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint0_c,
                &dep_t0_c,
                &payer.pubkey(),
                20_000_000,
                6,
            ),
            ix_mint_to(
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mint1_c,
                &dep_t1_c,
                &payer.pubkey(),
                2_000_000_000,
                8,
            ),
        ],
    );
    let st0_c = svm.get_account(&dep_t0_c).unwrap().data;
    let st1_c = svm.get_account(&dep_t1_c).unwrap().data;

    // Case (d): Pre-open distinct delegate rejection (open_time = 1_700_010_000 > clock = 1_700_000_000)
    let pre_open_err = build_deposit_ixs(&DepositParams {
        depositor: depositor.pubkey(),
        pool_state: pool_c,
        lp_mint: lp_mint_c,
        user_token0: dep_t0_c,
        user_token1: dep_t1_c,
        user_lp_token: dep_lp_c,
        token0_vault: v0_c,
        token1_vault: v1_c,
        token0_mint: mint0_c,
        token1_mint: mint1_c,
        token0_program: SPL_TOKEN_2022_PROGRAM_ID,
        token1_program: SPL_TOKEN_2022_PROGRAM_ID,
        mint0_decimals: 6,
        mint1_decimals: 8,
        lp_token_amount: 1_000_000,
        maximum_token0_amount: 5_000_000,
        maximum_token1_amount: 500_000_000,
        pool_open_time: Some(1_700_010_000),
        current_unix_timestamp: Some(1_700_000_000),
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: Some(TokenAccountStateInput {
            data: &st0_c,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        user_token1_state: Some(TokenAccountStateInput {
            data: &st1_c,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap_err();
    assert!(pre_open_err.contains("PoolNotYetOpen") && pre_open_err.contains("6007"));

    // Also verify on-chain rejection (`PoolNotYetOpen = 6007`) if built without timestamp hint pre-open:
    let dep_ixs_c = build_deposit_ixs(&DepositParams {
        depositor: depositor.pubkey(),
        pool_state: pool_c,
        lp_mint: lp_mint_c,
        user_token0: dep_t0_c,
        user_token1: dep_t1_c,
        user_lp_token: dep_lp_c,
        token0_vault: v0_c,
        token1_vault: v1_c,
        token0_mint: mint0_c,
        token1_mint: mint1_c,
        token0_program: SPL_TOKEN_2022_PROGRAM_ID,
        token1_program: SPL_TOKEN_2022_PROGRAM_ID,
        mint0_decimals: 6,
        mint1_decimals: 8,
        lp_token_amount: 1_000_000,
        maximum_token0_amount: 5_000_000,
        maximum_token1_amount: 500_000_000,
        pool_open_time: None,
        current_unix_timestamp: None,
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: Some(TokenAccountStateInput {
            data: &st0_c,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        user_token1_state: Some(TokenAccountStateInput {
            data: &st1_c,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap();
    let onchain_pre_open = send_v0_result(
        &mut svm,
        &depositor,
        &[&delegate],
        &dep_ixs_c,
        &[512, 182, 182],
    )
    .expect_err("distinct delegate pre-open must fail on-chain with 6007");
    assert_eq!(
        onchain_pre_open.err,
        solana_transaction_error::TransactionError::InstructionError(
            5,
            solana_instruction_error::InstructionError::Custom(6007)
        )
    );

    // Advance clock past open_time -> Case (c) both guarded T22 succeeds!
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = 1_700_010_001;
    svm.set_sysvar::<Clock>(&clock);

    let pre_src0_c = token_amount(&svm, &dep_t0_c);
    let pre_src1_c = token_amount(&svm, &dep_t1_c);
    let pre_v0_c = token_amount(&svm, &v0_c);
    let pre_v1_c = token_amount(&svm, &v1_c);
    let dep_ixs_c_open = build_deposit_ixs(&DepositParams {
        depositor: depositor.pubkey(),
        pool_state: pool_c,
        lp_mint: lp_mint_c,
        user_token0: dep_t0_c,
        user_token1: dep_t1_c,
        user_lp_token: dep_lp_c,
        token0_vault: v0_c,
        token1_vault: v1_c,
        token0_mint: mint0_c,
        token1_mint: mint1_c,
        token0_program: SPL_TOKEN_2022_PROGRAM_ID,
        token1_program: SPL_TOKEN_2022_PROGRAM_ID,
        mint0_decimals: 6,
        mint1_decimals: 8,
        lp_token_amount: 1_000_000,
        maximum_token0_amount: 5_000_000,
        maximum_token1_amount: 500_000_000,
        pool_open_time: Some(1_700_010_000),
        current_unix_timestamp: Some(1_700_010_001),
        hook0_extra_accounts: vec![],
        hook1_extra_accounts: vec![],
        user_token0_state: Some(TokenAccountStateInput {
            data: &st0_c,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        user_token1_state: Some(TokenAccountStateInput {
            data: &st1_c,
            owner_program: &SPL_TOKEN_2022_PROGRAM_ID,
        }),
        cpi_guard_delegate: Some(delegate.pubkey()),
        program_id: None,
    })
    .unwrap();
    assert_eq!(dep_ixs_c_open.len(), 5);
    send_v0(
        &mut svm,
        &depositor,
        &[&delegate],
        &dep_ixs_c_open,
        &[512, 182, 182],
    );
    assert_eq!(token_amount(&svm, &dep_lp_c), 1_000_000);
    assert_eq!(
        token_amount(&svm, &v0_c) - pre_v0_c,
        pre_src0_c - token_amount(&svm, &dep_t0_c)
    );
    assert_eq!(
        token_amount(&svm, &v1_c) - pre_v1_c,
        pre_src1_c - token_amount(&svm, &dep_t1_c)
    );
    assert_eq!(token_delegation(&svm, &dep_t0_c), (None, 0));
    assert_eq!(token_delegation(&svm, &dep_t1_c), (None, 0));
}
