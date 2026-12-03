use amm_abi::{
    token_program_flags, AmmEvent, DepositIx, InitializeAmmConfigIx, InitializeIx, PoolState,
    ProtocolError, SwapBaseInIx, WithdrawIx, ZapEvent, ZapInIx, ZapOutIx, MINIMUM_LIQUIDITY,
    STATUS_DISABLE_DEPOSIT, STATUS_DISABLE_SWAP, STATUS_EMERGENCY_WITHDRAW_ONLY,
};
use amm_math::{
    mul_div_floor, simulate_external_router_zap_in, solve_zap_in, solve_zap_out, FeeConfig,
    TransferFeeConfig,
};
use litesvm::{types::FailedTransactionMetadata, LiteSVM};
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
    build_collect_creator_fee_permissionless_ix, build_collect_protocol_and_fund_fees_ix,
    build_deposit_ix, build_initialize_amm_config_ix, build_initialize_ix, build_swap_base_in_ix,
    build_update_pool_status_ix, build_withdraw_ix, create_account_ix, create_ata_and_fund,
    create_spl_mint, create_t22_mint_with_transfer_fee, decode_events_from_meta,
    derive_amm_config_pda, derive_ata, derive_canonical_pool_pda, derive_event_authority_pda,
    derive_lp_mint_pda, derive_pool_authority_pda, ix_initialize_account3,
    ix_initialize_immutable_owner, read_extended_pool_state, read_mint_supply, read_pool_state,
    read_token_amount, seed_universal_amm_program_data, send_tx, send_tx_expect_err,
    setup_svm_with_universal_amm, ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN, SPL_MEMO_ID,
    SPL_TOKEN_ID, TOKEN_2022_ID,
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
    build_zap_out_ix_with_extra(
        user,
        pool_state,
        user_output_token,
        user_lp_token,
        pool,
        args,
        &[],
    )
}

fn build_zap_out_ix_with_extra(
    user: &Address,
    pool_state: &Address,
    user_output_token: &Address,
    user_lp_token: &Address,
    pool: &PoolState,
    args: ZapOutIx,
    extra_accounts: &[AccountMeta],
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);

    let (output_mint, output_program) = if args.output_side == 0 {
        (pool.token_0_mint, pool.token_0_program)
    } else {
        (pool.token_1_mint, pool.token_1_program)
    };

    let mut accounts = vec![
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
    ];
    accounts.extend_from_slice(extra_accounts);

    Instruction {
        program_id,
        accounts,
        data: args.encode().to_vec(),
    }
}

fn ix_spl_burn_checked(
    account: &Address,
    mint: &Address,
    authority: &Address,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(15); // BurnChecked
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: SPL_TOKEN_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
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

struct ZapPoolFixture {
    svm: LiteSVM,
    payer: Keypair,
    ops_authority: Keypair,
    protocol_owner: Keypair,
    fund_owner: Keypair,
    amm_config: Address,
    mint_0: Address,
    mint_1: Address,
    prog_0: Address,
    prog_1: Address,
    pool_state: Address,
    lp_mint: Address,
    creator_0: Address,
    creator_1: Address,
}

impl ZapPoolFixture {
    #[allow(clippy::too_many_arguments)]
    fn new(
        is_t22_0: bool,
        is_t22_1: bool,
        bps_0: u16,
        max_fee_0: u64,
        bps_1: u16,
        max_fee_1: u64,
        trade_fee_rate: u32,
        protocol_fee_rate: u32,
        fund_fee_rate: u32,
        creator_fee_rate: u32,
        enable_twap: u8,
        init_0: u64,
        init_1: u64,
    ) -> Self {
        let (mut svm, _) = setup_svm_with_universal_amm();
        let payer = Keypair::new();
        let ops_authority = Keypair::new();
        let protocol_owner = Keypair::new();
        let fund_owner = Keypair::new();
        svm.airdrop(&payer.pubkey(), 50 * LAMPORTS_PER_SOL).unwrap();
        svm.airdrop(&ops_authority.pubkey(), 10 * LAMPORTS_PER_SOL)
            .unwrap();
        seed_universal_amm_program_data(&mut svm, Some(&ops_authority.pubkey()));

        let (amm_config, _) = derive_amm_config_pda(0);
        let cfg_ix = build_initialize_amm_config_ix(
            &ops_authority.pubkey(),
            &amm_config,
            &protocol_owner.pubkey(),
            &fund_owner.pubkey(),
            &ops_authority.pubkey(),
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
        );
        send_tx(&mut svm, &ops_authority, &[], &[cfg_ix]);

        let (m0_kp, p0, m1_kp, p1) = loop {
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
                    kb,
                    if is_t22_1 {
                        TOKEN_2022_ID
                    } else {
                        SPL_TOKEN_ID
                    },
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
                    ka,
                    if is_t22_1 {
                        TOKEN_2022_ID
                    } else {
                        SPL_TOKEN_ID
                    },
                );
            }
        };

        let fund_amount = 500_000_000_000u64;
        let creator_0 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &m0_kp.pubkey(),
            &p0,
            Some(&payer),
            fund_amount,
            6,
        );
        let creator_1 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &m1_kp.pubkey(),
            &p1,
            Some(&payer),
            fund_amount,
            6,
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
                3, // Compounding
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
        );
        send_tx(&mut svm, &payer, &[], &[init_ix]);

        Self {
            svm,
            payer,
            ops_authority,
            protocol_owner,
            fund_owner,
            amm_config,
            mint_0: m0_kp.pubkey(),
            mint_1: m1_kp.pubkey(),
            prog_0: p0,
            prog_1: p1,
            pool_state,
            lp_mint,
            creator_0,
            creator_1,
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
            Some(&self.payer),
            amount_0,
            6,
        );
        let u1 = create_ata_and_fund(
            &mut self.svm,
            &self.payer,
            &user.pubkey(),
            &self.mint_1,
            &self.prog_1,
            Some(&self.payer),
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
}

fn extract_zap_event(meta: &litesvm::types::TransactionMetadata) -> ZapEvent {
    let events = decode_events_from_meta(meta);
    events
        .into_iter()
        .find_map(|e| match e {
            AmmEvent::Zap(z) => Some(z),
            _ => None,
        })
        .expect("expected ZapEvent in inner instructions")
}

/// Test 1: TRE-23 small-input math parity fixture + LiteSVM on-chain parity against `amm_math::solve_zap_in`
/// on a supported on-chain fee tier (2_500 ppm) for both a small-input case and a capped Token-2022
/// `TransferFeeConfig` case (`amount_in * bps / 10_000 > maximum_fee`).
#[test]
fn test_zap_in_tre23_small_input_and_capped_transfer_fee_litesvm_parity() {
    // Part A: TRE-23 small-input math parity fixture (`reserves = 10_000 / 10_000`, `lp_supply = 10_000`,
    // `input = 10`, zero fees -> `split = 5`, `lp_minted = 4`).
    let tre23 = solve_zap_in(
        10,
        10_000,
        10_000,
        10_000,
        &FeeConfig::ZERO,
        &TransferFeeConfig::NONE,
    )
    .unwrap();
    assert_eq!(tre23.swap_amount, 5);
    assert_eq!(tre23.lp_minted, 4);
    assert_eq!(tre23.new_reserve_in, 10_010);
    assert_eq!(tre23.new_reserve_out, 10_000);
    assert_eq!(tre23.new_lp_supply, 10_004);

    // Part B: LiteSVM on-chain parity on supported fee tier (2_500 ppm) with capped Token-2022 fee:
    // Token 0 has 500 bps (5%) with maximum_fee = 1_000 raw units.
    // Small-input case: amount_in = 10 -> raw_fee = ceil(10 * 500 / 10_000) = 1 (uncapped), net = 9.
    let mut f = ZapPoolFixture::new(
        true, false, 500, 1_000, 0, 0, 2_500, 120_000, 80_000, 500, 1, // enable TWAP
        10_000, 10_000,
    );

    let (user, u0, u1, ulp) = f.setup_user(1_000_000, 1_000_000);
    let pool_before = read_pool_state(&f.svm, &f.pool_state);
    let fee_cfg = FeeConfig::with_protocol_split(
        pool_before.trade_fee_rate as u64,
        pool_before.protocol_fee_rate as u64,
        pool_before.fund_fee_rate as u64,
        pool_before.creator_fee_rate as u64,
    )
    .unwrap();
    let tax_0 = TransferFeeConfig::new(500, 1_000).unwrap();

    // Small-input ZapIn (amount_in = 10 -> uncapped fee = 1, net_in = 9):
    let small_quote = solve_zap_in(
        10,
        pool_before.vault_0_amount,
        pool_before.vault_1_amount,
        pool_before.lp_supply,
        &fee_cfg,
        &tax_0,
    )
    .unwrap();
    assert!(small_quote.lp_minted > 0);
    assert_eq!(small_quote.inbound_transfer_fee, 1);

    let pre_v1 = read_token_amount(&f.svm, &Address::new_from_array(pool_before.token_1_vault));
    let mut clk = f.svm.get_sysvar::<Clock>();
    clk.unix_timestamp += 20;
    clk.slot += 10;
    f.svm.set_sysvar::<Clock>(&clk);

    let ix_small = build_zap_in_ix(
        &user.pubkey(),
        &f.pool_state,
        &u0,
        &ulp,
        &pool_before,
        ZapInIx::new(0, 10, small_quote.lp_minted),
    );
    let meta_small = send_tx(&mut f.svm, &user, &[], &[ix_small]);
    let ev_small = extract_zap_event(&meta_small);

    let pool_mid = read_pool_state(&f.svm, &f.pool_state);
    let post_v1 = read_token_amount(&f.svm, &Address::new_from_array(pool_mid.token_1_vault));
    assert_eq!(post_v1, pre_v1, "Vault 1 must see 0 delta on side-0 ZapIn");
    assert_eq!(read_token_amount(&f.svm, &ulp), small_quote.lp_minted);
    assert_eq!(pool_mid.lp_supply, small_quote.new_lp_supply);
    assert_eq!(
        read_mint_supply(&f.svm, &f.lp_mint) + MINIMUM_LIQUIDITY,
        pool_mid.lp_supply
    );
    assert_eq!(ev_small.lp_tokens_delta, small_quote.lp_minted);
    assert_eq!(ev_small.virtual_swap_amount, small_quote.swap_amount);
    assert_eq!(ev_small.post_reserve_0, small_quote.new_reserve_in);
    assert_eq!(ev_small.post_reserve_1, small_quote.new_reserve_out);
    assert_eq!(ev_small.transfer_fee, small_quote.inbound_transfer_fee);

    // Verify TWAP advanced on ZapIn
    let (_, twap_mid) = read_extended_pool_state(&f.svm, &f.pool_state);
    assert_eq!(twap_mid.observation_cardinality, 2);

    // Capped Token-2022 TransferFeeConfig case:
    // amount_in = 100_000 -> uncapped fee = 5_000 > maximum_fee (1_000), so actual fee = 1_000, net = 99_000.
    let cap_in = 100_000u64;
    let (r0_mid, r1_mid) = amm_math::effective_reserves(
        pool_mid.vault_0_amount,
        pool_mid.protocol_fees_token_0,
        pool_mid.fund_fees_token_0,
        pool_mid.creator_fees_token_0,
    )
    .and_then(|r0| {
        amm_math::effective_reserves(
            pool_mid.vault_1_amount,
            pool_mid.protocol_fees_token_1,
            pool_mid.fund_fees_token_1,
            pool_mid.creator_fees_token_1,
        )
        .map(|r1| (r0, r1))
    })
    .unwrap();

    let cap_quote =
        solve_zap_in(cap_in, r0_mid, r1_mid, pool_mid.lp_supply, &fee_cfg, &tax_0).unwrap();
    assert_eq!(cap_quote.inbound_transfer_fee, 1_000);
    assert_eq!(cap_quote.net_amount_in, 99_000);

    let pre_lp_user = read_token_amount(&f.svm, &ulp);
    let pre_v1_cap = read_token_amount(&f.svm, &Address::new_from_array(pool_mid.token_1_vault));

    let ix_cap = build_zap_in_ix(
        &user.pubkey(),
        &f.pool_state,
        &u0,
        &ulp,
        &pool_mid,
        ZapInIx::new(0, cap_in, cap_quote.lp_minted),
    );
    let meta_cap = send_tx(&mut f.svm, &user, &[], &[ix_cap]);
    let ev_cap = extract_zap_event(&meta_cap);

    let pool_after = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(
        read_token_amount(&f.svm, &Address::new_from_array(pool_after.token_1_vault)),
        pre_v1_cap
    );
    assert_eq!(
        read_token_amount(&f.svm, &ulp) - pre_lp_user,
        cap_quote.lp_minted
    );
    assert_eq!(pool_after.lp_supply, cap_quote.new_lp_supply);
    assert_eq!(
        pool_after.protocol_fees_token_0 - pool_mid.protocol_fees_token_0,
        cap_quote.virtual_swap.protocol_fee
    );
    assert_eq!(
        pool_after.fund_fees_token_0 - pool_mid.fund_fees_token_0,
        cap_quote.virtual_swap.fund_fee
    );
    assert_eq!(
        pool_after.creator_fees_token_0 - pool_mid.creator_fees_token_0,
        cap_quote.virtual_swap.creator_fee
    );
    assert_eq!(
        ev_cap.swap_fee_charged,
        cap_quote.virtual_swap.trade_fee
            + cap_quote.virtual_swap.protocol_fee
            + cap_quote.virtual_swap.fund_fee
    );
    assert_eq!(
        ev_cap.protocol_and_fund_fee,
        cap_quote.virtual_swap.protocol_fee + cap_quote.virtual_swap.fund_fee
    );
    assert_eq!(ev_cap.creator_fee, cap_quote.virtual_swap.creator_fee);
    assert_eq!(ev_cap.transfer_fee, 1_000);
    assert_eq!(ev_cap.post_reserve_0, cap_quote.new_reserve_in);
    assert_eq!(ev_cap.post_reserve_1, cap_quote.new_reserve_out);
    assert_eq!(ev_cap.post_lp_supply, cap_quote.new_lp_supply);

    // Ensure u1 stays untouched.
    assert_eq!(read_token_amount(&f.svm, &u1), 1_000_000);
}

/// Test 2: Headline Blueprint §2.3 benchmark in LiteSVM:
/// $10,000 single-sided ZapIn into $200,000 TVL ($100k / $100k, 6 decimals, 0.25% swap fee,
/// 2%/2% Token-2022 transfer taxes) vs two-transfer external router (`SwapBaseIn + Deposit`),
/// verifying `>= +2.0%` (`+2.06%`) more LP shares minted, exact `ZapEvent` fields, and
/// Vault B raw balance 0 delta.
#[test]
fn test_blueprint_section_2_3_zap_benchmark_litesvm() {
    let decimals_scale = 1_000_000u64;
    let init_amount = 100_000 * decimals_scale; // $100,000 each -> $200,000 TVL
                                                // Token-2022 200 bps = 2.00%, uncapped (u64::MAX).
                                                // Note: Initialize takes gross amounts, so to land exact $100k/$100k net reserves in vaults,
                                                // use `amm_math::calculate_inverse_transfer_fee(init_amount, 200 bps)`!
    let tax = TransferFeeConfig::new(200, u64::MAX).unwrap();
    let gross_init = amm_math::calculate_inverse_transfer_fee(init_amount, &tax)
        .unwrap()
        .gross_amount;

    // Pool 1: Native single-transfer ZapIn
    let mut f_native = ZapPoolFixture::new(
        true,
        true,
        200,
        u64::MAX,
        200,
        u64::MAX,
        2_500, // 0.25% swap fee
        0,
        0,
        0,
        0,
        gross_init,
        gross_init,
    );
    let pool_native_pre = read_pool_state(&f_native.svm, &f_native.pool_state);
    // Verify initial reserves are at least $100k/$100k (exact or +0/+1 rounding dust from 2% inverse).
    let r0_pre = pool_native_pre.vault_0_amount;
    let r1_pre = pool_native_pre.vault_1_amount;
    let lp_pre = pool_native_pre.lp_supply;
    assert_eq!(r0_pre, init_amount);
    assert_eq!(r1_pre, init_amount);

    let zap_in_amount = 10_000 * decimals_scale; // $10,000 single-sided Token 0
    let (user_nat, u0_nat, _u1_nat, ulp_nat) = f_native.setup_user(zap_in_amount, 0);

    let fee_cfg = FeeConfig::new(2_500, 0, 0, 0).unwrap();
    let expected_native =
        solve_zap_in(zap_in_amount, r0_pre, r1_pre, lp_pre, &fee_cfg, &tax).unwrap();

    let v1_before = read_token_amount(
        &f_native.svm,
        &Address::new_from_array(pool_native_pre.token_1_vault),
    );
    let ix_zap = build_zap_in_ix(
        &user_nat.pubkey(),
        &f_native.pool_state,
        &u0_nat,
        &ulp_nat,
        &pool_native_pre,
        ZapInIx::new(0, zap_in_amount, expected_native.lp_minted),
    );
    let meta_zap = send_tx(&mut f_native.svm, &user_nat, &[], &[ix_zap]);
    let ev_zap = extract_zap_event(&meta_zap);

    let pool_native_post = read_pool_state(&f_native.svm, &f_native.pool_state);
    let v1_after = read_token_amount(
        &f_native.svm,
        &Address::new_from_array(pool_native_post.token_1_vault),
    );
    assert_eq!(
        v1_after, v1_before,
        "Vault B raw balance must have exact 0 delta"
    );

    let native_lp_minted = read_token_amount(&f_native.svm, &ulp_nat);
    assert_eq!(native_lp_minted, expected_native.lp_minted);
    assert_eq!(
        ev_zap,
        ZapEvent {
            pool_state: f_native.pool_state.to_bytes(),
            user: user_nat.pubkey().to_bytes(),
            gross_token_amount: zap_in_amount,
            net_token_amount: expected_native.net_amount_in,
            virtual_swap_amount: expected_native.swap_amount,
            virtual_counterparty_amount: expected_native.virtual_paired_out,
            lp_tokens_delta: expected_native.lp_minted,
            swap_fee_charged: expected_native.virtual_swap.trade_fee,
            protocol_and_fund_fee: 0,
            creator_fee: 0,
            transfer_fee: expected_native.inbound_transfer_fee,
            post_reserve_0: expected_native.new_reserve_in,
            post_reserve_1: expected_native.new_reserve_out,
            post_lp_supply: expected_native.new_lp_supply,
            timestamp: ev_zap.timestamp,
            slot: ev_zap.slot,
            zap_direction: 0,
            token_side: 0,
            reserved: [0; 6],
        }
    );

    // Pool 2: Identical pool executing two-transfer external router (`SwapBaseIn` + `Deposit`)
    let mut f_ext = ZapPoolFixture::new(
        true,
        true,
        200,
        u64::MAX,
        200,
        u64::MAX,
        2_500,
        0,
        0,
        0,
        0,
        gross_init,
        gross_init,
    );
    let pool_ext_pre = read_pool_state(&f_ext.svm, &f_ext.pool_state);
    let (user_ext, u0_ext, u1_ext, ulp_ext) = f_ext.setup_user(zap_in_amount, 0);

    let ext_sim = simulate_external_router_zap_in(
        zap_in_amount,
        pool_ext_pre.vault_0_amount,
        pool_ext_pre.vault_1_amount,
        pool_ext_pre.lp_supply,
        &fee_cfg,
        &tax,
        &tax,
    )
    .unwrap();

    // Leg 1: SwapBaseIn (`swap_gross_in` of Token 0 -> Token 1 into user_ext's Token 1 account)
    let ix_swap = build_swap_base_in_ix(
        &user_ext.pubkey(),
        &f_ext.pool_state,
        &u0_ext,
        &u1_ext,
        true,
        &pool_ext_pre,
        None,
        SwapBaseInIx::new(ext_sim.swap_gross_in, 1, 0, 0, 0),
    );
    let meta_swap = send_tx(&mut f_ext.svm, &user_ext, &[], &[ix_swap]);

    // Leg 2: Deposit (`ext_sim.lp_minted` LP using remaining Token 0 and received Token 1)
    let pool_ext_mid = read_pool_state(&f_ext.svm, &f_ext.pool_state);
    let rem_u0 = read_token_amount(&f_ext.svm, &u0_ext);
    let got_u1 = read_token_amount(&f_ext.svm, &u1_ext);
    assert_eq!(rem_u0, ext_sim.deposit_gross_in);
    assert_eq!(got_u1, ext_sim.helper_paired_received);

    let ix_dep = build_deposit_ix(
        &user_ext.pubkey(),
        &f_ext.pool_state,
        &u0_ext,
        &u1_ext,
        &ulp_ext,
        &pool_ext_mid,
        DepositIx::new(ext_sim.lp_minted, rem_u0, got_u1, 0, 0),
    );
    let meta_dep = send_tx(&mut f_ext.svm, &user_ext, &[], &[ix_dep]);

    let ext_lp_minted = read_token_amount(&f_ext.svm, &ulp_ext);
    assert_eq!(ext_lp_minted, ext_sim.lp_minted);

    let native_share_ppm =
        mul_div_floor(native_lp_minted as u128, 1_000_000, lp_pre as u128).unwrap();
    let ext_share_ppm = mul_div_floor(ext_lp_minted as u128, 1_000_000, lp_pre as u128).unwrap();
    let gain_bps = mul_div_floor(
        (native_lp_minted - ext_lp_minted) as u128,
        10_000,
        ext_lp_minted as u128,
    )
    .unwrap();

    assert_eq!(native_share_ppm, 47_795);
    assert_eq!(ext_share_ppm, 46_828);
    assert!(
        gain_bps >= 200,
        "expected >= +2.0% gain, got {gain_bps} bps"
    );
    assert_eq!(gain_bps, 206); // +2.06% exact!

    println!(
        "BENCHMARK_ZAP_IN: zap_cu={}, ext_swap_cu={}, ext_dep_cu={}, native_lp={}, ext_lp={}, gain_bps=+{}",
        meta_zap.compute_units_consumed,
        meta_swap.compute_units_consumed,
        meta_dep.compute_units_consumed,
        native_lp_minted,
        ext_lp_minted,
        gain_bps
    );
}

/// Test 3: Symmetric `ZapOut` in LiteSVM (both sides, with Token-2022 tax, verifying `ZapEvent`,
/// paired vault 0 delta, fee bucket increments, fee claim solvency, and exact slippage boundary
/// `min_out = actual_net_out` vs `actual_net_out + 1 -> 6026`).
#[test]
fn test_zap_out_both_sides_t22_tax_fee_buckets_and_slippage_boundary() {
    let mut f = ZapPoolFixture::new(
        true,
        true,
        150, // 1.5% on Token 0
        u64::MAX,
        250, // 2.5% on Token 1
        u64::MAX,
        2_500,   // 0.25% swap fee
        120_000, // 12% of trade fee -> protocol
        80_000,  // 8% of trade fee -> fund
        500,     // 0.05% independent creator fee
        1,       // TWAP enabled
        50_000_000,
        80_000_000,
    );

    let (user, u0, u1, ulp) = f.setup_user(10_000_000, 10_000_000);
    // Give user LP tokens via ZapIn on side 0 first.
    let pool0 = read_pool_state(&f.svm, &f.pool_state);
    let fee_cfg = FeeConfig::with_protocol_split(
        pool0.trade_fee_rate as u64,
        pool0.protocol_fee_rate as u64,
        pool0.fund_fee_rate as u64,
        pool0.creator_fee_rate as u64,
    )
    .unwrap();
    let tax0 = TransferFeeConfig::new(150, u64::MAX).unwrap();
    let tax1 = TransferFeeConfig::new(250, u64::MAX).unwrap();

    let zi = solve_zap_in(
        5_000_000,
        pool0.vault_0_amount,
        pool0.vault_1_amount,
        pool0.lp_supply,
        &fee_cfg,
        &tax0,
    )
    .unwrap();
    let ix_zi = build_zap_in_ix(
        &user.pubkey(),
        &f.pool_state,
        &u0,
        &ulp,
        &pool0,
        ZapInIx::new(0, 5_000_000, zi.lp_minted),
    );
    send_tx(&mut f.svm, &user, &[], &[ix_zi]);

    let user_lp = read_token_amount(&f.svm, &ulp);
    assert_eq!(user_lp, zi.lp_minted);

    // ZapOut half to Token 0 (output_side = 0; paired = Token 1)
    let burn_0 = user_lp / 2;
    let pool_before_0 = read_pool_state(&f.svm, &f.pool_state);
    let (r0_b0, r1_b0) = (
        pool_before_0.vault_0_amount
            - pool_before_0.protocol_fees_token_0
            - pool_before_0.fund_fees_token_0
            - pool_before_0.creator_fees_token_0,
        pool_before_0.vault_1_amount
            - pool_before_0.protocol_fees_token_1
            - pool_before_0.fund_fees_token_1
            - pool_before_0.creator_fees_token_1,
    );
    let zo_0 = solve_zap_out(
        burn_0,
        r0_b0,
        r1_b0,
        pool_before_0.lp_supply,
        &fee_cfg,
        &tax0,
    )
    .unwrap();

    // Exact slippage boundary: min_out = actual_net_out + 1 MUST revert 6026
    let ix_bad_slip = build_zap_out_ix(
        &user.pubkey(),
        &f.pool_state,
        &u0,
        &ulp,
        &pool_before_0,
        ZapOutIx::new(0, burn_0, zo_0.net_amount_out + 1),
    );
    let err_slip = send_tx_expect_err(&mut f.svm, &user, &[], &[ix_bad_slip]);
    assert_custom_err(err_slip, ProtocolError::SlippageExceeded);

    // Exact slippage boundary: min_out = actual_net_out MUST succeed
    let pre_u0 = read_token_amount(&f.svm, &u0);
    let pre_v1 = read_token_amount(
        &f.svm,
        &Address::new_from_array(pool_before_0.token_1_vault),
    );
    let mut clk = f.svm.get_sysvar::<Clock>();
    clk.unix_timestamp += 20;
    clk.slot += 15;
    f.svm.set_sysvar::<Clock>(&clk);

    let ix_zo_0 = build_zap_out_ix(
        &user.pubkey(),
        &f.pool_state,
        &u0,
        &ulp,
        &pool_before_0,
        ZapOutIx::new(0, burn_0, zo_0.net_amount_out),
    );
    let meta_zo_0 = send_tx(&mut f.svm, &user, &[], &[ix_zo_0]);
    let ev_zo_0 = extract_zap_event(&meta_zo_0);

    let pool_after_0 = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(
        read_token_amount(&f.svm, &Address::new_from_array(pool_after_0.token_1_vault)),
        pre_v1,
        "Paired Vault 1 must have 0 delta on output_side=0 ZapOut"
    );
    assert_eq!(read_token_amount(&f.svm, &u0) - pre_u0, zo_0.net_amount_out);
    assert_eq!(pool_after_0.lp_supply, zo_0.new_lp_supply);
    assert_eq!(
        read_mint_supply(&f.svm, &f.lp_mint) + MINIMUM_LIQUIDITY,
        pool_after_0.lp_supply
    );
    // Fee buckets incremented on PAIRED side (Token 1)
    assert_eq!(
        pool_after_0.protocol_fees_token_1 - pool_before_0.protocol_fees_token_1,
        zo_0.protocol_fee_paired
    );
    assert_eq!(
        pool_after_0.fund_fees_token_1 - pool_before_0.fund_fees_token_1,
        zo_0.fund_fee_paired
    );
    assert_eq!(
        pool_after_0.creator_fees_token_1 - pool_before_0.creator_fees_token_1,
        zo_0.creator_fee_paired
    );
    assert_eq!(ev_zo_0.zap_direction, 1);
    assert_eq!(ev_zo_0.token_side, 0);
    assert_eq!(ev_zo_0.gross_token_amount, zo_0.gross_amount_out);
    assert_eq!(ev_zo_0.net_token_amount, zo_0.net_amount_out);
    assert_eq!(ev_zo_0.virtual_swap_amount, zo_0.withdrawn_paired);
    assert_eq!(ev_zo_0.virtual_counterparty_amount, zo_0.swapped_desired);
    assert_eq!(ev_zo_0.lp_tokens_delta, burn_0);
    assert_eq!(
        ev_zo_0.swap_fee_charged,
        zo_0.trade_fee_paired + zo_0.protocol_fee_paired + zo_0.fund_fee_paired
    );
    assert_eq!(
        ev_zo_0.protocol_and_fund_fee,
        zo_0.protocol_fee_paired + zo_0.fund_fee_paired
    );
    assert_eq!(ev_zo_0.creator_fee, zo_0.creator_fee_paired);
    assert_eq!(ev_zo_0.transfer_fee, zo_0.outbound_transfer_fee);
    assert_eq!(ev_zo_0.post_reserve_0, zo_0.new_reserve_desired);
    assert_eq!(ev_zo_0.post_reserve_1, zo_0.new_reserve_paired);
    assert_eq!(ev_zo_0.post_lp_supply, zo_0.new_lp_supply);

    // ZapOut remaining LP to Token 1 (output_side = 1; paired = Token 0)
    let burn_1 = read_token_amount(&f.svm, &ulp);
    let (r0_b1, r1_b1) = (
        pool_after_0.vault_0_amount
            - pool_after_0.protocol_fees_token_0
            - pool_after_0.fund_fees_token_0
            - pool_after_0.creator_fees_token_0,
        pool_after_0.vault_1_amount
            - pool_after_0.protocol_fees_token_1
            - pool_after_0.fund_fees_token_1
            - pool_after_0.creator_fees_token_1,
    );
    let zo_1 = solve_zap_out(
        burn_1,
        r1_b1,
        r0_b1,
        pool_after_0.lp_supply,
        &fee_cfg,
        &tax1,
    )
    .unwrap();

    let pre_u1 = read_token_amount(&f.svm, &u1);
    let pre_v0 = read_token_amount(&f.svm, &Address::new_from_array(pool_after_0.token_0_vault));
    let ix_zo_1 = build_zap_out_ix(
        &user.pubkey(),
        &f.pool_state,
        &u1,
        &ulp,
        &pool_after_0,
        ZapOutIx::new(1, burn_1, zo_1.net_amount_out),
    );
    let meta_zo_1 = send_tx(&mut f.svm, &user, &[], &[ix_zo_1]);
    let ev_zo_1 = extract_zap_event(&meta_zo_1);

    let pool_after_1 = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(
        read_token_amount(&f.svm, &Address::new_from_array(pool_after_1.token_0_vault)),
        pre_v0,
        "Paired Vault 0 must have 0 delta on output_side=1 ZapOut"
    );
    assert_eq!(read_token_amount(&f.svm, &u1) - pre_u1, zo_1.net_amount_out);
    assert_eq!(read_token_amount(&f.svm, &ulp), 0);
    // Fee buckets incremented on PAIRED side (Token 0)
    assert_eq!(
        pool_after_1.protocol_fees_token_0 - pool_after_0.protocol_fees_token_0,
        zo_1.protocol_fee_paired
    );
    assert_eq!(
        pool_after_1.fund_fees_token_0 - pool_after_0.fund_fees_token_0,
        zo_1.fund_fee_paired
    );
    assert_eq!(
        pool_after_1.creator_fees_token_0 - pool_after_0.creator_fees_token_0,
        zo_1.creator_fee_paired
    );
    assert_eq!(ev_zo_1.zap_direction, 1);
    assert_eq!(ev_zo_1.token_side, 1);
    assert_eq!(ev_zo_1.post_reserve_0, zo_1.new_reserve_paired);
    assert_eq!(ev_zo_1.post_reserve_1, zo_1.new_reserve_desired);

    // Verify accrued protocol, fund, and creator fees on both sides are cleanly claimable!
    let proto_0_ata = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.protocol_owner.pubkey(),
        &f.mint_0,
        &f.prog_0,
        None,
        0,
        6,
    );
    let proto_1_ata = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.protocol_owner.pubkey(),
        &f.mint_1,
        &f.prog_1,
        None,
        0,
        6,
    );
    let fund_0_ata = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.fund_owner.pubkey(),
        &f.mint_0,
        &f.prog_0,
        None,
        0,
        6,
    );
    let fund_1_ata = create_ata_and_fund(
        &mut f.svm,
        &f.payer,
        &f.fund_owner.pubkey(),
        &f.mint_1,
        &f.prog_1,
        None,
        0,
        6,
    );

    let ix_claim_pf = build_collect_protocol_and_fund_fees_ix(
        &f.ops_authority.pubkey(),
        &f.amm_config,
        &f.pool_state,
        &pool_after_1,
        &proto_0_ata,
        &proto_1_ata,
        &fund_0_ata,
        &fund_1_ata,
        amm_abi::CollectProtocolAndFundFeesIx::new(0, u64::MAX, u64::MAX, 0, 0),
    );
    send_tx(&mut f.svm, &f.ops_authority, &[], &[ix_claim_pf]);

    let pool_after_pf = read_pool_state(&f.svm, &f.pool_state);
    let ix_claim_creator = build_collect_creator_fee_permissionless_ix(
        &f.payer.pubkey(),
        &f.pool_state,
        &pool_after_pf,
        &f.creator_0,
        &f.creator_1,
    );
    send_tx(&mut f.svm, &f.payer, &[], &[ix_claim_creator]);

    let pool_final = read_pool_state(&f.svm, &f.pool_state);
    assert_eq!(pool_final.protocol_fees_token_0, 0);
    assert_eq!(pool_final.protocol_fees_token_1, 0);
    assert_eq!(pool_final.fund_fees_token_0, 0);
    assert_eq!(pool_final.fund_fees_token_1, 0);
    assert_eq!(pool_final.creator_fees_token_0, 0);
    assert_eq!(pool_final.creator_fees_token_1, 0);
    assert_eq!(pool_final.vault_0_amount, zo_1.new_reserve_paired);
    assert_eq!(pool_final.vault_1_amount, zo_1.new_reserve_desired);

    println!(
        "BENCHMARK_ZAP_OUT: side0_cu={}, side1_cu={}",
        meta_zo_0.compute_units_consumed, meta_zo_1.compute_units_consumed
    );
}

/// Test 4: `ZapIn` slippage boundary (`min_lp_out = lp_minted` vs `lp_minted + 1 -> 6026`)
/// and `0x08` / `0x01` / `0x04` pool status gates for `ZapIn` & `ZapOut`
/// (while sovereign `Withdraw` continues to succeed under `0x08`).
#[test]
fn test_zap_slippage_boundary_and_status_gates() {
    let mut f = ZapPoolFixture::new(
        false, false, 0, 0, 0, 0, 2_500, 120_000, 80_000, 500, 0, 20_000_000, 20_000_000,
    );
    let (user, u0, u1, ulp) = f.setup_user(5_000_000, 5_000_000);
    let pool0 = read_pool_state(&f.svm, &f.pool_state);
    let fee_cfg = FeeConfig::with_protocol_split(
        pool0.trade_fee_rate as u64,
        pool0.protocol_fee_rate as u64,
        pool0.fund_fee_rate as u64,
        pool0.creator_fee_rate as u64,
    )
    .unwrap();

    // ZapIn side 1 quote
    let zi_quote = solve_zap_in(
        1_000_000,
        pool0.vault_1_amount,
        pool0.vault_0_amount,
        pool0.lp_supply,
        &fee_cfg,
        &TransferFeeConfig::NONE,
    )
    .unwrap();

    // Slippage boundary: min_lp_out = lp_minted + 1 -> 6026
    let ix_slip_fail = build_zap_in_ix(
        &user.pubkey(),
        &f.pool_state,
        &u1,
        &ulp,
        &pool0,
        ZapInIx::new(1, 1_000_000, zi_quote.lp_minted + 1),
    );
    assert_custom_err(
        send_tx_expect_err(&mut f.svm, &user, &[], &[ix_slip_fail]),
        ProtocolError::SlippageExceeded,
    );

    // Exact slippage boundary: min_lp_out = lp_minted -> succeeds
    let ix_slip_ok = build_zap_in_ix(
        &user.pubkey(),
        &f.pool_state,
        &u1,
        &ulp,
        &pool0,
        ZapInIx::new(1, 1_000_000, zi_quote.lp_minted),
    );
    send_tx(&mut f.svm, &user, &[], &[ix_slip_ok]);
    assert_eq!(read_token_amount(&f.svm, &ulp), zi_quote.lp_minted);

    // Status 0x01 (DISABLE_DEPOSIT): ZapIn -> 6013 (PoolDepositsDisabled), ZapOut -> allowed
    send_tx(
        &mut f.svm,
        &f.ops_authority,
        &[],
        &[build_update_pool_status_ix(
            &f.ops_authority.pubkey(),
            &f.amm_config,
            &f.pool_state,
            STATUS_DISABLE_DEPOSIT,
        )],
    );
    let pool_s1 = read_pool_state(&f.svm, &f.pool_state);
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_in_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_s1,
                ZapInIx::new(0, 100_000, 1),
            )],
        ),
        ProtocolError::PoolDepositsDisabled,
    );

    // Status 0x04 (DISABLE_SWAP): ZapIn -> 6015 (PoolSwapsDisabled), ZapOut -> 6015
    send_tx(
        &mut f.svm,
        &f.ops_authority,
        &[],
        &[build_update_pool_status_ix(
            &f.ops_authority.pubkey(),
            &f.amm_config,
            &f.pool_state,
            STATUS_DISABLE_SWAP,
        )],
    );
    let pool_s4 = read_pool_state(&f.svm, &f.pool_state);
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_in_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_s4,
                ZapInIx::new(0, 100_000, 1),
            )],
        ),
        ProtocolError::PoolSwapsDisabled,
    );
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_out_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_s4,
                ZapOutIx::new(0, 10_000, 1),
            )],
        ),
        ProtocolError::PoolSwapsDisabled,
    );

    // Status 0x08 (EMERGENCY_WITHDRAW_ONLY): ZapIn -> 6015, ZapOut -> 6015, Withdraw -> succeeds!
    send_tx(
        &mut f.svm,
        &f.ops_authority,
        &[],
        &[build_update_pool_status_ix(
            &f.ops_authority.pubkey(),
            &f.amm_config,
            &f.pool_state,
            STATUS_EMERGENCY_WITHDRAW_ONLY,
        )],
    );
    let pool_s8 = read_pool_state(&f.svm, &f.pool_state);
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_in_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_s8,
                ZapInIx::new(0, 100_000, 1),
            )],
        ),
        ProtocolError::PoolSwapsDisabled,
    );
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_out_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_s8,
                ZapOutIx::new(0, 10_000, 1),
            )],
        ),
        ProtocolError::PoolSwapsDisabled,
    );

    // Sovereign proportional Withdraw MUST still succeed under 0x08!
    send_tx(
        &mut f.svm,
        &user,
        &[],
        &[build_withdraw_ix(
            &user.pubkey(),
            &f.pool_state,
            &u0,
            &u1,
            &ulp,
            &pool_s8,
            WithdrawIx::new(10_000, 1, 1, 0, 0),
        )],
    );
}

/// Test 5: Hard `VirtualZapDisabledOnHookPool (6052)` rejection for both `ZapIn` and `ZapOut`
/// on a pool whose `PoolState.token_program_flags` has `TOKEN_0_HAS_ACTIVE_HOOK` (`0x10`)
/// or `TOKEN_1_HAS_ACTIVE_HOOK` (`0x20`) set.
#[test]
fn test_zap_hard_rejects_active_transfer_hook_pools_6052() {
    for hook_flag in [
        token_program_flags::TOKEN_0_HAS_ACTIVE_HOOK,
        token_program_flags::TOKEN_1_HAS_ACTIVE_HOOK,
    ] {
        let mut f = ZapPoolFixture::new(
            false, false, 0, 0, 0, 0, 2_500, 120_000, 80_000, 500, 0, 10_000_000, 10_000_000,
        );
        let (user, u0, u1, ulp) = f.setup_user(1_000_000, 1_000_000);

        // First ZapIn cleanly to give user LP shares for the ZapOut check.
        let pool_clean = read_pool_state(&f.svm, &f.pool_state);
        send_tx(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_in_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_clean,
                ZapInIx::new(0, 100_000, 1),
            )],
        );

        // Mutate PoolState account in LiteSVM to set the active hook bit (`0x10` or `0x20`).
        let mut acc = f.svm.get_account(&f.pool_state).unwrap();
        let pool_mut = PoolState::from_bytes_mut(&mut acc.data).unwrap();
        pool_mut.token_program_flags |= hook_flag;
        f.svm.set_account(f.pool_state, acc).unwrap();

        let pool_hook = read_pool_state(&f.svm, &f.pool_state);
        assert_ne!(
            pool_hook.token_program_flags & token_program_flags::ANY_ACTIVE_HOOK_MASK,
            0
        );

        // Both sides of ZapIn and ZapOut MUST revert with VirtualZapDisabledOnHookPool (6052).
        for (side, tok_acc) in [(0u8, u0), (1u8, u1)] {
            assert_custom_err(
                send_tx_expect_err(
                    &mut f.svm,
                    &user,
                    &[],
                    &[build_zap_in_ix(
                        &user.pubkey(),
                        &f.pool_state,
                        &tok_acc,
                        &ulp,
                        &pool_hook,
                        ZapInIx::new(side, 50_000, 1),
                    )],
                ),
                ProtocolError::VirtualZapDisabledOnHookPool,
            );
            assert_custom_err(
                send_tx_expect_err(
                    &mut f.svm,
                    &user,
                    &[],
                    &[build_zap_out_ix(
                        &user.pubkey(),
                        &f.pool_state,
                        &tok_acc,
                        &ulp,
                        &pool_hook,
                        ZapOutIx::new(side, 10_000, 1),
                    )],
                ),
                ProtocolError::VirtualZapDisabledOnHookPool,
            );
        }
    }
}

fn pool_effective_reserves_for_test(pool: &PoolState) -> (u64, u64) {
    let r0 = amm_math::effective_reserves(
        pool.vault_0_amount,
        pool.protocol_fees_token_0,
        pool.fund_fees_token_0,
        pool.creator_fees_token_0,
    )
    .unwrap();
    let r1 = amm_math::effective_reserves(
        pool.vault_1_amount,
        pool.protocol_fees_token_1,
        pool.fund_fees_token_1,
        pool.creator_fees_token_1,
    )
    .unwrap();
    (r0, r1)
}

#[test]
fn zap_in_and_zap_out_succeed_with_preexisting_lp_supply_discrepancy() {
    // Initialize a valid pool with Token-2022 transfer fee (200 bps, capped at 50_000) +
    // protocol / fund / creator fees.
    let mut f = ZapPoolFixture::new(
        true, false, 200, 50_000, 0, 0, 2_500,   // 0.25% swap fee
        120_000, // 12% of trade fee -> protocol
        80_000,  // 8% of trade fee -> fund
        500,     // 0.05% independent creator fee
        0, 50_000_000, 50_000_000,
    );

    let pool_init = read_pool_state(&f.svm, &f.pool_state);
    let creator_lp = derive_ata(&f.payer.pubkey(), &SPL_TOKEN_ID, &f.lp_mint);
    let direct_burn = 500_000u64;

    // LP holder executes a direct SPL BurnChecked on part of their LP tokens, creating a legitimate
    // pre-existing supply discrepancy (`lp_mint.supply + MINIMUM_LIQUIDITY < pool.lp_supply`).
    send_tx(
        &mut f.svm,
        &f.payer,
        &[],
        &[ix_spl_burn_checked(
            &creator_lp,
            &f.lp_mint,
            &f.payer.pubkey(),
            direct_burn,
            pool_init.lp_decimals,
        )],
    );

    let pool_pre_in = read_pool_state(&f.svm, &f.pool_state);
    let mint_supply_pre_in = read_mint_supply(&f.svm, &f.lp_mint);
    assert_eq!(pool_pre_in.lp_supply, pool_init.lp_supply);
    assert!(mint_supply_pre_in + MINIMUM_LIQUIDITY < pool_pre_in.lp_supply);
    let discrepancy = pool_pre_in.lp_supply - (mint_supply_pre_in + MINIMUM_LIQUIDITY);
    assert_eq!(discrepancy, direct_burn);

    let (user, u0, _u1, ulp) = f.setup_user(20_000_000, 0);
    let fee_cfg = FeeConfig::with_protocol_split(
        pool_pre_in.trade_fee_rate as u64,
        pool_pre_in.protocol_fee_rate as u64,
        pool_pre_in.fund_fee_rate as u64,
        pool_pre_in.creator_fee_rate as u64,
    )
    .unwrap();
    let tax0 = TransferFeeConfig::new(200, 50_000).unwrap();

    // 1. ZapIn with pre-existing discrepancy:
    let (r0_pre_in, r1_pre_in) = pool_effective_reserves_for_test(&pool_pre_in);
    let zap_in_amount = 5_000_000u64;
    let zi = solve_zap_in(
        zap_in_amount,
        r0_pre_in,
        r1_pre_in,
        pool_pre_in.lp_supply,
        &fee_cfg,
        &tax0,
    )
    .unwrap();

    // SlippageExceeded (6026) at expected_lp + 1
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_in_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_pre_in,
                ZapInIx::new(0, zap_in_amount, zi.lp_minted + 1),
            )],
        ),
        ProtocolError::SlippageExceeded,
    );

    let pre_v1_in = read_token_amount(&f.svm, &Address::new_from_array(pool_pre_in.token_1_vault));
    let meta_in = send_tx(
        &mut f.svm,
        &user,
        &[],
        &[build_zap_in_ix(
            &user.pubkey(),
            &f.pool_state,
            &u0,
            &ulp,
            &pool_pre_in,
            ZapInIx::new(0, zap_in_amount, zi.lp_minted),
        )],
    );
    let ev_in = extract_zap_event(&meta_in);

    let pool_post_in = read_pool_state(&f.svm, &f.pool_state);
    let mint_supply_post_in = read_mint_supply(&f.svm, &f.lp_mint);
    assert_eq!(mint_supply_post_in - mint_supply_pre_in, zi.lp_minted);
    assert_eq!(pool_post_in.lp_supply, zi.new_lp_supply);
    assert_eq!(
        pool_post_in.lp_supply - (mint_supply_post_in + MINIMUM_LIQUIDITY),
        discrepancy,
        "ZapIn must preserve pre-existing LP supply discrepancy"
    );
    assert_eq!(
        read_token_amount(&f.svm, &Address::new_from_array(pool_post_in.token_1_vault)),
        pre_v1_in,
        "Counterparty vault must have 0 delta on ZapIn"
    );
    let (r0_post_in, r1_post_in) = pool_effective_reserves_for_test(&pool_post_in);
    assert_eq!(r0_post_in, zi.new_reserve_in);
    assert_eq!(r1_post_in, zi.new_reserve_out);
    assert_eq!(
        ev_in,
        ZapEvent {
            pool_state: f.pool_state.to_bytes(),
            user: user.pubkey().to_bytes(),
            gross_token_amount: zap_in_amount,
            net_token_amount: zi.net_amount_in,
            virtual_swap_amount: zi.swap_amount,
            virtual_counterparty_amount: zi.virtual_paired_out,
            lp_tokens_delta: zi.lp_minted,
            swap_fee_charged: zi.virtual_swap.trade_fee
                + zi.virtual_swap.protocol_fee
                + zi.virtual_swap.fund_fee,
            protocol_and_fund_fee: zi.virtual_swap.protocol_fee + zi.virtual_swap.fund_fee,
            creator_fee: zi.virtual_swap.creator_fee,
            transfer_fee: zi.inbound_transfer_fee,
            post_reserve_0: r0_post_in,
            post_reserve_1: r1_post_in,
            post_lp_supply: zi.new_lp_supply,
            timestamp: ev_in.timestamp,
            slot: ev_in.slot,
            zap_direction: 0,
            token_side: 0,
            reserved: [0; 6],
        }
    );

    // 2. ZapOut with pre-existing discrepancy (half of user's LP tokens -> side 0):
    let user_lp = read_token_amount(&f.svm, &ulp);
    let lp_burn = user_lp / 2;
    let zo = solve_zap_out(
        lp_burn,
        r0_post_in,
        r1_post_in,
        pool_post_in.lp_supply,
        &fee_cfg,
        &tax0,
    )
    .unwrap();

    // SlippageExceeded (6026) at expected_net + 1
    assert_custom_err(
        send_tx_expect_err(
            &mut f.svm,
            &user,
            &[],
            &[build_zap_out_ix(
                &user.pubkey(),
                &f.pool_state,
                &u0,
                &ulp,
                &pool_post_in,
                ZapOutIx::new(0, lp_burn, zo.net_amount_out + 1),
            )],
        ),
        ProtocolError::SlippageExceeded,
    );

    let pre_u0 = read_token_amount(&f.svm, &u0);
    let pre_v1_out =
        read_token_amount(&f.svm, &Address::new_from_array(pool_post_in.token_1_vault));
    let meta_out = send_tx(
        &mut f.svm,
        &user,
        &[],
        &[build_zap_out_ix(
            &user.pubkey(),
            &f.pool_state,
            &u0,
            &ulp,
            &pool_post_in,
            ZapOutIx::new(0, lp_burn, zo.net_amount_out),
        )],
    );
    let ev_out = extract_zap_event(&meta_out);

    let pool_post_out = read_pool_state(&f.svm, &f.pool_state);
    let mint_supply_post_out = read_mint_supply(&f.svm, &f.lp_mint);
    assert_eq!(mint_supply_post_in - mint_supply_post_out, lp_burn);
    assert_eq!(pool_post_out.lp_supply, zo.new_lp_supply);
    assert_eq!(
        pool_post_out.lp_supply - (mint_supply_post_out + MINIMUM_LIQUIDITY),
        discrepancy,
        "ZapOut must preserve pre-existing LP supply discrepancy"
    );
    assert_eq!(read_token_amount(&f.svm, &u0) - pre_u0, zo.net_amount_out);
    assert_eq!(
        read_token_amount(
            &f.svm,
            &Address::new_from_array(pool_post_out.token_1_vault)
        ),
        pre_v1_out,
        "Paired vault must have 0 delta on ZapOut"
    );
    let (r0_post_out, r1_post_out) = pool_effective_reserves_for_test(&pool_post_out);
    assert_eq!(r0_post_out, zo.new_reserve_desired);
    assert_eq!(r1_post_out, zo.new_reserve_paired);
    assert_eq!(
        ev_out,
        ZapEvent {
            pool_state: f.pool_state.to_bytes(),
            user: user.pubkey().to_bytes(),
            gross_token_amount: zo.gross_amount_out,
            net_token_amount: zo.net_amount_out,
            virtual_swap_amount: zo.withdrawn_paired,
            virtual_counterparty_amount: zo.swapped_desired,
            lp_tokens_delta: lp_burn,
            swap_fee_charged: zo.trade_fee_paired + zo.protocol_fee_paired + zo.fund_fee_paired,
            protocol_and_fund_fee: zo.protocol_fee_paired + zo.fund_fee_paired,
            creator_fee: zo.creator_fee_paired,
            transfer_fee: zo.outbound_transfer_fee,
            post_reserve_0: r0_post_out,
            post_reserve_1: r1_post_out,
            post_lp_supply: zo.new_lp_supply,
            timestamp: ev_out.timestamp,
            slot: ev_out.slot,
            zap_direction: 1,
            token_side: 0,
            reserved: [0; 6],
        }
    );

    // 3. ZapOut into a MemoTransfer + TransferFeeConfig destination with trailing [READ] SPL_MEMO_ID:
    let memo_dst = Keypair::new();
    let memo_dst_len = ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN + 5;
    let memo_dst_rent = f.svm.get_sysvar::<Rent>().minimum_balance(memo_dst_len);
    send_tx(
        &mut f.svm,
        &user,
        &[&memo_dst],
        &[
            create_account_ix(
                &user.pubkey(),
                &memo_dst.pubkey(),
                memo_dst_rent,
                memo_dst_len as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &memo_dst.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &memo_dst.pubkey(),
                &f.mint_0,
                &user.pubkey(),
            ),
            ix_t22_enable_memo_transfer(&memo_dst.pubkey(), &user.pubkey()),
        ],
    );

    let lp_burn_memo = read_token_amount(&f.svm, &ulp);
    let zo_memo = solve_zap_out(
        lp_burn_memo,
        r0_post_out,
        r1_post_out,
        pool_post_out.lp_supply,
        &fee_cfg,
        &tax0,
    )
    .unwrap();

    // Without trailing SPL_MEMO_ID, Token-2022 TransferChecked fails with Custom(36) (NoMemo).
    let err_no_memo = send_tx_expect_err(
        &mut f.svm,
        &user,
        &[],
        &[build_zap_out_ix(
            &user.pubkey(),
            &f.pool_state,
            &memo_dst.pubkey(),
            &ulp,
            &pool_post_out,
            ZapOutIx::new(0, lp_burn_memo, zo_memo.net_amount_out),
        )],
    );
    assert!(
        matches!(
            err_no_memo.err,
            TransactionError::InstructionError(_, InstructionError::Custom(36))
        ),
        "expected Custom(36) NoMemo without SPL_MEMO_ID, got {:?}",
        err_no_memo.err
    );

    // With trailing [READ] SPL_MEMO_ID, ZapOut emits memo CPI and succeeds cleanly!
    let pre_v1_memo = read_token_amount(
        &f.svm,
        &Address::new_from_array(pool_post_out.token_1_vault),
    );
    let meta_memo = send_tx(
        &mut f.svm,
        &user,
        &[],
        &[build_zap_out_ix_with_extra(
            &user.pubkey(),
            &f.pool_state,
            &memo_dst.pubkey(),
            &ulp,
            &pool_post_out,
            ZapOutIx::new(0, lp_burn_memo, zo_memo.net_amount_out),
            &[AccountMeta::new_readonly(SPL_MEMO_ID, false)],
        )],
    );
    let ev_memo = extract_zap_event(&meta_memo);

    let pool_final = read_pool_state(&f.svm, &f.pool_state);
    let mint_supply_final = read_mint_supply(&f.svm, &f.lp_mint);
    assert_eq!(mint_supply_post_out - mint_supply_final, lp_burn_memo);
    assert_eq!(pool_final.lp_supply, zo_memo.new_lp_supply);
    assert_eq!(
        pool_final.lp_supply - (mint_supply_final + MINIMUM_LIQUIDITY),
        discrepancy
    );
    assert_eq!(
        read_token_amount(&f.svm, &memo_dst.pubkey()),
        zo_memo.net_amount_out
    );
    assert_eq!(
        read_token_amount(&f.svm, &Address::new_from_array(pool_final.token_1_vault)),
        pre_v1_memo
    );
    let (r0_final, r1_final) = pool_effective_reserves_for_test(&pool_final);
    assert_eq!(r0_final, zo_memo.new_reserve_desired);
    assert_eq!(r1_final, zo_memo.new_reserve_paired);
    assert_eq!(ev_memo.net_token_amount, zo_memo.net_amount_out);
    assert_eq!(ev_memo.transfer_fee, zo_memo.outbound_transfer_fee);
    assert_eq!(ev_memo.post_lp_supply, zo_memo.new_lp_supply);
}
