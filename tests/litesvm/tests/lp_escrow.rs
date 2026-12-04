use amm_abi::{
    decode_cpi_event, AmmConfig, AmmEvent, ClaimLockedFeeIx, CollectExcessLamportsIx,
    ExcessLamportsSweptEvent, FeeClaimEvent, InitializeAmmConfigIx, InitializeIx, LockLpIx,
    LpEscrowState, LpLockEvent, PoolState, ProtocolError, SwapBaseInIx, U128Le, UnlockVestedLpIx,
    CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED, EVENT_AUTHORITY_SEED,
    LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES, LP_ESCROW_SEED, LP_ESCROW_VAULT_SEED,
    STATUS_DISABLE_WITHDRAW, STATUS_EMERGENCY_WITHDRAW_ONLY, ZERO_PUBKEY,
};
use amm_math::{effective_reserves, isqrt_u256, mul_div_floor_u256, Q64, U256};
use litesvm::{types::TransactionMetadata, LiteSVM};
use solana_account::Account;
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
    build_initialize_amm_config_ix, build_initialize_ix, build_swap_base_in_ix,
    build_update_pool_status_ix, build_withdraw_ix, build_withdraw_ix_with_extra,
    create_account_ix, create_ata_and_fund, create_spl_account, create_spl_mint,
    create_t22_account, create_t22_mint_with_transfer_fee, decode_events_from_meta,
    derive_amm_config_pda, derive_ata, derive_canonical_pool_pda, derive_event_authority_pda,
    derive_pool_authority_pda, ix_initialize_account3, ix_initialize_immutable_owner,
    ix_transfer_checked, read_amm_config, read_pool_state, read_token_amount, seed_spl_native_mint,
    seed_token_2022_native_mint, seed_universal_amm_program_data, send_tx, send_tx_expect_err,
    setup_svm_with_both_programs, ACCOUNT_IMMUTABLE_OWNER_LEN,
    ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN, BASE_ACCOUNT_LEN, NATIVE_MINT_ID, SPL_MEMO_ID,
    SPL_TOKEN_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_ID, TOKEN_2022_NATIVE_MINT_ID,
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

fn set_clock_timestamp(svm: &mut LiteSVM, unix_timestamp: i64) {
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = unix_timestamp;
    clock.slot = clock.slot.saturating_add(1);
    svm.set_sysvar::<Clock>(&clock);
}

fn pool_sqrt_k(pool: &PoolState) -> u128 {
    let r0 = effective_reserves(
        pool.vault_0_amount,
        pool.protocol_fees_token_0,
        pool.fund_fees_token_0,
        pool.creator_fees_token_0,
    )
    .unwrap();
    let r1 = effective_reserves(
        pool.vault_1_amount,
        pool.protocol_fees_token_1,
        pool.fund_fees_token_1,
        pool.creator_fees_token_1,
    )
    .unwrap();
    let prod = (r0 as u128).checked_mul(r1 as u128).unwrap();
    isqrt_u256(U256::from_u128(prod))
        .as_u128()
        .expect("sqrt_k fits u128")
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
    clmm_position: Option<&Address>,
) -> Instruction {
    let (lp_escrow, _) = derive_lp_escrow_pda(pool_state, fee_key_mint);
    let (escrow_lp_vault, _) = derive_escrow_lp_vault_pda(&lp_escrow);
    let (event_authority, _) = derive_lp_escrow_event_authority_pda();
    let program_id = Address::new_from_array(lp_escrow::ID);

    let mut accounts = vec![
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
    ];
    if let Some(pos) = clmm_position {
        accounts.push(AccountMeta::new_readonly(*pos, false));
    }

    Instruction {
        program_id,
        accounts,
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

struct EscrowPoolFixture {
    svm: LiteSVM,
    universal_amm_id: Address,
    lp_escrow_id: Address,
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
    creator_0: Address,
    creator_1: Address,
    creator_lp: Address,
}

impl EscrowPoolFixture {
    #[allow(clippy::too_many_arguments)]
    fn new(
        is_t22_0: bool,
        is_t22_1: bool,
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
        let ops_authority = Keypair::new();
        let protocol_owner = Keypair::new();
        let fund_owner = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&ops_authority.pubkey(), 10 * LAMPORTS_PER_SOL)
            .unwrap();
        svm.airdrop(&fund_owner.pubkey(), LAMPORTS_PER_SOL).unwrap();
        set_clock_timestamp(&mut svm, 1_780_000_000);

        let (amm_config, _) = derive_amm_config_pda(0);
        seed_universal_amm_program_data(&mut svm, Some(&ops_authority.pubkey()));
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
                create_t22_mint_with_transfer_fee(&mut svm, &payer, &payer.pubkey(), 6, 0, 0)
            } else {
                create_spl_mint(&mut svm, &payer, &payer.pubkey(), 6)
            };
            let kb = if is_t22_1 {
                create_t22_mint_with_transfer_fee(&mut svm, &payer, &payer.pubkey(), 6, 0, 0)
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
            if is_t22_0 == is_t22_1 {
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

        let mint_0 = m0_kp.pubkey();
        let mint_1 = m1_kp.pubkey();
        let (pool_state, _) = derive_canonical_pool_pda(0, &amm_config, &mint_0, &mint_1, 0);

        let creator_0 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &mint_0,
            &p0,
            Some(&payer),
            init_0.saturating_mul(10_000),
            6,
        );
        let creator_1 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &mint_1,
            &p1,
            Some(&payer),
            init_1.saturating_mul(10_000),
            6,
        );
        let lp_mint = universal_amm_litesvm_tests::derive_lp_mint_pda(&pool_state).0;
        let creator_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);

        let init_ix = build_initialize_ix(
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
        );
        send_tx(&mut svm, &payer, &[], &[init_ix]);

        Self {
            svm,
            universal_amm_id,
            lp_escrow_id,
            payer,
            ops_authority,
            protocol_owner,
            fund_owner,
            amm_config,
            mint_0,
            mint_1,
            prog_0: p0,
            prog_1: p1,
            pool_state,
            creator_0,
            creator_1,
            creator_lp,
        }
    }

    fn lock_lp_as_payer(
        &mut self,
        nft_program: &Address,
        args: LockLpIx,
    ) -> (Keypair, Address, Address, Address, TransactionMetadata) {
        let pool = read_pool_state(&self.svm, &self.pool_state);
        let lp_mint = Address::new_from_array(pool.lp_mint);
        let fee_key_mint = Keypair::new();

        let (lp_escrow, _) = derive_lp_escrow_pda(&self.pool_state, &fee_key_mint.pubkey());
        let (escrow_lp_vault, _) = derive_escrow_lp_vault_pda(&lp_escrow);

        // Pre-allocate fee_key_token_account owned by nft_program (with ImmutableOwner when Token-2022)
        // so LockLp initializes it as a 1-of-1 NFT holder account.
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
            &lp_mint,
            nft_program,
            args,
            None,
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

    fn compound_pool_4x(&mut self) {
        let initial_sqrt_k = pool_sqrt_k(&read_pool_state(&self.svm, &self.pool_state));
        let target_sqrt_k = initial_sqrt_k * 4;
        let mut iter = 0usize;
        while pool_sqrt_k(&read_pool_state(&self.svm, &self.pool_state)) < target_sqrt_k {
            assert!(iter < 120, "failed to compound pool 4x within 120 pairs");
            let pool = read_pool_state(&self.svm, &self.pool_state);
            let r0 = pool.vault_0_amount;
            let ix_01 = build_swap_base_in_ix(
                &self.payer.pubkey(),
                &self.pool_state,
                &self.creator_0,
                &self.creator_1,
                true,
                &pool,
                None,
                SwapBaseInIx::new(r0 * 15, 1, 0, 0, 0),
            );
            send_tx(&mut self.svm, &self.payer, &[], &[ix_01]);

            let pool_mid = read_pool_state(&self.svm, &self.pool_state);
            let r1_mid = pool_mid.vault_1_amount;
            let ix_10 = build_swap_base_in_ix(
                &self.payer.pubkey(),
                &self.pool_state,
                &self.creator_1,
                &self.creator_0,
                false,
                &pool_mid,
                None,
                SwapBaseInIx::new(r1_mid * 15, 1, 0, 0, 0),
            );
            send_tx(&mut self.svm, &self.payer, &[], &[ix_10]);
            iter += 1;
        }
    }
}

fn decode_all_events(meta: &TransactionMetadata) -> Vec<AmmEvent> {
    let mut events = decode_events_from_meta(meta);
    // Also ensure nothing failed decoding
    for outer in &meta.inner_instructions {
        for inner in outer {
            if inner.instruction.data.len() >= 16
                && inner.instruction.data[0..8] == amm_abi::EVENT_IX_TAG_LE
            {
                let _ = decode_cpi_event(&inner.instruction.data).expect("valid CPI event");
            }
        }
    }
    if events.is_empty() {
        events = Vec::new();
    }
    events
}

// ── 1. LockLp Permanent & Schedule Validation ────────────────────────────────

#[test]
fn lock_lp_permanent_and_schedule_validation() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        2_500,
        120_000,
        80_000,
        1_000,
        3,
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let locker_lp_before = read_token_amount(&fx.svm, &fx.creator_lp);
    let lock_amount = locker_lp_before / 2;
    let now = fx.svm.get_sysvar::<Clock>().unix_timestamp;

    // 1a. Permanent lock (`lock_mode = 0`, `vesting_beneficiary = 0`) with Token-2022 NFT mint.
    let (fee_key_mint, fee_key_acc, lp_escrow, escrow_lp_vault, meta) = fx.lock_lp_as_payer(
        &TOKEN_2022_ID,
        LockLpIx::new(0, lock_amount, 0, 0, ZERO_PUBKEY),
    );

    assert_eq!(
        read_token_amount(&fx.svm, &fx.creator_lp),
        locker_lp_before - lock_amount
    );
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), lock_amount);
    assert_eq!(read_token_amount(&fx.svm, &fee_key_acc), 1);

    // FeeKeyNft mint: supply == 1, decimals == 0, mint_authority == None (tag 0),
    // and Token-2022 fee_key_acc carries ImmutableOwner TLV (`ext = 7` at 166..170).
    let nft_mint_acc = fx.svm.get_account(&fee_key_mint.pubkey()).unwrap();
    assert_eq!(
        u32::from_le_bytes(nft_mint_acc.data[0..4].try_into().unwrap()),
        0
    );
    assert_eq!(
        u64::from_le_bytes(nft_mint_acc.data[36..44].try_into().unwrap()),
        1
    );
    assert_eq!(nft_mint_acc.data[44], 0);
    let fee_acc_data = fx.svm.get_account(&fee_key_acc).unwrap().data;
    assert_eq!(&fee_acc_data[166..170], &[7, 0, 0, 0]);

    let escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(escrow.lock_mode, 0);
    assert_eq!(escrow.initial_locked_lp, lock_amount);
    assert_eq!(escrow.current_locked_lp, lock_amount);
    assert_eq!(escrow.unlocked_vested_lp, 0);
    assert_eq!(escrow.cliff_timestamp, i64::MAX);
    assert_eq!(escrow.end_timestamp, i64::MAX);
    assert_eq!(escrow.vesting_beneficiary, ZERO_PUBKEY);
    assert!(escrow.locked_sqrt_k_principal.to_u128() > 0);

    let events = decode_all_events(&meta);
    assert_eq!(
        events,
        vec![AmmEvent::LpLock(LpLockEvent {
            pool_state: fx.pool_state.to_bytes(),
            lp_escrow: lp_escrow.to_bytes(),
            fee_key_mint: fee_key_mint.pubkey().to_bytes(),
            actor: fx.payer.pubkey().to_bytes(),
            lp_amount_delta: lock_amount,
            remaining_locked_lp: lock_amount,
            start_timestamp: now,
            cliff_timestamp: i64::MAX,
            end_timestamp: i64::MAX,
            timestamp: now,
            slot: fx.svm.get_sysvar::<Clock>().slot,
            action: 0,
            lock_mode: 0,
            reserved: [0; 6],
        })]
    );

    // 1b. UnlockVestedLp on Permanent lock MUST revert with LockIsPermanent (6070).
    let pool = read_pool_state(&fx.svm, &fx.pool_state);
    let unlock_perm_ix = build_unlock_vested_lp_ix(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &fx.creator_lp,
        &Address::new_from_array(pool.lp_mint),
        u64::MAX,
    );
    let err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[unlock_perm_ix]);
    assert_custom_err(err, ProtocolError::LockIsPermanent);

    // 1c. lock_mode >= 2 MUST revert with InvalidVestingSchedule (6072) per AR-M1-004.
    let bad_mint = Keypair::new();
    let bad_fee_acc = Keypair::new();
    let mut raw_lock_mode_2 = LockLpIx::new(0, 1_000, now + 100, now + 200, [9u8; 32]).encode();
    raw_lock_mode_2[1] = 2; // legacy M1 invalid lock_mode
    let mut bad_ix = build_lock_lp_ix(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &bad_mint.pubkey(),
        &bad_fee_acc.pubkey(),
        &fx.creator_lp,
        &Address::new_from_array(pool.lp_mint),
        &SPL_TOKEN_ID,
        LockLpIx::new(0, 1_000, 0, 0, ZERO_PUBKEY),
        None,
    );
    bad_ix.data = raw_lock_mode_2.to_vec();
    let err_mode2 = send_tx_expect_err(&mut fx.svm, &fx.payer, &[&bad_mint], &[bad_ix]);
    assert_custom_err(err_mode2, ProtocolError::InvalidVestingSchedule);
}

// ── 2. Cliff & Linear Vesting Unlock Progression ─────────────────────────────

#[test]
fn cliff_and_linear_vesting_unlock_progression() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        2_500,
        120_000,
        80_000,
        1_000,
        3,
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let beneficiary = Keypair::new();
    fx.svm
        .airdrop(&beneficiary.pubkey(), LAMPORTS_PER_SOL)
        .unwrap();
    let pool = read_pool_state(&fx.svm, &fx.pool_state);
    let lp_mint = Address::new_from_array(pool.lp_mint);
    let ben_lp_ata = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &beneficiary.pubkey(),
        &lp_mint,
        &SPL_TOKEN_ID,
        None,
        0,
        pool.lp_decimals,
    );

    let start = fx.svm.get_sysvar::<Clock>().unix_timestamp;
    let cliff = start + 1_000;
    let end = start + 5_000;
    let lock_amount = 100_000_000u64;

    let (_fee_mint, _fee_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(1, lock_amount, cliff, end, beneficiary.pubkey().to_bytes()),
    );

    // Before cliff: reverts VestingCliffNotReached (6071).
    set_clock_timestamp(&mut fx.svm, cliff - 1);
    let pre_cliff_ix = build_unlock_vested_lp_ix(
        &beneficiary.pubkey(),
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &ben_lp_ata,
        &lp_mint,
        u64::MAX,
    );
    let err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[&beneficiary], &[pre_cliff_ix]);
    assert_custom_err(err, ProtocolError::VestingCliffNotReached);

    // At 60% elapsed (`start + 3_000`): unlocks exact 60% = 60_000_000.
    set_clock_timestamp(&mut fx.svm, start + 3_000);
    let mid_ix = build_unlock_vested_lp_ix(
        &beneficiary.pubkey(),
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &ben_lp_ata,
        &lp_mint,
        u64::MAX,
    );
    let mid_meta = send_tx(&mut fx.svm, &fx.payer, &[&beneficiary], &[mid_ix]);
    assert_eq!(read_token_amount(&fx.svm, &ben_lp_ata), 60_000_000);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), 40_000_000);
    let mid_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(mid_escrow.unlocked_vested_lp, 60_000_000);
    assert_eq!(mid_escrow.current_locked_lp, 40_000_000);
    assert!(matches!(
        decode_all_events(&mid_meta).as_slice(),
        [AmmEvent::LpLock(ev)] if ev.action == 1 && ev.lock_mode == 1 && ev.lp_amount_delta == 60_000_000
    ));

    // After end_timestamp: unlocks remaining 40_000_000 -> total 100_000_000.
    set_clock_timestamp(&mut fx.svm, end + 100);
    let final_ix = build_unlock_vested_lp_ix(
        &beneficiary.pubkey(),
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &ben_lp_ata,
        &lp_mint,
        u64::MAX,
    );
    send_tx(&mut fx.svm, &fx.payer, &[&beneficiary], &[final_ix]);
    assert_eq!(read_token_amount(&fx.svm, &ben_lp_ata), lock_amount);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), 0);
    let final_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(final_escrow.unlocked_vested_lp, lock_amount);
    assert_eq!(final_escrow.current_locked_lp, 0);
    assert_eq!(final_escrow.locked_sqrt_k_principal.to_u128(), 0);
}

// ── 3. Transferable FeeKeyNft & Compounding Fee Claim ────────────────────────

#[test]
fn transferable_fee_key_nft_claims_compounding_fees_preserving_principal() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        40_000, // 4% compounding swap fee
        0,
        0,
        0,
        3,
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let lock_amount = 500_000_000u64;
    let (fee_key_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(0, lock_amount, 0, 0, ZERO_PUBKEY),
    );
    let initial_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
    let locked_principal_sqrt_k = initial_escrow.locked_sqrt_k_principal.to_u128();

    // Compound pool fees via real swaps.
    for _ in 0..10 {
        let pool = read_pool_state(&fx.svm, &fx.pool_state);
        let ix1 = build_swap_base_in_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &fx.creator_0,
            &fx.creator_1,
            true,
            &pool,
            None,
            SwapBaseInIx::new(pool.vault_0_amount * 10, 1, 0, 0, 0),
        );
        send_tx(&mut fx.svm, &fx.payer, &[], &[ix1]);
        let pool2 = read_pool_state(&fx.svm, &fx.pool_state);
        let ix2 = build_swap_base_in_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &fx.creator_1,
            &fx.creator_0,
            false,
            &pool2,
            None,
            SwapBaseInIx::new(pool2.vault_1_amount * 10, 1, 0, 0, 0),
        );
        send_tx(&mut fx.svm, &fx.payer, &[], &[ix2]);
    }

    // Transfer 1-of-1 FeeKeyNft to a new holder.
    let new_holder = Keypair::new();
    fx.svm
        .airdrop(&new_holder.pubkey(), LAMPORTS_PER_SOL)
        .unwrap();
    let new_holder_nft_acc = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &new_holder.pubkey(),
        &fee_key_mint.pubkey(),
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
            &fee_key_mint.pubkey(),
            &new_holder_nft_acc,
            &fx.payer.pubkey(),
            1,
            0,
        )],
    );

    let new_holder_0 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &new_holder.pubkey(),
        &fx.mint_0,
        &fx.prog_0,
        None,
        0,
        6,
    );
    let new_holder_1 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &new_holder.pubkey(),
        &fx.mint_1,
        &fx.prog_1,
        None,
        0,
        6,
    );

    let pool = read_pool_state(&fx.svm, &fx.pool_state);
    // Original locker is rejected (`InvalidFeeKeyNftHolder = 6073`).
    let stolen_claim_ix = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pool,
        &fx.creator_0,
        &fx.creator_1,
        u64::MAX,
    );
    let err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[stolen_claim_ix]);
    assert_custom_err(err, ProtocolError::InvalidFeeKeyNftHolder);

    // New holder claims accrued compounding fees cleanly.
    let claim_ix = build_claim_locked_fee_ix(
        &new_holder.pubkey(),
        &new_holder_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pool,
        &new_holder_0,
        &new_holder_1,
        u64::MAX,
    );
    let claim_meta = send_tx(&mut fx.svm, &fx.payer, &[&new_holder], &[claim_ix]);

    let fee_0 = read_token_amount(&fx.svm, &new_holder_0);
    let fee_1 = read_token_amount(&fx.svm, &new_holder_1);
    assert!(
        fee_0 > 0 && fee_1 > 0,
        "must claim positive compounding fees"
    );

    let post_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(
        post_escrow.locked_sqrt_k_principal.to_u128(),
        locked_principal_sqrt_k,
        "locked_sqrt_k_principal must never decrease on ClaimLockedFee"
    );
    assert!(post_escrow.current_locked_lp < lock_amount);

    let post_pool = read_pool_state(&fx.svm, &fx.pool_state);
    let post_sqrt_k = pool_sqrt_k(&post_pool);
    let retained_principal_sqrt_k =
        (post_escrow.current_locked_lp as u128) * post_sqrt_k / (post_pool.lp_supply as u128);
    assert!(
        retained_principal_sqrt_k >= locked_principal_sqrt_k,
        "remaining locked LP shares must preserve >= 100% of locked_sqrt_k_principal"
    );

    assert!(matches!(
        decode_all_events(&claim_meta).as_slice(),
        [AmmEvent::FeeClaim(FeeClaimEvent {
            claim_kind: 0,
            amount_0_claimed,
            amount_1_claimed,
            recipient,
            ..
        })] if *amount_0_claimed == fee_0 && *amount_1_claimed == fee_1 && *recipient == new_holder.pubkey().to_bytes()
    ));
}

fn exact_both_tokens_fee(fg: u128, cp: u128, locked_lp: u64) -> u64 {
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

#[test]
fn claim_locked_fee_both_tokens_single_side_repeat_claim_and_principal_preservation() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        40_000,  // 4% swap fee
        120_000, // 12% protocol share
        80_000,  // 8% fund share
        1_000,   // 0.1% creator fee
        0,       // FeeCollectionMode::BothTokens
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let lock_amount = 500_000_000u64;
    let (fee_key_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(0, lock_amount, 0, 0, ZERO_PUBKEY),
    );
    let initial_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(initial_escrow.current_locked_lp, lock_amount);
    assert_eq!(initial_escrow.fee_growth_checkpoint_0_x64.to_u128(), 0);
    assert_eq!(initial_escrow.fee_growth_checkpoint_1_x64.to_u128(), 0);

    let recipient_0 = create_spl_account(&mut fx.svm, &fx.payer, &fx.mint_0, &fx.payer.pubkey());
    let recipient_1 = create_spl_account(&mut fx.svm, &fx.payer, &fx.mint_1, &fx.payer.pubkey());

    // 1. Side-0-only swaps -> accrue fee_growth_global_0_x64 only.
    for _ in 0..3 {
        let pool = read_pool_state(&fx.svm, &fx.pool_state);
        let ix = build_swap_base_in_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &fx.creator_0,
            &fx.creator_1,
            true,
            &pool,
            None,
            SwapBaseInIx::new(pool.vault_0_amount / 2, 1, 0, 0, 0),
        );
        send_tx(&mut fx.svm, &fx.payer, &[], &[ix]);
    }

    let pre_pool_a = read_pool_state(&fx.svm, &fx.pool_state);
    let fg0_a = pre_pool_a.fee_growth_global_0_x64.to_u128();
    let fg1_a = pre_pool_a.fee_growth_global_1_x64.to_u128();
    assert!(fg0_a > 0 && fg1_a == 0);
    let expected_0_a = exact_both_tokens_fee(fg0_a, 0, lock_amount);
    assert!(expected_0_a > 0);

    let claim_a = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pre_pool_a,
        &recipient_0.pubkey(),
        &recipient_1.pubkey(),
        u64::MAX,
    );
    let meta_a = send_tx(&mut fx.svm, &fx.payer, &[], &[claim_a]);
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_0.pubkey()),
        expected_0_a
    );
    assert_eq!(read_token_amount(&fx.svm, &recipient_1.pubkey()), 0);
    assert!(matches!(
        decode_all_events(&meta_a).as_slice(),
        [AmmEvent::FeeClaim(FeeClaimEvent {
            claim_kind: 0,
            amount_0_claimed,
            amount_1_claimed: 0,
            lp_fee_shares_burned: 0,
            recipient,
            ..
        })] if *amount_0_claimed == expected_0_a && *recipient == fx.payer.pubkey().to_bytes()
    ));

    let post_pool_a = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(post_pool_a.lp_supply, pre_pool_a.lp_supply);
    assert_eq!(
        pre_pool_a.vault_0_amount - post_pool_a.vault_0_amount,
        expected_0_a
    );
    assert_eq!(post_pool_a.vault_1_amount, pre_pool_a.vault_1_amount);

    let escrow_a = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(escrow_a.current_locked_lp, lock_amount);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), lock_amount);
    assert_eq!(escrow_a.claimed_fees_token_0, expected_0_a);
    assert_eq!(escrow_a.claimed_fees_token_1, 0);
    assert_eq!(escrow_a.fee_growth_checkpoint_0_x64.to_u128(), fg0_a);
    assert_eq!(escrow_a.fee_growth_checkpoint_1_x64.to_u128(), 0);

    // 2. Immediate repeat ClaimLockedFee MUST revert 6075 (ZeroClaimableLockedFees).
    let repeat_ix = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &post_pool_a,
        &recipient_0.pubkey(),
        &recipient_1.pubkey(),
        u64::MAX,
    );
    let repeat_err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[repeat_ix]);
    assert_custom_err(repeat_err, ProtocolError::ZeroClaimableLockedFees);
    assert_eq!(read_lp_escrow_state(&fx.svm, &lp_escrow), escrow_a);
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_0.pubkey()),
        expected_0_a
    );
    assert_eq!(read_token_amount(&fx.svm, &recipient_1.pubkey()), 0);

    // 3. Side-1-only swaps -> claim yields token_1 only.
    for _ in 0..3 {
        let pool = read_pool_state(&fx.svm, &fx.pool_state);
        let ix = build_swap_base_in_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &fx.creator_1,
            &fx.creator_0,
            false,
            &pool,
            None,
            SwapBaseInIx::new(pool.vault_1_amount / 2, 1, 0, 0, 0),
        );
        send_tx(&mut fx.svm, &fx.payer, &[], &[ix]);
    }

    let pre_pool_c = read_pool_state(&fx.svm, &fx.pool_state);
    let fg0_c = pre_pool_c.fee_growth_global_0_x64.to_u128();
    let fg1_c = pre_pool_c.fee_growth_global_1_x64.to_u128();
    assert_eq!(fg0_c, fg0_a);
    assert!(fg1_c > 0);
    let expected_1_c = exact_both_tokens_fee(fg1_c, 0, lock_amount);
    assert!(expected_1_c > 0);

    let claim_c = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pre_pool_c,
        &recipient_0.pubkey(),
        &recipient_1.pubkey(),
        u64::MAX,
    );
    let meta_c = send_tx(&mut fx.svm, &fx.payer, &[], &[claim_c]);
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_0.pubkey()),
        expected_0_a
    );
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_1.pubkey()),
        expected_1_c
    );
    assert!(matches!(
        decode_all_events(&meta_c).as_slice(),
        [AmmEvent::FeeClaim(FeeClaimEvent {
            claim_kind: 0,
            amount_0_claimed: 0,
            amount_1_claimed,
            lp_fee_shares_burned: 0,
            ..
        })] if *amount_1_claimed == expected_1_c
    ));

    let post_pool_c = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(post_pool_c.lp_supply, pre_pool_c.lp_supply);
    assert_eq!(post_pool_c.vault_0_amount, pre_pool_c.vault_0_amount);
    assert_eq!(
        pre_pool_c.vault_1_amount - post_pool_c.vault_1_amount,
        expected_1_c
    );

    let escrow_c = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(escrow_c.current_locked_lp, lock_amount);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), lock_amount);
    assert_eq!(escrow_c.claimed_fees_token_0, expected_0_a);
    assert_eq!(escrow_c.claimed_fees_token_1, expected_1_c);
    assert_eq!(escrow_c.fee_growth_checkpoint_0_x64.to_u128(), fg0_c);
    assert_eq!(escrow_c.fee_growth_checkpoint_1_x64.to_u128(), fg1_c);

    // 4. Transfer FeeKeyNft to new_holder -> both-side swaps -> new_holder claims & principal intact.
    let new_holder = Keypair::new();
    fx.svm
        .airdrop(&new_holder.pubkey(), LAMPORTS_PER_SOL)
        .unwrap();
    let new_holder_nft_acc = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &new_holder.pubkey(),
        &fee_key_mint.pubkey(),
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
            &fee_key_mint.pubkey(),
            &new_holder_nft_acc,
            &fx.payer.pubkey(),
            1,
            0,
        )],
    );

    let new_holder_0 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &new_holder.pubkey(),
        &fx.mint_0,
        &fx.prog_0,
        None,
        0,
        6,
    );
    let new_holder_1 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &new_holder.pubkey(),
        &fx.mint_1,
        &fx.prog_1,
        None,
        0,
        6,
    );

    let pool_sw0 = read_pool_state(&fx.svm, &fx.pool_state);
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
            &pool_sw0,
            None,
            SwapBaseInIx::new(pool_sw0.vault_0_amount / 2, 1, 0, 0, 0),
        )],
    );
    let pool_sw1 = read_pool_state(&fx.svm, &fx.pool_state);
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
            &pool_sw1,
            None,
            SwapBaseInIx::new(pool_sw1.vault_1_amount / 2, 1, 0, 0, 0),
        )],
    );

    let pre_pool_d = read_pool_state(&fx.svm, &fx.pool_state);
    let fg0_d = pre_pool_d.fee_growth_global_0_x64.to_u128();
    let fg1_d = pre_pool_d.fee_growth_global_1_x64.to_u128();
    let expected_0_d = exact_both_tokens_fee(fg0_d, fg0_c, lock_amount);
    let expected_1_d = exact_both_tokens_fee(fg1_d, fg1_c, lock_amount);
    assert!(expected_0_d > 0 && expected_1_d > 0);

    let claim_d = build_claim_locked_fee_ix(
        &new_holder.pubkey(),
        &new_holder_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pre_pool_d,
        &new_holder_0,
        &new_holder_1,
        u64::MAX,
    );
    let meta_d = send_tx(&mut fx.svm, &fx.payer, &[&new_holder], &[claim_d]);
    assert_eq!(read_token_amount(&fx.svm, &new_holder_0), expected_0_d);
    assert_eq!(read_token_amount(&fx.svm, &new_holder_1), expected_1_d);
    assert!(matches!(
        decode_all_events(&meta_d).as_slice(),
        [AmmEvent::FeeClaim(FeeClaimEvent {
            claim_kind: 0,
            amount_0_claimed,
            amount_1_claimed,
            lp_fee_shares_burned: 0,
            recipient,
            ..
        })] if *amount_0_claimed == expected_0_d
            && *amount_1_claimed == expected_1_d
            && *recipient == new_holder.pubkey().to_bytes()
    ));

    let post_pool_d = read_pool_state(&fx.svm, &fx.pool_state);
    assert_eq!(post_pool_d.lp_supply, pre_pool_d.lp_supply);
    assert_eq!(
        pre_pool_d.vault_0_amount - post_pool_d.vault_0_amount,
        expected_0_d
    );
    assert_eq!(
        pre_pool_d.vault_1_amount - post_pool_d.vault_1_amount,
        expected_1_d
    );

    let escrow_d = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(escrow_d.current_locked_lp, lock_amount);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), lock_amount);
    assert_eq!(escrow_d.claimed_fees_token_0, expected_0_a + expected_0_d);
    assert_eq!(escrow_d.claimed_fees_token_1, expected_1_c + expected_1_d);
    assert_eq!(escrow_d.fee_growth_checkpoint_0_x64.to_u128(), fg0_d);
    assert_eq!(escrow_d.fee_growth_checkpoint_1_x64.to_u128(), fg1_d);
}

#[test]
fn both_tokens_vesting_preserves_earned_fees_across_partial_and_final_unlocks_both_orders() {
    fn run_both_tokens_vesting_order(
        claim_before_unlock: bool,
        claim_during_vesting: bool,
    ) -> (u64, u64, u64, u64) {
        let mut fx = EscrowPoolFixture::new(
            false,
            false,
            40_000,  // 4% swap fee
            120_000, // 12% protocol
            80_000,  // 8% fund
            1_000,   // 0.1% creator
            0,       // FeeCollectionMode::BothTokens
            0,
            1_000_000_000,
            1_000_000_000,
        );

        let beneficiary = Keypair::new();
        let fee_owner = Keypair::new();
        fx.svm
            .airdrop(&beneficiary.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();
        fx.svm
            .airdrop(&fee_owner.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();

        let lp_mint = Address::new_from_array(read_pool_state(&fx.svm, &fx.pool_state).lp_mint);
        let ben_lp_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &beneficiary.pubkey(),
            &lp_mint,
            &SPL_TOKEN_ID,
            None,
            0,
            9,
        );
        let fee_0_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_owner.pubkey(),
            &fx.mint_0,
            &fx.prog_0,
            None,
            0,
            6,
        );
        let fee_1_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_owner.pubkey(),
            &fx.mint_1,
            &fx.prog_1,
            None,
            0,
            6,
        );

        let lock_amount = 500_000_000u64;
        let start = fx.svm.get_sysvar::<Clock>().unix_timestamp;
        let cliff = start + 100;
        let end = start + 1_000;
        let (fee_key_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
            &SPL_TOKEN_ID,
            LockLpIx::new(1, lock_amount, cliff, end, beneficiary.pubkey().to_bytes()),
        );

        // Transfer FeeKeyNft to distinct fee_owner so principal owner != fee owner.
        let fee_nft_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_owner.pubkey(),
            &fee_key_mint.pubkey(),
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
                &fee_key_mint.pubkey(),
                &fee_nft_ata,
                &fx.payer.pubkey(),
                1,
                0,
            )],
        );

        let accrue_both_sides = |fx: &mut EscrowPoolFixture| {
            let p0 = read_pool_state(&fx.svm, &fx.pool_state);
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
                    &p0,
                    None,
                    SwapBaseInIx::new(500_000_000, 1, 0, 0, 0),
                )],
            );
            let p1 = read_pool_state(&fx.svm, &fx.pool_state);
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
                    &p1,
                    None,
                    SwapBaseInIx::new(500_000_000, 1, 0, 0, 0),
                )],
            );
        };

        let do_claim = |fx: &mut EscrowPoolFixture| {
            let pool = read_pool_state(&fx.svm, &fx.pool_state);
            let ix = build_claim_locked_fee_ix(
                &fee_owner.pubkey(),
                &fee_nft_ata,
                &fx.pool_state,
                &lp_escrow,
                &escrow_lp_vault,
                &pool,
                &fee_0_ata,
                &fee_1_ata,
                u64::MAX,
            );
            send_tx(&mut fx.svm, &fx.payer, &[&fee_owner], &[ix]);
        };

        let do_unlock = |fx: &mut EscrowPoolFixture| {
            let ix = build_unlock_vested_lp_ix(
                &beneficiary.pubkey(),
                &fx.pool_state,
                &lp_escrow,
                &escrow_lp_vault,
                &ben_lp_ata,
                &lp_mint,
                u64::MAX,
            );
            send_tx(&mut fx.svm, &fx.payer, &[&beneficiary], &[ix]);
        };

        // Phase 1 swaps while 100% locked.
        accrue_both_sides(&mut fx);

        // Advance to 50% vesting (t = start + 500 -> unlock 250_000_000 LP).
        set_clock_timestamp(&mut fx.svm, start + 500);
        if claim_during_vesting {
            if claim_before_unlock {
                do_claim(&mut fx);
                do_unlock(&mut fx);
            } else {
                do_unlock(&mut fx);
                // Unlock crystallized phase-1 fees before reducing current_locked_lp.
                let after_unlock = read_lp_escrow_state(&fx.svm, &lp_escrow);
                let (p0, p1) = after_unlock.pending_both_tokens_fees();
                assert!(p0 > 0 && p1 > 0);
                do_claim(&mut fx);
            }
        } else {
            do_unlock(&mut fx);
        }

        let mid_ben_lp = read_token_amount(&fx.svm, &ben_lp_ata);
        assert_eq!(mid_ben_lp, lock_amount / 2);
        assert_eq!(
            read_lp_escrow_state(&fx.svm, &lp_escrow).current_locked_lp,
            lock_amount / 2
        );

        // Phase 2 swaps while remaining 50% is locked.
        accrue_both_sides(&mut fx);

        // Advance past full vesting (t = end + 10).
        set_clock_timestamp(&mut fx.svm, end + 10);
        if claim_during_vesting {
            if claim_before_unlock {
                do_claim(&mut fx);
                do_unlock(&mut fx);
                // Run extra post-unlock swaps: current_locked_lp == 0 MUST NOT accrue further fees.
                accrue_both_sides(&mut fx);
                let repeat_pool = read_pool_state(&fx.svm, &fx.pool_state);
                let repeat_ix = build_claim_locked_fee_ix(
                    &fee_owner.pubkey(),
                    &fee_nft_ata,
                    &fx.pool_state,
                    &lp_escrow,
                    &escrow_lp_vault,
                    &repeat_pool,
                    &fee_0_ata,
                    &fee_1_ata,
                    u64::MAX,
                );
                let err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[&fee_owner], &[repeat_ix]);
                assert_custom_err(err, ProtocolError::ZeroClaimableLockedFees);
            } else {
                do_unlock(&mut fx);
                let after_final = read_lp_escrow_state(&fx.svm, &lp_escrow);
                assert_eq!(after_final.current_locked_lp, 0);
                assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), 0);
                // Post-unlock swaps MUST NOT add to crystallized entitlement after current_locked_lp == 0.
                accrue_both_sides(&mut fx);
                do_claim(&mut fx);
            }
        } else {
            do_unlock(&mut fx);
            assert_eq!(
                read_lp_escrow_state(&fx.svm, &lp_escrow).current_locked_lp,
                0
            );
            accrue_both_sides(&mut fx);
            do_claim(&mut fx);
        }

        // Immediate post-claim repeat MUST revert 6075 and escrow vault stays empty.
        let post_pool = read_pool_state(&fx.svm, &fx.pool_state);
        let repeat_ix = build_claim_locked_fee_ix(
            &fee_owner.pubkey(),
            &fee_nft_ata,
            &fx.pool_state,
            &lp_escrow,
            &escrow_lp_vault,
            &post_pool,
            &fee_0_ata,
            &fee_1_ata,
            u64::MAX,
        );
        let err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[&fee_owner], &[repeat_ix]);
        assert_custom_err(err, ProtocolError::ZeroClaimableLockedFees);

        let final_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
        assert_eq!(final_escrow.current_locked_lp, 0);
        assert_eq!(final_escrow.pending_both_tokens_fees(), (0, 0));

        (
            mid_ben_lp,
            read_token_amount(&fx.svm, &ben_lp_ata),
            read_token_amount(&fx.svm, &fee_0_ata),
            read_token_amount(&fx.svm, &fee_1_ata),
        )
    }

    let order_a = run_both_tokens_vesting_order(true, true);
    let order_b = run_both_tokens_vesting_order(false, true);
    let delayed_b = run_both_tokens_vesting_order(false, false);

    assert_eq!(order_a.0, 250_000_000);
    assert_eq!(order_a.1, 500_000_000);
    assert_eq!(order_b.0, 250_000_000);
    assert_eq!(order_b.1, 500_000_000);
    assert_eq!(delayed_b.0, 250_000_000);
    assert_eq!(delayed_b.1, 500_000_000);

    assert!(order_a.2 > 0 && order_a.3 > 0);
    assert!(
        order_a.2.abs_diff(order_b.2) <= 1 && order_a.3.abs_diff(order_b.3) <= 1,
        "Claim->Unlock vs Unlock->Claim fees must match within 1 unit: {:?} vs {:?}",
        (order_a.2, order_a.3),
        (order_b.2, order_b.3)
    );
    assert!(
        order_a.2.abs_diff(delayed_b.2) <= 1 && order_a.3.abs_diff(delayed_b.3) <= 1,
        "Claim->Unlock vs delayed post-unlock Claim fees must match within 1 unit: {:?} vs {:?}",
        (order_a.2, order_a.3),
        (delayed_b.2, delayed_b.3)
    );
}

#[test]
fn claim_locked_fee_both_tokens_succeeds_with_surplus_lp_in_escrow_vault() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        40_000,  // 4% swap fee
        120_000, // 12% protocol
        80_000,  // 8% fund
        1_000,   // 0.1% creator
        0,       // FeeCollectionMode::BothTokens
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let beneficiary = Keypair::new();
    fx.svm
        .airdrop(&beneficiary.pubkey(), 2 * LAMPORTS_PER_SOL)
        .unwrap();
    let pool_init = read_pool_state(&fx.svm, &fx.pool_state);
    let lp_mint = Address::new_from_array(pool_init.lp_mint);
    let ben_lp_ata = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &beneficiary.pubkey(),
        &lp_mint,
        &SPL_TOKEN_ID,
        None,
        0,
        9,
    );

    let lock_amount = 400_000_000u64;
    let surplus_lp = 75_000_000u64;
    let start = fx.svm.get_sysvar::<Clock>().unix_timestamp;
    let (_fee_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(
            1,
            lock_amount,
            start + 100,
            start + 1_000,
            beneficiary.pubkey().to_bytes(),
        ),
    );

    // Directly transfer pre-existing surplus LP tokens into escrow_lp_vault.
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[ix_transfer_checked(
            &SPL_TOKEN_ID,
            &fx.creator_lp,
            &lp_mint,
            &escrow_lp_vault,
            &fx.payer.pubkey(),
            surplus_lp,
            pool_init.lp_decimals,
        )],
    );
    assert_eq!(
        read_token_amount(&fx.svm, &escrow_lp_vault),
        lock_amount + surplus_lp
    );

    // Accrue both-side swap fees.
    let p0 = read_pool_state(&fx.svm, &fx.pool_state);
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
            &p0,
            None,
            SwapBaseInIx::new(p0.vault_0_amount / 2, 1, 0, 0, 0),
        )],
    );
    let p1 = read_pool_state(&fx.svm, &fx.pool_state);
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
            &p1,
            None,
            SwapBaseInIx::new(p1.vault_1_amount / 2, 1, 0, 0, 0),
        )],
    );

    let pre_pool = read_pool_state(&fx.svm, &fx.pool_state);
    let fg0 = pre_pool.fee_growth_global_0_x64.to_u128();
    let fg1 = pre_pool.fee_growth_global_1_x64.to_u128();
    let expected_0 = exact_both_tokens_fee(fg0, 0, lock_amount);
    let expected_1 = exact_both_tokens_fee(fg1, 0, lock_amount);
    assert!(expected_0 > 0 && expected_1 > 0);

    let recipient_0 = create_spl_account(&mut fx.svm, &fx.payer, &fx.mint_0, &fx.payer.pubkey());
    let recipient_1 = create_spl_account(&mut fx.svm, &fx.payer, &fx.mint_1, &fx.payer.pubkey());

    // ClaimLockedFee MUST succeed even with surplus LP units in escrow_lp_vault,
    // leaving tracked current_locked_lp and surplus completely intact while paying exact fees.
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
    let meta = send_tx(&mut fx.svm, &fx.payer, &[], &[claim_ix]);
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_0.pubkey()),
        expected_0
    );
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_1.pubkey()),
        expected_1
    );
    assert!(matches!(
        decode_all_events(&meta).as_slice(),
        [AmmEvent::FeeClaim(FeeClaimEvent {
            claim_kind: 0,
            amount_0_claimed,
            amount_1_claimed,
            lp_fee_shares_burned: 0,
            ..
        })] if *amount_0_claimed == expected_0 && *amount_1_claimed == expected_1
    ));

    let post_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
    assert_eq!(post_escrow.current_locked_lp, lock_amount);
    assert_eq!(
        read_token_amount(&fx.svm, &escrow_lp_vault),
        lock_amount + surplus_lp
    );

    // Partial unlock + post-unlock swaps + final unlock + claim with surplus still intact.
    let p_mid_0 = read_pool_state(&fx.svm, &fx.pool_state);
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
            &p_mid_0,
            None,
            SwapBaseInIx::new(p_mid_0.vault_0_amount / 2, 1, 0, 0, 0),
        )],
    );
    let pre_unlock_pool = read_pool_state(&fx.svm, &fx.pool_state);
    let expected_mid_0 = exact_both_tokens_fee(
        pre_unlock_pool.fee_growth_global_0_x64.to_u128(),
        fg0,
        lock_amount,
    );
    assert!(expected_mid_0 > 0);

    set_clock_timestamp(&mut fx.svm, start + 1_000);
    let unlock_ix = build_unlock_vested_lp_ix(
        &beneficiary.pubkey(),
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &ben_lp_ata,
        &lp_mint,
        u64::MAX,
    );
    send_tx(&mut fx.svm, &fx.payer, &[&beneficiary], &[unlock_ix]);
    assert_eq!(read_token_amount(&fx.svm, &ben_lp_ata), lock_amount);
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), surplus_lp);

    let post_unlock_pool = read_pool_state(&fx.svm, &fx.pool_state);
    let claim_after_unlock = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &locker_nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &post_unlock_pool,
        &recipient_0.pubkey(),
        &recipient_1.pubkey(),
        u64::MAX,
    );
    send_tx(&mut fx.svm, &fx.payer, &[], &[claim_after_unlock]);
    assert_eq!(
        read_token_amount(&fx.svm, &recipient_0.pubkey()),
        expected_0 + expected_mid_0
    );
    assert_eq!(read_token_amount(&fx.svm, &escrow_lp_vault), surplus_lp);
}

#[test]
fn legacy_e877901_both_tokens_escrow_upgrades_safely_without_crediting_principal_as_fees() {
    // Reproduces an exact pre-flag e877901 LockLp BothTokens account (`version = 1`, `flags = 0`,
    // `locked_sqrt_k_principal = old_sqrt_k_principal > 0`) and verifies safe lazy in-place
    // migration across: (1) zero-accrual ClaimLockedFee revert, (2) Order A Claim->Unlock,
    // (3) Order B Unlock->Claim + post-unlock swaps, and (4) Compounding flag guard.
    fn setup_legacy_e877901_order(claim_first_mid: bool) -> (u64, u64, u64, u64) {
        let mut fx = EscrowPoolFixture::new(
            false,
            false,
            40_000,  // 4% swap fee
            120_000, // 12% protocol
            80_000,  // 8% fund
            1_000,   // 0.1% creator
            0,       // FeeCollectionMode::BothTokens
            0,
            1_000_000_000,
            1_000_000_000,
        );

        let beneficiary = Keypair::new();
        let fee_owner = Keypair::new();
        fx.svm
            .airdrop(&beneficiary.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();
        fx.svm
            .airdrop(&fee_owner.pubkey(), 2 * LAMPORTS_PER_SOL)
            .unwrap();

        let lp_mint = Address::new_from_array(read_pool_state(&fx.svm, &fx.pool_state).lp_mint);
        let ben_lp_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &beneficiary.pubkey(),
            &lp_mint,
            &SPL_TOKEN_ID,
            None,
            0,
            9,
        );
        let fee_0_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_owner.pubkey(),
            &fx.mint_0,
            &fx.prog_0,
            None,
            0,
            6,
        );
        let fee_1_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_owner.pubkey(),
            &fx.mint_1,
            &fx.prog_1,
            None,
            0,
            6,
        );

        let lock_amount = 500_000_000u64;
        let old_sqrt_k_principal = 500_000_000u128;
        let start = fx.svm.get_sysvar::<Clock>().unix_timestamp;
        let cliff = start + 100;
        let end = start + 1_000;
        let (fee_key_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
            &SPL_TOKEN_ID,
            LockLpIx::new(1, lock_amount, cliff, end, beneficiary.pubkey().to_bytes()),
        );

        // New LockLp on BothTokens sets LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES immediately.
        let fresh_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
        assert_eq!(fresh_escrow.flags, LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES);
        assert!(fresh_escrow.has_both_tokens_pending_fees_layout());

        // Overwrite escrow account to the exact legacy `e877901` serialization:
        // version = 1, flags = 0, locked_sqrt_k_principal = 500_000_000.
        {
            let mut acc = fx.svm.get_account(&lp_escrow).unwrap();
            let state = LpEscrowState::from_bytes_mut(&mut acc.data).unwrap();
            state.flags = 0;
            state.locked_sqrt_k_principal = U128Le::from_u128(old_sqrt_k_principal);
            fx.svm.set_account(lp_escrow, acc).unwrap();
        }
        let legacy_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
        assert_eq!(legacy_escrow.version, 1);
        assert_eq!(legacy_escrow.flags, 0);
        assert!(!legacy_escrow.has_both_tokens_pending_fees_layout());
        assert_eq!(
            legacy_escrow.locked_sqrt_k_principal.to_u128(),
            old_sqrt_k_principal
        );
        assert_eq!(legacy_escrow.pending_both_tokens_fees(), (0, 0));

        // Transfer FeeKeyNft to distinct fee_owner.
        let fee_nft_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &fee_owner.pubkey(),
            &fee_key_mint.pubkey(),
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
                &fee_key_mint.pubkey(),
                &fee_nft_ata,
                &fx.payer.pubkey(),
                1,
                0,
            )],
        );

        // 1. Zero-accrual ClaimLockedFee on legacy e877901 account MUST revert 6075
        //    (old `locked_sqrt_k_principal = 500_000_000` is NEVER credited as fees!).
        let pool0 = read_pool_state(&fx.svm, &fx.pool_state);
        let zero_claim = build_claim_locked_fee_ix(
            &fee_owner.pubkey(),
            &fee_nft_ata,
            &fx.pool_state,
            &lp_escrow,
            &escrow_lp_vault,
            &pool0,
            &fee_0_ata,
            &fee_1_ata,
            u64::MAX,
        );
        let err_zero = send_tx_expect_err(&mut fx.svm, &fx.payer, &[&fee_owner], &[zero_claim]);
        assert_custom_err(err_zero, ProtocolError::ZeroClaimableLockedFees);

        let accrue_both_sides = |fx: &mut EscrowPoolFixture| {
            let p0 = read_pool_state(&fx.svm, &fx.pool_state);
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
                    &p0,
                    None,
                    SwapBaseInIx::new(500_000_000, 1, 0, 0, 0),
                )],
            );
            let p1 = read_pool_state(&fx.svm, &fx.pool_state);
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
                    &p1,
                    None,
                    SwapBaseInIx::new(500_000_000, 1, 0, 0, 0),
                )],
            );
        };

        // 2. Accrue phase-1 swap fees.
        accrue_both_sides(&mut fx);
        let p1_pool = read_pool_state(&fx.svm, &fx.pool_state);
        let expected_p1_0 =
            exact_both_tokens_fee(p1_pool.fee_growth_global_0_x64.to_u128(), 0, lock_amount);
        let expected_p1_1 =
            exact_both_tokens_fee(p1_pool.fee_growth_global_1_x64.to_u128(), 0, lock_amount);
        assert!(expected_p1_0 > 0 && expected_p1_1 > 0);

        let do_claim = |fx: &mut EscrowPoolFixture| {
            let pool = read_pool_state(&fx.svm, &fx.pool_state);
            send_tx(
                &mut fx.svm,
                &fx.payer,
                &[&fee_owner],
                &[build_claim_locked_fee_ix(
                    &fee_owner.pubkey(),
                    &fee_nft_ata,
                    &fx.pool_state,
                    &lp_escrow,
                    &escrow_lp_vault,
                    &pool,
                    &fee_0_ata,
                    &fee_1_ata,
                    u64::MAX,
                )],
            );
        };
        let do_unlock = |fx: &mut EscrowPoolFixture| {
            send_tx(
                &mut fx.svm,
                &fx.payer,
                &[&beneficiary],
                &[build_unlock_vested_lp_ix(
                    &beneficiary.pubkey(),
                    &fx.pool_state,
                    &lp_escrow,
                    &escrow_lp_vault,
                    &ben_lp_ata,
                    &lp_mint,
                    u64::MAX,
                )],
            );
        };

        // 3. Transition at 50% vesting (`t = start + 500`):
        set_clock_timestamp(&mut fx.svm, start + 500);
        if claim_first_mid {
            do_claim(&mut fx);
            assert_eq!(read_token_amount(&fx.svm, &fee_0_ata), expected_p1_0);
            assert_eq!(read_token_amount(&fx.svm, &fee_1_ata), expected_p1_1);
            let migrated = read_lp_escrow_state(&fx.svm, &lp_escrow);
            assert_eq!(migrated.flags, LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES);
            assert_eq!(migrated.locked_sqrt_k_principal, U128Le::ZERO);
            do_unlock(&mut fx);
        } else {
            do_unlock(&mut fx);
            let migrated = read_lp_escrow_state(&fx.svm, &lp_escrow);
            assert_eq!(migrated.flags, LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES);
            assert_eq!(
                migrated.pending_both_tokens_fees(),
                (expected_p1_0, expected_p1_1)
            );
            do_claim(&mut fx);
            assert_eq!(read_token_amount(&fx.svm, &fee_0_ata), expected_p1_0);
            assert_eq!(read_token_amount(&fx.svm, &fee_1_ata), expected_p1_1);
            assert_eq!(
                read_lp_escrow_state(&fx.svm, &lp_escrow).pending_both_tokens_fees(),
                (0, 0)
            );
        }
        let mid_lp = read_token_amount(&fx.svm, &ben_lp_ata);
        assert_eq!(mid_lp, lock_amount / 2);

        // 4. Phase-2 swaps + final unlock + post-unlock swaps.
        accrue_both_sides(&mut fx);
        set_clock_timestamp(&mut fx.svm, end + 10);
        if claim_first_mid {
            do_claim(&mut fx);
            do_unlock(&mut fx);
            accrue_both_sides(&mut fx);
            let post_pool = read_pool_state(&fx.svm, &fx.pool_state);
            let err_rep = send_tx_expect_err(
                &mut fx.svm,
                &fx.payer,
                &[&fee_owner],
                &[build_claim_locked_fee_ix(
                    &fee_owner.pubkey(),
                    &fee_nft_ata,
                    &fx.pool_state,
                    &lp_escrow,
                    &escrow_lp_vault,
                    &post_pool,
                    &fee_0_ata,
                    &fee_1_ata,
                    u64::MAX,
                )],
            );
            assert_custom_err(err_rep, ProtocolError::ZeroClaimableLockedFees);
        } else {
            do_unlock(&mut fx);
            accrue_both_sides(&mut fx);
            do_claim(&mut fx);
        }

        let final_escrow = read_lp_escrow_state(&fx.svm, &lp_escrow);
        assert_eq!(final_escrow.current_locked_lp, 0);
        assert_eq!(final_escrow.flags, LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES);
        assert_eq!(final_escrow.pending_both_tokens_fees(), (0, 0));

        (
            mid_lp,
            read_token_amount(&fx.svm, &ben_lp_ata),
            read_token_amount(&fx.svm, &fee_0_ata),
            read_token_amount(&fx.svm, &fee_1_ata),
        )
    }

    let order_a = setup_legacy_e877901_order(true);
    let order_b = setup_legacy_e877901_order(false);
    assert_eq!(order_a.0, 250_000_000);
    assert_eq!(order_a.1, 500_000_000);
    assert_eq!(order_b.0, 250_000_000);
    assert_eq!(order_b.1, 500_000_000);
    assert!(
        order_a.2.abs_diff(order_b.2) <= 1 && order_a.3.abs_diff(order_b.3) <= 1,
        "legacy upgrade Order A vs B fees must match within 1 unit: {:?} vs {:?}",
        (order_a.2, order_a.3),
        (order_b.2, order_b.3)
    );

    // Compounding escrow MUST reject LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES (`6027` InvariantViolation).
    let mut comp_fx = EscrowPoolFixture::new(
        false,
        false,
        40_000,
        120_000,
        80_000,
        1_000,
        3, // Compounding
        0,
        1_000_000_000,
        1_000_000_000,
    );
    let ben = Keypair::new();
    comp_fx
        .svm
        .airdrop(&ben.pubkey(), LAMPORTS_PER_SOL)
        .unwrap();
    let comp_pool = read_pool_state(&comp_fx.svm, &comp_fx.pool_state);
    let comp_lp_mint = Address::new_from_array(comp_pool.lp_mint);
    let ben_comp_lp = create_ata_and_fund(
        &mut comp_fx.svm,
        &comp_fx.payer,
        &ben.pubkey(),
        &comp_lp_mint,
        &SPL_TOKEN_ID,
        None,
        0,
        9,
    );
    let start = comp_fx.svm.get_sysvar::<Clock>().unix_timestamp;
    let (_fm, comp_nft, comp_escrow, comp_vault, _) = comp_fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(
            1,
            200_000_000,
            start + 100,
            start + 1_000,
            ben.pubkey().to_bytes(),
        ),
    );
    {
        let mut acc = comp_fx.svm.get_account(&comp_escrow).unwrap();
        let st = LpEscrowState::from_bytes_mut(&mut acc.data).unwrap();
        assert_eq!(st.flags, 0);
        st.flags = LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES;
        comp_fx.svm.set_account(comp_escrow, acc).unwrap();
    }
    let bad_claim = build_claim_locked_fee_ix(
        &comp_fx.payer.pubkey(),
        &comp_nft,
        &comp_fx.pool_state,
        &comp_escrow,
        &comp_vault,
        &comp_pool,
        &comp_fx.creator_0,
        &comp_fx.creator_1,
        u64::MAX,
    );
    assert_custom_err(
        send_tx_expect_err(&mut comp_fx.svm, &comp_fx.payer, &[], &[bad_claim]),
        ProtocolError::InvariantViolation,
    );
    set_clock_timestamp(&mut comp_fx.svm, start + 500);
    let bad_unlock = build_unlock_vested_lp_ix(
        &ben.pubkey(),
        &comp_fx.pool_state,
        &comp_escrow,
        &comp_vault,
        &ben_comp_lp,
        &comp_lp_mint,
        u64::MAX,
    );
    assert_custom_err(
        send_tx_expect_err(&mut comp_fx.svm, &comp_fx.payer, &[&ben], &[bad_unlock]),
        ProtocolError::InvariantViolation,
    );
}

#[test]
fn memo_transfer_support_for_withdraw_and_claim_locked_fee() {
    let mut fx = EscrowPoolFixture::new(
        true,
        true,
        40_000,
        0,
        0,
        0,
        0, // BothTokens
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let lock_amount = 400_000_000u64;
    let (_fee_key_mint, nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
        &TOKEN_2022_ID,
        LockLpIx::new(0, lock_amount, 0, 0, ZERO_PUBKEY),
    );

    // Accrue fees on both sides.
    let p0 = read_pool_state(&fx.svm, &fx.pool_state);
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
            &p0,
            None,
            SwapBaseInIx::new(p0.vault_0_amount / 2, 1, 0, 0, 0),
        )],
    );
    let p1 = read_pool_state(&fx.svm, &fx.pool_state);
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
            &p1,
            None,
            SwapBaseInIx::new(p1.vault_1_amount / 2, 1, 0, 0, 0),
        )],
    );

    let create_memo_t22_account = |svm: &mut LiteSVM, mint: &Address| -> Address {
        let acc = Keypair::new();
        // Mints in EscrowPoolFixture(true, true, ...) carry TransferFeeConfig, so Token-2022
        // requires space for ImmutableOwner + TransferFeeAmount + MemoTransfer.
        let len = ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN + 5;
        let rent = svm.get_sysvar::<Rent>().minimum_balance(len);
        send_tx(
            svm,
            &fx.payer,
            &[&acc],
            &[
                create_account_ix(
                    &fx.payer.pubkey(),
                    &acc.pubkey(),
                    rent,
                    len as u64,
                    &TOKEN_2022_ID,
                ),
                ix_initialize_immutable_owner(&TOKEN_2022_ID, &acc.pubkey()),
                ix_initialize_account3(&TOKEN_2022_ID, &acc.pubkey(), mint, &fx.payer.pubkey()),
                Instruction {
                    program_id: TOKEN_2022_ID,
                    accounts: vec![
                        AccountMeta::new(acc.pubkey(), false),
                        AccountMeta::new_readonly(fx.payer.pubkey(), true),
                    ],
                    data: vec![30, 0], // MemoTransfer::Enable
                },
            ],
        );
        acc.pubkey()
    };

    let memo_0 = create_memo_t22_account(&mut fx.svm, &fx.mint_0);
    let memo_1 = create_memo_t22_account(&mut fx.svm, &fx.mint_1);
    let pool = read_pool_state(&fx.svm, &fx.pool_state);

    // 1. Withdraw into MemoTransfer accounts without SPL Memo reverts Custom(36) (NoMemo),
    //    and succeeds when trailing SPL_MEMO_ID is provided.
    let wd_no_memo = build_withdraw_ix(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &memo_0,
        &memo_1,
        &fx.creator_lp,
        &pool,
        amm_abi::WithdrawIx::new(10_000_000, 1, 1, 0, 0),
    );
    let wd_err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[wd_no_memo]);
    assert_eq!(
        wd_err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(36))
    );

    let wd_with_memo = build_withdraw_ix_with_extra(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &memo_0,
        &memo_1,
        &fx.creator_lp,
        &pool,
        amm_abi::WithdrawIx::new(10_000_000, 1, 1, 0, 0),
        &[AccountMeta::new_readonly(SPL_MEMO_ID, false)],
    );
    send_tx(&mut fx.svm, &fx.payer, &[], &[wd_with_memo]);
    let after_wd_0 = read_token_amount(&fx.svm, &memo_0);
    let after_wd_1 = read_token_amount(&fx.svm, &memo_1);
    assert!(after_wd_0 > 0 && after_wd_1 > 0);

    // 2. ClaimLockedFee into MemoTransfer accounts without SPL Memo reverts Custom(36),
    //    and succeeds when trailing SPL_MEMO_ID is provided.
    let pool_post_wd = read_pool_state(&fx.svm, &fx.pool_state);
    let claim_no_memo = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pool_post_wd,
        &memo_0,
        &memo_1,
        u64::MAX,
    );
    let claim_err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[claim_no_memo]);
    assert_eq!(
        claim_err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(36))
    );

    let mut claim_with_memo = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &nft_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pool_post_wd,
        &memo_0,
        &memo_1,
        u64::MAX,
    );
    claim_with_memo
        .accounts
        .push(AccountMeta::new_readonly(SPL_MEMO_ID, false));
    send_tx(&mut fx.svm, &fx.payer, &[], &[claim_with_memo]);
    assert!(read_token_amount(&fx.svm, &memo_0) > after_wd_0);
    assert!(read_token_amount(&fx.svm, &memo_1) > after_wd_1);
}

// ── 4. AR-M1-003 Status Gates (ClaimLockedFee vs UnlockVestedLp) ─────────────

#[test]
fn ar_m1_003_status_gates_claim_vs_unlock() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        40_000,
        0,
        0,
        0,
        3,
        0,
        1_000_000_000,
        1_000_000_000,
    );

    let beneficiary = Keypair::new();
    fx.svm
        .airdrop(&beneficiary.pubkey(), LAMPORTS_PER_SOL)
        .unwrap();
    let lp_mint = Address::new_from_array(read_pool_state(&fx.svm, &fx.pool_state).lp_mint);
    let ben_lp_ata = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &beneficiary.pubkey(),
        &lp_mint,
        &SPL_TOKEN_ID,
        None,
        0,
        9,
    );

    let start = fx.svm.get_sysvar::<Clock>().unix_timestamp;
    let (_fee_mint, fee_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
        &SPL_TOKEN_ID,
        LockLpIx::new(
            1,
            200_000_000,
            start + 100,
            start + 1_000,
            beneficiary.pubkey().to_bytes(),
        ),
    );

    // Compound fees so ClaimLockedFee has non-zero shares to claim.
    for _ in 0..6 {
        let pool = read_pool_state(&fx.svm, &fx.pool_state);
        let ix1 = build_swap_base_in_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &fx.creator_0,
            &fx.creator_1,
            true,
            &pool,
            None,
            SwapBaseInIx::new(pool.vault_0_amount * 10, 1, 0, 0, 0),
        );
        send_tx(&mut fx.svm, &fx.payer, &[], &[ix1]);
        let pool2 = read_pool_state(&fx.svm, &fx.pool_state);
        let ix2 = build_swap_base_in_ix(
            &fx.payer.pubkey(),
            &fx.pool_state,
            &fx.creator_1,
            &fx.creator_0,
            false,
            &pool2,
            None,
            SwapBaseInIx::new(pool2.vault_1_amount * 10, 1, 0, 0, 0),
        );
        send_tx(&mut fx.svm, &fx.payer, &[], &[ix2]);
    }

    // Simulate Upgrade Multisig setting STATUS_DISABLE_WITHDRAW (0x02):
    // AR-M1-003 requires ClaimLockedFee to SUCCEED on 0x02 (without 0x08).
    {
        let mut pool_acc = fx.svm.get_account(&fx.pool_state).unwrap();
        pool_acc.data[296] = STATUS_DISABLE_WITHDRAW;
        fx.svm.set_account(fx.pool_state, pool_acc).unwrap();
    }

    let pool_02 = read_pool_state(&fx.svm, &fx.pool_state);
    let partial_claim = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &fee_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pool_02,
        &fx.creator_0,
        &fx.creator_1,
        1_000, // small partial claim
    );
    send_tx(&mut fx.svm, &fx.payer, &[], &[partial_claim]);

    // Ops activates STATUS_EMERGENCY_WITHDRAW_ONLY (0x08):
    // ClaimLockedFee MUST revert PoolEmergencyModeActive (6016),
    // while UnlockVestedLp MUST succeed unconditionally.
    let emerg_ix = build_update_pool_status_ix(
        &fx.ops_authority.pubkey(),
        &fx.amm_config,
        &fx.pool_state,
        STATUS_EMERGENCY_WITHDRAW_ONLY,
    );
    send_tx(&mut fx.svm, &fx.ops_authority, &[], &[emerg_ix]);

    let pool_08 = read_pool_state(&fx.svm, &fx.pool_state);
    let blocked_claim = build_claim_locked_fee_ix(
        &fx.payer.pubkey(),
        &fee_acc,
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &pool_08,
        &fx.creator_0,
        &fx.creator_1,
        1_000,
    );
    let err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[], &[blocked_claim]);
    assert_custom_err(err, ProtocolError::PoolEmergencyModeActive);

    set_clock_timestamp(&mut fx.svm, start + 500);
    let unlock_ix = build_unlock_vested_lp_ix(
        &beneficiary.pubkey(),
        &fx.pool_state,
        &lp_escrow,
        &escrow_lp_vault,
        &ben_lp_ata,
        &lp_mint,
        u64::MAX,
    );
    send_tx(&mut fx.svm, &fx.payer, &[&beneficiary], &[unlock_ix]);
    assert!(read_token_amount(&fx.svm, &ben_lp_ata) > 0);
}

// ── 5. AR-M1-006 Dual-Actor Dual-Order Invariance ────────────────────────────

#[test]
fn ar_m1_006_dual_actor_dual_order_invariance() {
    // Runs two independent deterministic fixtures with 4x sqrt(k) growth mid-vesting
    // and distinct FeeKeyNft holder vs vesting_beneficiary:
    //   Order A: ClaimLockedFee -> UnlockVestedLp (at 50% vesting), then end-vesting Unlock
    //   Order B: UnlockVestedLp -> ClaimLockedFee (at 50% vesting), then end-vesting Unlock + Claim
    fn run_order(claim_first: bool) -> (u64, u64, u64, u64, u64) {
        let mut fx = EscrowPoolFixture::new(
            false,
            false,
            40_000, // 4% compounding
            0,
            0,
            0,
            3,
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
        let lp_mint = Address::new_from_array(pool0.lp_mint);
        let ben_lp_ata = create_ata_and_fund(
            &mut fx.svm,
            &fx.payer,
            &beneficiary.pubkey(),
            &lp_mint,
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

        let (fee_mint, locker_nft_acc, lp_escrow, escrow_lp_vault, _) = fx.lock_lp_as_payer(
            &SPL_TOKEN_ID,
            LockLpIx::new(
                1,
                initial_locked,
                cliff,
                end,
                beneficiary.pubkey().to_bytes(),
            ),
        );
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

        // Compound pool >= 4x sqrt(k) before 50% vesting mark.
        fx.compound_pool_4x();
        assert!(pool_sqrt_k(&read_pool_state(&fx.svm, &fx.pool_state)) >= pool_sqrt_k(&pool0) * 4);

        // Advance to exact 50% vesting timestamp.
        set_clock_timestamp(&mut fx.svm, start + 1_000);

        let do_claim = |fx: &mut EscrowPoolFixture| {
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
            send_tx(&mut fx.svm, &fx.payer, &[&fee_holder], &[ix]);
        };
        let do_unlock = |fx: &mut EscrowPoolFixture| {
            let ix = build_unlock_vested_lp_ix(
                &beneficiary.pubkey(),
                &fx.pool_state,
                &lp_escrow,
                &escrow_lp_vault,
                &ben_lp_ata,
                &lp_mint,
                u64::MAX,
            );
            send_tx(&mut fx.svm, &fx.payer, &[&beneficiary], &[ix]);
        };

        if claim_first {
            do_claim(&mut fx);
            let mid_ben_before = read_token_amount(&fx.svm, &ben_lp_ata);
            assert_eq!(mid_ben_before, 0);
            do_unlock(&mut fx);
        } else {
            do_unlock(&mut fx);
            do_claim(&mut fx);
        }

        let mid_ben_lp = read_token_amount(&fx.svm, &ben_lp_ata);

        // Advance past full vesting end_timestamp and finalize both actors.
        set_clock_timestamp(&mut fx.svm, end + 10);
        do_unlock(&mut fx);

        // Any residual LP left in escrow belongs purely to FeeKeyNft holder.
        let remaining_after_full_unlock = read_token_amount(&fx.svm, &escrow_lp_vault);
        if remaining_after_full_unlock > 0 {
            do_claim(&mut fx);
        }

        let final_ben_lp = read_token_amount(&fx.svm, &ben_lp_ata);
        let final_fee_0 = read_token_amount(&fx.svm, &fee_0_ata);
        let final_fee_1 = read_token_amount(&fx.svm, &fee_1_ata);
        let final_escrow_vault = read_token_amount(&fx.svm, &escrow_lp_vault);

        // Neither actor left principal behind nor accelerated past 50% mid-vesting.
        assert_eq!(final_escrow_vault, 0);
        assert_eq!(
            read_lp_escrow_state(&fx.svm, &lp_escrow)
                .locked_sqrt_k_principal
                .to_u128(),
            0
        );

        (
            mid_ben_lp,
            final_ben_lp,
            final_fee_0,
            final_fee_1,
            remaining_after_full_unlock,
        )
    }

    let (mid_a, full_a, fee0_a, fee1_a, _) = run_order(true);
    let (mid_b, full_b, fee0_b, fee1_b, _) = run_order(false);

    // At 50% vesting after 4x sqrt(k) growth, beneficiary gets ~50% of ~25M = ~12.5M LP
    // (never accelerated to 25M, never confiscating 50M!).
    assert!(
        mid_a.abs_diff(mid_b) <= 1,
        "mid-vesting principal unlock must match across orders: {mid_a} vs {mid_b}"
    );
    assert!(
        full_a.abs_diff(full_b) <= 2,
        "total principal unlocked must match across orders: {full_a} vs {full_b}"
    );
    assert!(
        mid_a > 10_000_000 && mid_a < 15_000_000,
        "expected ~12.5M LP at 50% vesting of 4x compounded 100M lock, got {mid_a}"
    );
    assert!(
        full_a > 22_000_000 && full_a < 28_000_000,
        "expected ~25M total principal LP after 4x growth, got {full_a}"
    );
    assert!(fee0_a > 0 && fee1_a > 0 && fee0_b > 0 && fee1_b > 0);
    let diff_0 = fee0_a.abs_diff(fee0_b);
    let diff_1 = fee1_a.abs_diff(fee1_b);
    assert!(
        diff_0 <= fee0_a / 1_000 + 100 && diff_1 <= fee1_a / 1_000 + 100,
        "fee ownership must match within rounding across orders: ({fee0_a}, {fee1_a}) vs ({fee0_b}, {fee1_b})"
    );
}

// ── 6. CLMM Permanent-Lock Admission Guard (SPEC.md §2.5) ────────────────────

#[test]
fn clmm_permanent_lock_full_range_succeeds_and_narrow_range_reverts_6074() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        2_500,
        120_000,
        80_000,
        1_000,
        3,
        0,
        1_000_000_000,
        1_000_000_000,
    );

    // Mutate PoolState.curve_type to BoundedClmm (1) in LiteSVM to test lp-escrow's CLMM guard.
    {
        let mut pool_acc = fx.svm.get_account(&fx.pool_state).unwrap();
        pool_acc.data[297] = 1; // CurveType::BoundedClmm
        fx.svm.set_account(fx.pool_state, pool_acc).unwrap();
    }
    let pool = read_pool_state(&fx.svm, &fx.pool_state);
    let lp_mint = Address::new_from_array(pool.lp_mint);

    let encode_pos = |tick_lower: i32, tick_upper: i32, min_tick: i32, max_tick: i32| -> Vec<u8> {
        let mut buf = vec![0u8; 88];
        buf[0..8].copy_from_slice(b"CLMMPOS\x01");
        buf[8..40].copy_from_slice(fx.pool_state.as_ref());
        buf[40..72].copy_from_slice(lp_mint.as_ref());
        buf[72..76].copy_from_slice(&tick_lower.to_le_bytes());
        buf[76..80].copy_from_slice(&tick_upper.to_le_bytes());
        buf[80..84].copy_from_slice(&min_tick.to_le_bytes());
        buf[84..88].copy_from_slice(&max_tick.to_le_bytes());
        buf
    };

    let narrow_pos = Keypair::new().pubkey();
    let pos_rent = fx.svm.get_sysvar::<Rent>().minimum_balance(88);
    fx.svm
        .set_account(
            narrow_pos,
            Account {
                lamports: pos_rent,
                data: encode_pos(-10_000, 10_000, -443_636, 443_636),
                owner: fx.universal_amm_id,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();

    // Narrow-range permanent lock reverts TightRangePermanentLockForbidden (6074).
    let fee_mint_1 = Keypair::new();
    let fee_acc_1 = Keypair::new();
    let acc_rent = fx
        .svm
        .get_sysvar::<Rent>()
        .minimum_balance(BASE_ACCOUNT_LEN);
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[&fee_acc_1],
        &[create_account_ix(
            &fx.payer.pubkey(),
            &fee_acc_1.pubkey(),
            acc_rent,
            BASE_ACCOUNT_LEN as u64,
            &SPL_TOKEN_ID,
        )],
    );
    let narrow_ix = build_lock_lp_ix(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &fee_mint_1.pubkey(),
        &fee_acc_1.pubkey(),
        &fx.creator_lp,
        &lp_mint,
        &SPL_TOKEN_ID,
        LockLpIx::new(0, 10_000, 0, 0, ZERO_PUBKEY),
        Some(&narrow_pos),
    );
    let err = send_tx_expect_err(&mut fx.svm, &fx.payer, &[&fee_mint_1], &[narrow_ix]);
    assert_custom_err(err, ProtocolError::TightRangePermanentLockForbidden);

    // Missing position account also reverts 6074.
    let missing_ix = build_lock_lp_ix(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &fee_mint_1.pubkey(),
        &fee_acc_1.pubkey(),
        &fx.creator_lp,
        &lp_mint,
        &SPL_TOKEN_ID,
        LockLpIx::new(0, 10_000, 0, 0, ZERO_PUBKEY),
        None,
    );
    let err_missing = send_tx_expect_err(&mut fx.svm, &fx.payer, &[&fee_mint_1], &[missing_ix]);
    assert_custom_err(err_missing, ProtocolError::TightRangePermanentLockForbidden);

    // Full-range permanent lock succeeds.
    let full_pos = Keypair::new().pubkey();
    fx.svm
        .set_account(
            full_pos,
            Account {
                lamports: pos_rent,
                data: encode_pos(-443_636, 443_636, -443_636, 443_636),
                owner: fx.universal_amm_id,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    let fee_mint_2 = Keypair::new();
    let fee_acc_2 = Keypair::new();
    let full_ix = build_lock_lp_ix(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &fee_mint_2.pubkey(),
        &fee_acc_2.pubkey(),
        &fx.creator_lp,
        &lp_mint,
        &SPL_TOKEN_ID,
        LockLpIx::new(0, 10_000, 0, 0, ZERO_PUBKEY),
        Some(&full_pos),
    );
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[&fee_mint_2, &fee_acc_2],
        &[
            create_account_ix(
                &fx.payer.pubkey(),
                &fee_acc_2.pubkey(),
                acc_rent,
                BASE_ACCOUNT_LEN as u64,
                &SPL_TOKEN_ID,
            ),
            full_ix,
        ],
    );
}

// ── 7. CollectExcessLamports (0x0A) Across All 3 Shapes + Token-2022 wSOL CU ─

#[test]
fn collect_excess_lamports_shape_0_pool_config_and_escrow() {
    // Test Shape 0 on PoolState (1,152 B TWAP), AmmConfig (256 B), and LpEscrowState (256 B).
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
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

    // Donate raw lamports + drop Rent sysvar to SIMD-0437 Step 5 (696 L/B).
    let donation = 123_456u64;
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[
            system_ix::transfer(&fx.payer.pubkey(), &fx.pool_state, donation),
            system_ix::transfer(&fx.payer.pubkey(), &fx.amm_config, donation),
            system_ix::transfer(&fx.payer.pubkey(), &lp_escrow, donation),
        ],
    );
    let step5_rent = Rent::with_lamports_per_byte(696);
    fx.svm.set_sysvar::<Rent>(&step5_rent);

    let (amm_ev_auth, _) = derive_event_authority_pda();
    let (esc_ev_auth, _) = derive_lp_escrow_event_authority_pda();

    // 7a. Sweep PoolState (1,152 B)
    let pool_min = step5_rent.minimum_balance(1_152);
    let pool_pre = fx.svm.get_account(&fx.pool_state).unwrap().lamports;
    let rec_pre = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let sweep_pool_ix = build_collect_excess_lamports_ix(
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
    );
    let pool_meta = send_tx(&mut fx.svm, &fx.ops_authority, &[], &[sweep_pool_ix]);
    assert_eq!(
        fx.svm.get_account(&fx.pool_state).unwrap().lamports,
        pool_min
    );
    let expected_pool_swept = pool_pre - pool_min;
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre,
        expected_pool_swept
    );
    assert!(matches!(
        decode_all_events(&pool_meta).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 0,
            lamports_swept,
            post_rent_minimum,
            pool_state,
            ..
        })] if *lamports_swept == expected_pool_swept
            && *post_rent_minimum == pool_min
            && *pool_state == fx.pool_state.to_bytes()
    ));

    // 7b. Sweep AmmConfig (256 B)
    let cfg_min = step5_rent.minimum_balance(AmmConfig::LEN);
    let cfg_pre = fx.svm.get_account(&fx.amm_config).unwrap().lamports;
    let rec_pre2 = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let sweep_cfg_ix = build_collect_excess_lamports_ix(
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
    );
    let cfg_meta = send_tx(&mut fx.svm, &fx.ops_authority, &[], &[sweep_cfg_ix]);
    assert_eq!(
        fx.svm.get_account(&fx.amm_config).unwrap().lamports,
        cfg_min
    );
    let expected_cfg_swept = cfg_pre - cfg_min;
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre2,
        expected_cfg_swept
    );
    assert!(matches!(
        decode_all_events(&cfg_meta).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 0,
            lamports_swept,
            pool_state,
            ..
        })] if *lamports_swept == expected_cfg_swept && *pool_state == ZERO_PUBKEY
    ));

    // 7c. Sweep LpEscrowState (256 B via lp-escrow 0x0A)
    let esc_min = step5_rent.minimum_balance(LpEscrowState::LEN);
    let esc_pre = fx.svm.get_account(&lp_escrow).unwrap().lamports;
    let rec_pre3 = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let sweep_esc_ix = build_collect_excess_lamports_ix(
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
    );
    let esc_meta = send_tx(&mut fx.svm, &fx.ops_authority, &[], &[sweep_esc_ix]);
    assert_eq!(fx.svm.get_account(&lp_escrow).unwrap().lamports, esc_min);
    let expected_esc_swept = esc_pre - esc_min;
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre3,
        expected_esc_swept
    );
    assert!(matches!(
        decode_all_events(&esc_meta).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 0,
            lamports_swept,
            pool_state,
            ..
        })] if *lamports_swept == expected_esc_swept && *pool_state == fx.pool_state.to_bytes()
    ));

    // 7c-bis. Re-sweeping at exact rent floor returns Ok(()) with zero events (idempotent no-op).
    let noop_pool_ix = build_collect_excess_lamports_ix(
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
    );
    let noop_meta = send_tx(&mut fx.svm, &fx.ops_authority, &[], &[noop_pool_ix]);
    assert!(decode_all_events(&noop_meta).is_empty());

    // 7c-ter. Lean 512-byte PoolState Shape 0 sweep.
    let mut lean_fx = EscrowPoolFixture::new(
        false,
        false,
        2_500,
        120_000,
        80_000,
        1_000,
        0,
        0, // lean 512 B PoolState
        1_000_000_000,
        1_000_000_000,
    );
    assert_eq!(
        lean_fx
            .svm
            .get_account(&lean_fx.pool_state)
            .unwrap()
            .data
            .len(),
        PoolState::LEN
    );
    lean_fx.svm.set_sysvar::<Rent>(&step5_rent);
    let lean_min = step5_rent.minimum_balance(PoolState::LEN);
    let lean_pre = lean_fx
        .svm
        .get_account(&lean_fx.pool_state)
        .unwrap()
        .lamports;
    let lean_rec_pre = lean_fx
        .svm
        .get_account(&lean_fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let sweep_lean_ix = build_collect_excess_lamports_ix(
        &lean_fx.universal_amm_id,
        &lean_fx.ops_authority.pubkey(),
        &lean_fx.amm_config,
        false,
        &lean_fx.fund_owner.pubkey(),
        &lean_fx.pool_state,
        true,
        &lean_fx.pool_state,
        &SPL_TOKEN_ID,
        &amm_ev_auth,
        0,
        None,
    );
    send_tx(
        &mut lean_fx.svm,
        &lean_fx.ops_authority,
        &[],
        &[sweep_lean_ix],
    );
    assert_eq!(
        lean_fx
            .svm
            .get_account(&lean_fx.pool_state)
            .unwrap()
            .lamports,
        lean_min
    );
    assert_eq!(
        lean_fx
            .svm
            .get_account(&lean_fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - lean_rec_pre,
        lean_pre - lean_min
    );
}

#[test]
fn collect_excess_lamports_shape_1_t22_spl_and_native_rejection() {
    // Pool with Token-2022 non-native mint + SPL non-native mint
    let mut fx = EscrowPoolFixture::new(
        true,
        false,
        2_500,
        120_000,
        80_000,
        1_000,
        0,
        0,
        1_000_000_000,
        1_000_000_000,
    );
    let pool = read_pool_state(&fx.svm, &fx.pool_state);
    let (amm_ev_auth, _) = derive_event_authority_pda();

    let (t22_vault, spl_vault) = if fx.prog_0 == TOKEN_2022_ID {
        (
            Address::new_from_array(pool.token_0_vault),
            Address::new_from_array(pool.token_1_vault),
        )
    } else {
        (
            Address::new_from_array(pool.token_1_vault),
            Address::new_from_array(pool.token_0_vault),
        )
    };

    // Donate + drop Rent to SIMD-0437 Step 5.
    let donation = 50_000u64;
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[system_ix::transfer(
            &fx.payer.pubkey(),
            &t22_vault,
            donation,
        )],
    );
    let step5_rent = Rent::with_lamports_per_byte(696);
    fx.svm.set_sysvar::<Rent>(&step5_rent);

    // 7d. Shape 1 on Token-2022 non-native vault succeeds (`WithdrawExcessLamports 38`).
    let pre_t22_bal = read_token_amount(&fx.svm, &t22_vault);
    let pre_t22_lamports = fx.svm.get_account(&t22_vault).unwrap().lamports;
    let rec_pre = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;
    let t22_min = step5_rent.minimum_balance(fx.svm.get_account(&t22_vault).unwrap().data.len());

    let shape1_t22 = build_collect_excess_lamports_ix(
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
    );
    let t22_meta = send_tx(&mut fx.svm, &fx.ops_authority, &[], &[shape1_t22]);
    let expected_swept = pre_t22_lamports - t22_min;
    assert_eq!(fx.svm.get_account(&t22_vault).unwrap().lamports, t22_min);
    assert_eq!(read_token_amount(&fx.svm, &t22_vault), pre_t22_bal);
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports
            - rec_pre,
        expected_swept
    );
    assert!(matches!(
        decode_all_events(&t22_meta).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 1,
            lamports_swept,
            ..
        })] if *lamports_swept == expected_swept
    ));

    // 7e. Shape 1 on legacy SPL vault with default AmmConfig (`flag == 0`) hits the pre-dispatch
    // capability gate (`Ok(())`, zero inner instructions, zero events, vault untouched).
    send_tx(
        &mut fx.svm,
        &fx.payer,
        &[],
        &[system_ix::transfer(
            &fx.payer.pubkey(),
            &spl_vault,
            donation,
        )],
    );
    let pre_spl_bal = read_token_amount(&fx.svm, &spl_vault);
    let pre_spl_lamports = fx.svm.get_account(&spl_vault).unwrap().lamports;
    let rec_pre_spl = fx
        .svm
        .get_account(&fx.fund_owner.pubkey())
        .unwrap()
        .lamports;

    let shape1_spl = build_collect_excess_lamports_ix(
        &fx.universal_amm_id,
        &fx.ops_authority.pubkey(),
        &fx.amm_config,
        false,
        &fx.fund_owner.pubkey(),
        &fx.pool_state,
        false,
        &spl_vault,
        &SPL_TOKEN_ID,
        &amm_ev_auth,
        1,
        None,
    );
    let gate_meta = send_tx(
        &mut fx.svm,
        &fx.ops_authority,
        &[],
        std::slice::from_ref(&shape1_spl),
    );
    assert!(
        gate_meta.inner_instructions[0].is_empty(),
        "gated legacy SPL Shape 1 must emit zero inner instructions"
    );
    assert!(decode_all_events(&gate_meta).is_empty());
    assert_eq!(
        fx.svm.get_account(&spl_vault).unwrap().lamports,
        pre_spl_lamports
    );
    assert_eq!(read_token_amount(&fx.svm, &spl_vault), pre_spl_bal);
    assert_eq!(
        fx.svm
            .get_account(&fx.fund_owner.pubkey())
            .unwrap()
            .lamports,
        rec_pre_spl
    );

    // 7f. Flip CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED on AmmConfig (simulating post-p-token
    // governance activation): Shape 1 now passes the gate and submits opcode 38, hitting
    // stock spl_token-3.5.0.so Custom(12) (`InvalidInstruction`).
    {
        let mut cfg_acc = fx.svm.get_account(&fx.amm_config).unwrap();
        let cur = u32::from_le_bytes(cfg_acc.data[12..16].try_into().unwrap());
        let updated = cur | (CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED << 8);
        cfg_acc.data[12..16].copy_from_slice(&updated.to_le_bytes());
        fx.svm.set_account(fx.amm_config, cfg_acc).unwrap();
    }
    assert!(read_amm_config(&fx.svm, &fx.amm_config).has_legacy_spl_ptoken_withdraw_excess());

    let spl_err = send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[shape1_spl]);
    assert_eq!(
        spl_err.err,
        TransactionError::InstructionError(0, InstructionError::Custom(12))
    );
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
    set_clock_timestamp(&mut svm, 1_780_000_000);

    let (amm_config, _) = derive_amm_config_pda(0);
    seed_universal_amm_program_data(&mut svm, Some(&ops_authority.pubkey()));
    let cfg_ix = build_initialize_amm_config_ix(
        &ops_authority.pubkey(),
        &amm_config,
        &protocol_owner.pubkey(),
        &fund_owner.pubkey(),
        &ops_authority.pubkey(),
        InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 1_000, 200_000, 1, 0),
    );
    send_tx(&mut svm, &ops_authority, &[], &[cfg_ix]);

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

    // Fund creator wSOL account via lamports + SyncNative (17).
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
    let lp_mint = universal_amm_litesvm_tests::derive_lp_mint_pda(&pool_state).0;
    let creator_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);

    let (c0, c1, init_0, init_1) = if wsol_is_0 {
        (creator_wsol, creator_other, wsol_init_amount, 1_000_000_000)
    } else {
        (creator_other, creator_wsol, 1_000_000_000, wsol_init_amount)
    };

    let init_ix = build_initialize_ix(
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
    );
    send_tx(&mut svm, &payer, &[], &[init_ix]);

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

#[test]
fn collect_excess_lamports_shape_1_rejects_both_native_mints_with_6076() {
    let (mut svm_spl, amm_id_spl, _, ops_spl, fund_spl, cfg_spl, pool_spl, vault_spl, _, prog_spl) =
        setup_wsol_pool(false);
    let (ev_auth, _) = derive_event_authority_pda();
    let ix_spl = build_collect_excess_lamports_ix(
        &amm_id_spl,
        &ops_spl.pubkey(),
        &cfg_spl,
        false,
        &fund_spl.pubkey(),
        &pool_spl,
        false,
        &vault_spl,
        &prog_spl,
        &ev_auth,
        1,
        None,
    );
    let err_spl = send_tx_expect_err(&mut svm_spl, &ops_spl, &[], &[ix_spl]);
    assert_custom_err(err_spl, ProtocolError::NativeVaultRequiresSyncUnwrap);

    let (mut svm_t22, amm_id_t22, _, ops_t22, fund_t22, cfg_t22, pool_t22, vault_t22, _, prog_t22) =
        setup_wsol_pool(true);
    let ix_t22 = build_collect_excess_lamports_ix(
        &amm_id_t22,
        &ops_t22.pubkey(),
        &cfg_t22,
        false,
        &fund_t22.pubkey(),
        &pool_t22,
        false,
        &vault_t22,
        &prog_t22,
        &ev_auth,
        1,
        None,
    );
    let err_t22 = send_tx_expect_err(&mut svm_t22, &ops_t22, &[], &[ix_t22]);
    assert_custom_err(err_t22, ProtocolError::NativeVaultRequiresSyncUnwrap);
}

#[test]
fn collect_excess_lamports_shape_2_legacy_wsol_rent_cut_noop_and_donation_fallback() {
    let (mut svm, amm_id, payer, ops, fund, cfg, pool_state, wsol_vault, native_mint, token_prog) =
        setup_wsol_pool(false);
    let (ev_auth, _) = derive_event_authority_pda();
    let (pool_authority, _) = derive_pool_authority_pda(&pool_state);

    let pre_amount = read_token_amount(&svm, &wsol_vault);
    let pre_pool = read_pool_state(&svm, &pool_state);

    // (a) Drop Rent to SIMD-0437 Step 5 with NO donation: spl_token 3.5.0 keeps is_native fixed,
    // so excess_delta == 0 and Shape 2 returns Ok(()) cleanly without closing or unwrapping.
    let step5_rent = Rent::with_lamports_per_byte(696);
    svm.set_sysvar::<Rent>(&step5_rent);
    let ix_noop = build_collect_excess_lamports_ix(
        &amm_id,
        &ops.pubkey(),
        &cfg,
        false,
        &fund.pubkey(),
        &pool_state,
        false,
        &wsol_vault,
        &token_prog,
        &ev_auth,
        2,
        None,
    );
    let noop_meta = send_tx(&mut svm, &ops, &[], &[ix_noop]);
    assert!(decode_all_events(&noop_meta).is_empty());
    assert_eq!(read_token_amount(&svm, &wsol_vault), pre_amount);

    // (b) Raw lamport donation with 9-account Path 2A (`UnwrapLamports 45`) reverts Custom(12) on spl_token-3.5.0.so,
    //     then succeeds cleanly via 11-account Path 2B scratch-wSOL fallback.
    let donation = 500_000u64;
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[system_ix::transfer(&payer.pubkey(), &wsol_vault, donation)],
    );

    let ix_path2a = build_collect_excess_lamports_ix(
        &amm_id,
        &ops.pubkey(),
        &cfg,
        false,
        &fund.pubkey(),
        &pool_state,
        false,
        &wsol_vault,
        &token_prog,
        &ev_auth,
        2,
        None,
    );
    let err_2a = send_tx_expect_err(&mut svm, &ops, &[], &[ix_path2a]);
    assert_eq!(
        err_2a.err,
        TransactionError::InstructionError(0, InstructionError::Custom(12))
    );

    let scratch = Keypair::new();
    let scratch_rent = step5_rent.minimum_balance(BASE_ACCOUNT_LEN);
    let rec_pre = svm.get_account(&fund.pubkey()).unwrap().lamports;

    let sweep_ix = build_collect_excess_lamports_ix(
        &amm_id,
        &ops.pubkey(),
        &cfg,
        false,
        &fund.pubkey(),
        &pool_state,
        false,
        &wsol_vault,
        &token_prog,
        &ev_auth,
        2,
        Some((&scratch.pubkey(), &native_mint)),
    );
    let meta = send_tx(
        &mut svm,
        &ops,
        &[&scratch],
        &[
            create_account_ix(
                &ops.pubkey(),
                &scratch.pubkey(),
                scratch_rent,
                BASE_ACCOUNT_LEN as u64,
                &SPL_TOKEN_ID,
            ),
            ix_initialize_account3(
                &SPL_TOKEN_ID,
                &scratch.pubkey(),
                &native_mint,
                &pool_authority,
            ),
            sweep_ix,
        ],
    );

    assert_eq!(read_token_amount(&svm, &wsol_vault), pre_amount);
    let post_pool = read_pool_state(&svm, &pool_state);
    assert_eq!(post_pool.vault_0_amount, pre_pool.vault_0_amount);
    assert_eq!(post_pool.vault_1_amount, pre_pool.vault_1_amount);
    assert!(
        svm.get_account(&scratch.pubkey())
            .map(|a| a.lamports == 0)
            .unwrap_or(true),
        "scratch wSOL account must be closed"
    );
    assert_eq!(
        svm.get_account(&fund.pubkey()).unwrap().lamports - rec_pre,
        donation + scratch_rent
    );
    assert!(matches!(
        decode_all_events(&meta).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 2,
            lamports_swept,
            ..
        })] if *lamports_swept == donation
    ));
}

#[test]
fn collect_excess_lamports_shape_2_token_2022_wsol_scratch_fallback_and_cu() {
    let (mut svm, amm_id, payer, ops, fund, cfg, pool_state, wsol_vault, native_mint, token_prog) =
        setup_wsol_pool(true);
    assert_eq!(native_mint, TOKEN_2022_NATIVE_MINT_ID);
    assert_eq!(token_prog, TOKEN_2022_ID);

    let (ev_auth, _) = derive_event_authority_pda();
    let (pool_authority, _) = derive_pool_authority_pda(&pool_state);

    let pre_amount = read_token_amount(&svm, &wsol_vault);
    let pre_pool = read_pool_state(&svm, &pool_state);

    // Donate raw lamports to Token-2022 wSOL vault (`9pan9...ejP`).
    let donation = 750_000u64;
    send_tx(
        &mut svm,
        &payer,
        &[],
        &[system_ix::transfer(&payer.pubkey(), &wsol_vault, donation)],
    );

    // Pre-create Token-2022 ImmutableOwner (170 B) scratch wSOL account in its own tx
    // so the CollectExcessLamports transaction CU measurement reflects pure 0x0A cost!
    let scratch = Keypair::new();
    let scratch_rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(ACCOUNT_IMMUTABLE_OWNER_LEN);
    send_tx(
        &mut svm,
        &payer,
        &[&scratch],
        &[
            create_account_ix(
                &payer.pubkey(),
                &scratch.pubkey(),
                scratch_rent,
                ACCOUNT_IMMUTABLE_OWNER_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &scratch.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &scratch.pubkey(),
                &TOKEN_2022_NATIVE_MINT_ID,
                &pool_authority,
            ),
        ],
    );

    let rec_pre = svm.get_account(&fund.pubkey()).unwrap().lamports;
    let sweep_ix = build_collect_excess_lamports_ix(
        &amm_id,
        &ops.pubkey(),
        &cfg,
        false,
        &fund.pubkey(),
        &pool_state,
        false,
        &wsol_vault,
        &TOKEN_2022_ID,
        &ev_auth,
        2,
        Some((&scratch.pubkey(), &TOKEN_2022_NATIVE_MINT_ID)),
    );
    let meta = send_tx(&mut svm, &ops, &[], &[sweep_ix]);
    let t22_fallback_cu = meta.compute_units_consumed;
    eprintln!(
        "[TRE-28 CU] Token-2022 wSOL (9pan9...ejP) Shape 2 scratch fallback CU = {}",
        t22_fallback_cu
    );
    assert!(
        t22_fallback_cu < 30_000,
        "Token-2022 scratch-wSOL fallback CU ({t22_fallback_cu}) exceeded 30,000 CU budget"
    );

    // Canonical vault stays open with exact balance, tracked reserves, and rent floor.
    let vault_acc = svm
        .get_account(&wsol_vault)
        .expect("canonical vault remains open");
    assert_eq!(read_token_amount(&svm, &wsol_vault), pre_amount);
    let post_pool = read_pool_state(&svm, &pool_state);
    assert_eq!(post_pool.vault_0_amount, pre_pool.vault_0_amount);
    assert_eq!(post_pool.vault_1_amount, pre_pool.vault_1_amount);
    let min_rent = svm
        .get_sysvar::<Rent>()
        .minimum_balance(vault_acc.data.len());
    assert!(vault_acc.lamports >= min_rent + pre_amount);
    assert!(
        svm.get_account(&scratch.pubkey())
            .map(|a| a.lamports == 0)
            .unwrap_or(true),
        "Token-2022 scratch wSOL account must be closed"
    );
    assert_eq!(
        svm.get_account(&fund.pubkey()).unwrap().lamports - rec_pre,
        donation + scratch_rent
    );
    assert!(matches!(
        decode_all_events(&meta).as_slice(),
        [AmmEvent::ExcessLamportsSwept(ExcessLamportsSweptEvent {
            account_shape: 2,
            lamports_swept,
            ..
        })] if *lamports_swept == donation
    ));
}

// ── 8. Governance Custody Invariants ─────────────────────────────────────────

#[test]
fn governance_ops_multisig_cannot_steal_lp_alter_fees_or_redirect_creator_fees() {
    let mut fx = EscrowPoolFixture::new(
        false,
        false,
        2_500,
        120_000,
        80_000,
        1_000,
        0,
        0,
        1_000_000_000,
        1_000_000_000,
    );
    let pool = read_pool_state(&fx.svm, &fx.pool_state);

    // Accrue creator + protocol + fund fees via swap.
    let swap_ix = build_swap_base_in_ix(
        &fx.payer.pubkey(),
        &fx.pool_state,
        &fx.creator_0,
        &fx.creator_1,
        true,
        &pool,
        None,
        SwapBaseInIx::new(100_000_000, 1, 0, 0, 0),
    );
    send_tx(&mut fx.svm, &fx.payer, &[], &[swap_ix]);

    // 8a. Ops Multisig CANNOT set STATUS_DISABLE_WITHDRAW (0x02) -> InvalidPoolStatusBits (6012).
    let disable_wd_ix = build_update_pool_status_ix(
        &fx.ops_authority.pubkey(),
        &fx.amm_config,
        &fx.pool_state,
        STATUS_DISABLE_WITHDRAW,
    );
    let err_status = send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[disable_wd_ix]);
    assert_custom_err(err_status, ProtocolError::InvalidPoolStatusBits);

    // 8b. Ops Multisig CANNOT withdraw LP principal using someone else's LP tokens.
    let ops_0 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &fx.ops_authority.pubkey(),
        &fx.mint_0,
        &fx.prog_0,
        None,
        0,
        6,
    );
    let ops_1 = create_ata_and_fund(
        &mut fx.svm,
        &fx.payer,
        &fx.ops_authority.pubkey(),
        &fx.mint_1,
        &fx.prog_1,
        None,
        0,
        6,
    );
    let steal_wd_ix = build_withdraw_ix(
        &fx.ops_authority.pubkey(),
        &fx.pool_state,
        &ops_0,
        &ops_1,
        &fx.creator_lp,
        &pool,
        amm_abi::WithdrawIx::new(10_000, 0, 0, 0, 0),
    );
    let err_wd = send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[steal_wd_ix]);
    assert_ne!(err_wd.err, TransactionError::AccountNotFound);

    // 8c. Ops Multisig CANNOT redirect creator fees away from pool_creator's canonical ATAs.
    let hijack_creator_ix = build_collect_creator_fee_permissionless_ix(
        &fx.ops_authority.pubkey(),
        &fx.pool_state,
        &pool,
        &ops_0,
        &ops_1,
    );
    let err_creator = send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[hijack_creator_ix]);
    assert_custom_err(err_creator, ProtocolError::InvalidPdaDerivation);

    // 8d. Ops Multisig CANNOT redirect protocol/fund fees to an arbitrary non-canonical ATA.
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
    let hijack_proto_ix = build_collect_protocol_and_fund_fees_ix(
        &fx.ops_authority.pubkey(),
        &fx.amm_config,
        &fx.pool_state,
        &pool,
        &proto_0,
        &proto_1,
        &ops_0, // unauthorized non-fund_owner ATA
        &fund_1,
        amm_abi::CollectProtocolAndFundFeesIx::new(0, u64::MAX, u64::MAX, 0, 0),
    );
    let err_proto = send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[hijack_proto_ix]);
    assert_custom_err(err_proto, ProtocolError::InvalidPdaDerivation);

    // 8e. Ops Multisig CANNOT sweep excess lamports to a non-fund_fee_recipient (`6010`).
    let (amm_ev_auth, _) = derive_event_authority_pda();
    let bad_sweep_ix = build_collect_excess_lamports_ix(
        &fx.universal_amm_id,
        &fx.ops_authority.pubkey(),
        &fx.amm_config,
        false,
        &fx.ops_authority.pubkey(), // wrong recipient
        &fx.pool_state,
        true,
        &fx.pool_state,
        &SPL_TOKEN_ID,
        &amm_ev_auth,
        0,
        None,
    );
    let err_sweep = send_tx_expect_err(&mut fx.svm, &fx.ops_authority, &[], &[bad_sweep_ix]);
    assert_custom_err(err_sweep, ProtocolError::UnauthorizedAuthority);
}
