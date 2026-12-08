//! Comprehensive unit and LiteSVM SBF 1-unit parity suite for `UniversalAmmCore` (`TRE-30`).
//!
//! Covers:
//! - Pure-Rust PDA derivation parity against `solana-address`
//! - `is_active()` checks (`PoolState.status`, `open_time`, vault solvency, `Pausable`, UI conflict)
//! - `TransferFeeConfig` epoch transitions (`older` vs `newer`), `maximum_fee` cap, `10_000 bps`
//! - `InterestBearingConfig` / `ScaledUiAmount` raw-principal invariance
//! - `MemoTransfer` trailing read-only `SPL_MEMO_PROGRAM_ID` & `TransferHook` dynamic slices
//! - Cryptographic Ed25519 verification of Jupiter's frontend signer (`sighWH8...`) over legacy & v0 txs
//! - **1,050+ randomized swaps** in LiteSVM against compiled `universal_amm.so` across standard SPL,
//!   mismatched decimals (`0..=9`), Token-2022 `TransferFeeConfig` (`0..=10_000 bps`),
//!   `InterestBearingConfig`, `MemoTransfer`, `SwapBaseIn`, `SwapBaseOut`, and `quote + 1` slippage.

use amm_abi::{
    token_program_flags, AddressingMode, CurveType, FeeCollectionMode, InitializeAmmConfigIx,
    InitializeIx, PoolState, ProtocolError, DISABLE_DEPOSIT, DISABLE_SWAP, DISABLE_WITHDRAW,
    EMERGENCY_WITHDRAW_ONLY, POOL_STATE_DISCRIMINATOR, POOL_STATE_SIZE, POOL_STATE_VERSION,
};
use amm_math::{calculate_inverse_transfer_fee, TransferFeeConfig};
use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use jupiter_amm::{
    account_data_requires_incoming_memo, derive_event_authority, derive_extra_account_metas_pda,
    derive_pool_authority, jupiter_frontend_signer_pubkey, parse_mint_state,
    verify_jupiter_frontend_signature, verify_jupiter_frontend_signer_in_tx,
    verify_signer_in_serialized_tx, BridgeAccountsType, BridgeClockRef, BridgeFeeMode,
    BridgeQuoteParams, BridgeSwapMode, BridgeSwapParams, RawKey, UniversalAmmCore,
    UniversalAmmError, DEX_LABEL, JUPITER_FRONTEND_SIGNER_STR, SPL_MEMO_PROGRAM_ID,
    UNIVERSAL_AMM_PROGRAM_ID,
};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::{v0::Message as V0Message, Hash, Message, VersionedMessage};
use solana_rent::Rent;
use solana_signer::Signer;
use solana_transaction::{versioned::VersionedTransaction, Signature, Transaction};
use solana_transaction_error::TransactionError;
use universal_amm_litesvm_tests::{
    build_initialize_amm_config_ix, build_initialize_ix, create_account_ix, create_ata_and_fund,
    create_spl_account, create_spl_mint, create_t22_mint_with_transfer_fee, derive_amm_config_pda,
    derive_ata, derive_canonical_pool_pda, derive_lp_mint_pda, derive_pool_authority_pda,
    ix_initialize_account3, ix_initialize_immutable_owner, ix_initialize_mint2, ix_mint_to_checked,
    read_pool_state, read_token_amount, seed_universal_amm_program_data, send_tx,
    send_tx_expect_err, setup_svm_with_universal_amm, BASE_ACCOUNT_LEN, SPL_TOKEN_ID,
    SYSTEM_PROGRAM_ID, TOKEN_2022_ID,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        if lo >= hi_inclusive {
            return lo;
        }
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }
}

fn make_spl_mint_bytes(decimals: u8) -> Vec<u8> {
    let mut buf = vec![0u8; 82];
    buf[44] = decimals;
    buf[45] = 1; // is_initialized
    buf
}

fn make_t22_mint_bytes(decimals: u8, tlvs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut buf = vec![0u8; 166];
    buf[44] = decimals;
    buf[45] = 1;
    buf[46] = 1; // freeze_authority = Some([0;32])
    buf[165] = 1; // AccountType::Mint
    for (tag, val) in tlvs {
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
        buf.extend_from_slice(val);
    }
    buf
}

fn make_transfer_fee_tlv(
    older_epoch: u64,
    older_max_fee: u64,
    older_bps: u16,
    newer_epoch: u64,
    newer_max_fee: u64,
    newer_bps: u16,
) -> Vec<u8> {
    let mut val = vec![0u8; 108];
    val[72..80].copy_from_slice(&older_epoch.to_le_bytes());
    val[80..88].copy_from_slice(&older_max_fee.to_le_bytes());
    val[88..90].copy_from_slice(&older_bps.to_le_bytes());
    val[90..98].copy_from_slice(&newer_epoch.to_le_bytes());
    val[98..106].copy_from_slice(&newer_max_fee.to_le_bytes());
    val[106..108].copy_from_slice(&newer_bps.to_le_bytes());
    val
}

fn make_token_account_bytes(
    mint: &RawKey,
    amount: u64,
    is_t22: bool,
    tlvs: &[(u16, &[u8])],
) -> Vec<u8> {
    let base_len = if is_t22 { 166 } else { 165 };
    let mut buf = vec![0u8; base_len];
    buf[0..32].copy_from_slice(mint);
    buf[32..64].copy_from_slice(&[7u8; 32]);
    buf[64..72].copy_from_slice(&amount.to_le_bytes());
    buf[108] = 1; // initialized
    if is_t22 {
        buf[165] = 2; // AccountType::Account
        for (tag, val) in tlvs {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
            buf.extend_from_slice(val);
        }
    }
    buf
}

#[allow(clippy::too_many_arguments)]
fn make_synthetic_pool_bytes(
    mint_0: RawKey,
    mint_1: RawKey,
    vault_0: RawKey,
    vault_1: RawKey,
    prog_0: RawKey,
    prog_1: RawKey,
    vault_0_amount: u64,
    vault_1_amount: u64,
) -> Vec<u8> {
    let mut pool = PoolState::new_zeroed();
    pool.discriminator = POOL_STATE_DISCRIMINATOR;
    pool.version = POOL_STATE_VERSION;
    pool.token_0_mint = mint_0;
    pool.token_1_mint = mint_1;
    pool.token_0_vault = vault_0;
    pool.token_1_vault = vault_1;
    pool.token_0_program = prog_0;
    pool.token_1_program = prog_1;
    pool.mint_0_decimals = 6;
    pool.mint_1_decimals = 9;
    pool.lp_decimals = 9;
    pool.trade_fee_rate = 2_500; // 25 bps
    pool.protocol_fee_rate = 120_000;
    pool.fund_fee_rate = 80_000;
    pool.creator_fee_rate = 500; // 5 bps
    pool.lp_supply = 1_000_000_000;
    pool.vault_0_amount = vault_0_amount;
    pool.vault_1_amount = vault_1_amount;
    pool.open_time = 1_700_000_000;
    pool.as_bytes().to_vec()
}

fn ix_t22_init_interest_bearing(mint: &Address, authority: &Address, rate_bps: i16) -> Instruction {
    let mut data = Vec::with_capacity(36);
    data.push(33);
    data.push(0);
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&rate_bps.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_t22_reallocate_memo_transfer(
    account: &Address,
    payer: &Address,
    owner: &Address,
) -> Instruction {
    let mut data = Vec::with_capacity(3);
    data.push(29); // TokenInstruction::Reallocate
    data.extend_from_slice(&8u16.to_le_bytes()); // ExtensionType::MemoTransfer = 8
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(*owner, true),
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
        data: vec![30, 0],
    }
}

fn ix_t22_set_transfer_fee(
    mint: &Address,
    authority: &Address,
    bps: u16,
    max_fee: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.push(26); // TransferFeeInstruction
    data.push(5); // SetTransferFee
    data.extend_from_slice(&bps.to_le_bytes());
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

fn svm_lookup<'a>(
    accounts: &'a [(RawKey, Account)],
) -> impl FnMut(&RawKey) -> Option<(&'a [u8], &'a RawKey)> {
    move |key: &RawKey| {
        accounts
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, acc)| (acc.data.as_slice(), acc.owner.as_array()))
    }
}

fn snapshot_core_from_svm(svm: &LiteSVM, core: &mut UniversalAmmCore) {
    let keys = core.get_accounts_to_update();
    let fetched: Vec<(RawKey, Account)> = keys
        .iter()
        .filter_map(|k| {
            let addr = Address::new_from_array(*k);
            svm.get_account(&addr).map(|acc| (*k, acc))
        })
        .collect();
    core.update_from_accounts(svm_lookup(&fetched))
        .expect("core.update_from_accounts from LiteSVM must succeed");
}

fn core_metas_to_instruction(metas: &jupiter_amm::BridgeSwapAndAccountMetas) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(metas.program_id),
        accounts: metas
            .account_metas
            .iter()
            .map(|m| {
                let addr = Address::new_from_array(m.pubkey);
                if m.is_writable {
                    AccountMeta::new(addr, m.is_signer)
                } else {
                    AccountMeta::new_readonly(addr, m.is_signer)
                }
            })
            .collect(),
        data: metas.instruction_data.to_vec(),
    }
}

#[test]
fn pda_derivation_matches_solana_address() {
    let pool_addr = Address::new_unique();
    let hook_prog = Address::new_unique();
    let mint = Address::new_unique();

    let (got_auth, got_auth_bump) =
        derive_pool_authority(pool_addr.as_array(), &UNIVERSAL_AMM_PROGRAM_ID);
    let (exp_auth, exp_auth_bump) = derive_pool_authority_pda(&pool_addr);
    assert_eq!(got_auth, exp_auth.to_bytes());
    assert_eq!(got_auth_bump, exp_auth_bump);

    let (got_ev, got_ev_bump) = derive_event_authority(&UNIVERSAL_AMM_PROGRAM_ID);
    let (exp_ev, exp_ev_bump) = universal_amm_litesvm_tests::derive_event_authority_pda();
    assert_eq!(got_ev, exp_ev.to_bytes());
    assert_eq!(got_ev_bump, exp_ev_bump);

    let (got_extra, got_extra_bump) =
        derive_extra_account_metas_pda(mint.as_array(), hook_prog.as_array());
    let (exp_extra, exp_extra_bump) =
        Address::find_program_address(&[b"extra-account-metas", mint.as_ref()], &hook_prog);
    assert_eq!(got_extra, exp_extra.to_bytes());
    assert_eq!(got_extra_bump, exp_extra_bump);
}

#[test]
fn is_active_enforces_status_open_time_solvency_pause_and_ui_conflict() {
    let pool_key = [11u8; 32];
    let mint_0 = [1u8; 32];
    let mint_1 = [2u8; 32];
    let vault_0 = [21u8; 32];
    let vault_1 = [22u8; 32];
    let spl_id = SPL_TOKEN_ID.to_bytes();
    let t22_id = TOKEN_2022_ID.to_bytes();

    let clock = BridgeClockRef::from_values(100, 1_700_000_000, 5, 6, 1_700_000_000);
    let mut pool_bytes = make_synthetic_pool_bytes(
        mint_0, mint_1, vault_0, vault_1, spl_id, t22_id, 10_000_000, 10_000_000,
    );
    let mut core = UniversalAmmCore::from_keyed_account(
        pool_key,
        &pool_bytes,
        &UNIVERSAL_AMM_PROGRAM_ID,
        clock.clone(),
    )
    .unwrap();

    assert_eq!(core.label(), DEX_LABEL);
    assert!(core.supports_exact_out());
    assert!(!core.has_dynamic_accounts());
    assert_eq!(core.get_accounts_len(), 13);

    let m0_bytes = make_spl_mint_bytes(6);
    let m1_bytes = make_t22_mint_bytes(9, &[]);
    let v0_bytes = make_token_account_bytes(&mint_0, 10_000_000, false, &[]);
    let v1_bytes = make_token_account_bytes(&mint_1, 10_000_000, true, &[]);

    let refresh = |core: &mut UniversalAmmCore, pb: &[u8], m1b: &[u8], v0b: &[u8]| {
        core.update_from_accounts(|k| {
            if k == &pool_key {
                Some((pb, &UNIVERSAL_AMM_PROGRAM_ID))
            } else if k == &vault_0 {
                Some((v0b, &spl_id))
            } else if k == &vault_1 {
                Some((&v1_bytes, &t22_id))
            } else if k == &mint_0 {
                Some((&m0_bytes, &spl_id))
            } else if k == &mint_1 {
                Some((m1b, &t22_id))
            } else {
                None
            }
        })
        .unwrap();
    };

    refresh(&mut core, &pool_bytes, &m1_bytes, &v0_bytes);
    assert!(core.is_active());

    // 1. Before open_time -> inactive and quote rejected.
    clock.update_values(100, 1_699_999_000, 5, 6, 1_699_999_999);
    assert!(!core.is_active());
    let q_res = core.quote(&BridgeQuoteParams {
        amount: 100_000,
        input_mint: mint_0,
        output_mint: mint_1,
        swap_mode: BridgeSwapMode::ExactIn,
        fee_mode: BridgeFeeMode::Normal,
    });
    assert!(matches!(q_res, Err(UniversalAmmError::PoolInactive(_))));
    clock.update_values(100, 1_700_000_000, 5, 6, 1_700_000_000);

    // 2. PoolState.status checks: DISABLE_DEPOSIT / DISABLE_WITHDRAW keep swaps active;
    // DISABLE_SWAP (0x04), EMERGENCY_WITHDRAW_ONLY (0x08), and reserved bits (0x10) disable.
    for (status_byte, expected_active) in [
        (0x00u8, true),
        (DISABLE_DEPOSIT, true),
        (DISABLE_WITHDRAW, true),
        (DISABLE_SWAP, false),
        (EMERGENCY_WITHDRAW_ONLY, false),
        (DISABLE_SWAP | EMERGENCY_WITHDRAW_ONLY, false),
        (0x10u8, false),
    ] {
        pool_bytes[296] = status_byte;
        refresh(&mut core, &pool_bytes, &m1_bytes, &v0_bytes);
        assert_eq!(core.is_active(), expected_active, "status={status_byte:#x}");
    }
    pool_bytes[296] = 0;

    // 3. Vault solvency violation (`raw_vault < tracked_vault`) -> inactive.
    let insolvent_v0 = make_token_account_bytes(&mint_0, 9_999_999, false, &[]);
    refresh(&mut core, &pool_bytes, &m1_bytes, &insolvent_v0);
    assert!(!core.is_active());

    // 4. Pausable mint (`ext = 26`, paused = 1) -> inactive.
    let mut pausable_val = vec![0u8; 33];
    pausable_val[32] = 1;
    let paused_m1 = make_t22_mint_bytes(9, &[(26, &pausable_val)]);
    refresh(&mut core, &pool_bytes, &paused_m1, &v0_bytes);
    assert!(!core.is_active());

    // 5. Conflicting InterestBearingConfig (10) + ScaledUiAmount (25) -> inactive.
    let conflict_m1 = make_t22_mint_bytes(9, &[(10, &[0u8; 52]), (25, &[0u8; 56])]);
    refresh(&mut core, &pool_bytes, &conflict_m1, &v0_bytes);
    assert!(!core.is_active());
}

#[test]
fn transfer_fee_epoch_transition_and_100_percent_cap_and_raw_principal_math() {
    let pool_key = [12u8; 32];
    let mint_0 = [1u8; 32];
    let mint_1 = [2u8; 32];
    let vault_0 = [21u8; 32];
    let vault_1 = [22u8; 32];
    let t22_id = TOKEN_2022_ID.to_bytes();

    // Epoch 9 uses older schedule (100 bps, max 10_000); Epoch 10 transitions to newer (10_000 bps / 100%, max 500).
    let tf_tlv = make_transfer_fee_tlv(5, 10_000, 100, 10, 500, 10_000);
    let m0_bytes = make_t22_mint_bytes(6, &[(1, &tf_tlv)]);
    let m1_bytes = make_t22_mint_bytes(9, &[(25, &[0u8; 56])]); // ScaledUiAmount -> raw principal
    assert!(
        parse_mint_state(&m1_bytes, &t22_id)
            .unwrap()
            .has_scaled_ui_amount
    );

    let v0_bytes = make_token_account_bytes(&mint_0, 100_000_000, true, &[]);
    let v1_bytes = make_token_account_bytes(&mint_1, 100_000_000, true, &[]);
    let pool_bytes = make_synthetic_pool_bytes(
        mint_0,
        mint_1,
        vault_0,
        vault_1,
        t22_id,
        t22_id,
        100_000_000,
        100_000_000,
    );

    let clock = BridgeClockRef::from_values(100, 1_700_000_000, 9, 10, 1_700_000_100);
    let mut core = UniversalAmmCore::from_keyed_account(
        pool_key,
        &pool_bytes,
        &UNIVERSAL_AMM_PROGRAM_ID,
        clock.clone(),
    )
    .unwrap();
    core.update_from_accounts(|k| {
        if k == &pool_key {
            Some((&pool_bytes, &UNIVERSAL_AMM_PROGRAM_ID))
        } else if k == &vault_0 {
            Some((&v0_bytes, &t22_id))
        } else if k == &vault_1 {
            Some((&v1_bytes, &t22_id))
        } else if k == &mint_0 {
            Some((&m0_bytes, &t22_id))
        } else if k == &mint_1 {
            Some((&m1_bytes, &t22_id))
        } else {
            None
        }
    })
    .unwrap();

    // Epoch 9 -> older fee (100 bps, cap 10_000) -> 1% of 100_000 = 1_000.
    let q9 = core
        .quote(&BridgeQuoteParams {
            amount: 100_000,
            input_mint: mint_0,
            output_mint: mint_1,
            swap_mode: BridgeSwapMode::ExactIn,
            fee_mode: BridgeFeeMode::Normal,
        })
        .unwrap();
    assert_eq!(q9.inbound_transfer_fee, 1_000);

    // Advance ClockRef to epoch 10 WITHOUT calling update() -> pure quote() switches to newer 100% capped at 500!
    clock.update_values(200, 1_700_000_200, 10, 11, 1_700_000_200);
    let q10 = core
        .quote(&BridgeQuoteParams {
            amount: 100_000,
            input_mint: mint_0,
            output_mint: mint_1,
            swap_mode: BridgeSwapMode::ExactIn,
            fee_mode: BridgeFeeMode::Normal,
        })
        .unwrap();
    assert_eq!(q10.inbound_transfer_fee, 500);
    assert!(q10.out_amount > q9.out_amount);
}

#[test]
fn memo_transfer_and_dynamic_transfer_hook_account_metas() {
    let pool_key = [15u8; 32];
    let mint_0 = [1u8; 32];
    let mint_1 = [2u8; 32];
    let vault_0 = [21u8; 32];
    let vault_1 = [22u8; 32];
    let t22_id = TOKEN_2022_ID.to_bytes();
    let hook_prog = [55u8; 32];
    let extra_acc = [66u8; 32];

    let mut hook_tlv = vec![0u8; 64];
    hook_tlv[32..64].copy_from_slice(&hook_prog);
    let m0_bytes = make_t22_mint_bytes(6, &[(14, &hook_tlv)]);
    let m1_bytes = make_t22_mint_bytes(9, &[]);
    let v0_bytes = make_token_account_bytes(&mint_0, 50_000_000, true, &[]);
    let v1_bytes = make_token_account_bytes(&mint_1, 50_000_000, true, &[]);

    let (extra_pda, _) = derive_extra_account_metas_pda(&mint_0, &hook_prog);
    let mut extra_list_data = vec![0u8; 16 + 35];
    extra_list_data[12..16].copy_from_slice(&1u32.to_le_bytes()); // count = 1
    extra_list_data[16] = 0; // static pubkey
    extra_list_data[17..49].copy_from_slice(&extra_acc);
    extra_list_data[49] = 0; // is_signer
    extra_list_data[50] = 1; // is_writable

    let mut pool_bytes = make_synthetic_pool_bytes(
        mint_0, mint_1, vault_0, vault_1, t22_id, t22_id, 50_000_000, 50_000_000,
    );
    pool_bytes[304] = token_program_flags::TOKEN_0_IS_2022
        | token_program_flags::TOKEN_1_IS_2022
        | token_program_flags::TOKEN_0_HAS_ACTIVE_HOOK;

    let clock = BridgeClockRef::from_values(100, 1_700_000_000, 5, 6, 1_700_000_000);
    let mut core = UniversalAmmCore::from_keyed_account(
        pool_key,
        &pool_bytes,
        &UNIVERSAL_AMM_PROGRAM_ID,
        clock,
    )
    .unwrap();
    assert!(core.has_dynamic_accounts());
    core.update_from_accounts(|k| {
        if k == &pool_key {
            Some((&pool_bytes, &UNIVERSAL_AMM_PROGRAM_ID))
        } else if k == &vault_0 {
            Some((&v0_bytes, &t22_id))
        } else if k == &vault_1 {
            Some((&v1_bytes, &t22_id))
        } else if k == &mint_0 {
            Some((&m0_bytes, &t22_id))
        } else if k == &mint_1 {
            Some((&m1_bytes, &t22_id))
        } else if k == &extra_pda {
            Some((&extra_list_data, &hook_prog))
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(core.get_accounts_len(), 13 + 3 + 1); // 13 + [hook_prog, extra_pda, extra_acc] + conservative memo

    let dst_memo_ata = [88u8; 32];
    let dst_bytes = make_token_account_bytes(&mint_1, 0, true, &[(8, &[1])]);
    assert!(account_data_requires_incoming_memo(&dst_bytes));
    assert!(core
        .register_destination_account(dst_memo_ata, &dst_bytes, &t22_id)
        .unwrap());

    let metas = core
        .get_swap_and_account_metas(&BridgeSwapParams {
            swap_mode: BridgeSwapMode::ExactIn,
            in_amount: 100_000,
            out_amount: 90_000,
            source_mint: mint_0,
            destination_mint: mint_1,
            source_token_account: [77u8; 32],
            destination_token_account: dst_memo_ata,
            token_transfer_authority: [99u8; 32],
            user: [99u8; 32],
            payer: [99u8; 32],
            referrer_token_account: None,
            jupiter_program_id: [123u8; 32],
            missing_dynamic_accounts_as_default: false,
            destination_requires_memo: None,
            referral_requires_memo: None,
        })
        .unwrap();

    assert!(metas.memo_program_appended);
    assert_eq!(metas.account_metas.len(), 13 + 3 + 1);
    assert_eq!(
        metas.remaining_accounts_slices[0].accounts_type,
        BridgeAccountsType::TransferHookA
    );
    assert_eq!(metas.remaining_accounts_slices[0].length, 3);
    let last_meta = metas.account_metas.last().unwrap();
    assert_eq!(last_meta.pubkey, SPL_MEMO_PROGRAM_ID);
    assert!(!last_meta.is_writable);
    assert!(!last_meta.is_signer);
}

#[test]
fn cryptographic_jupiter_frontend_signer_verification_rejects_forged_and_naive_presence() {
    // 1. Canonical pubkey Base58 roundtrip check.
    let canonical_jup_key = jupiter_frontend_signer_pubkey();
    assert_eq!(
        bs58::encode(canonical_jup_key).into_string(),
        JUPITER_FRONTEND_SIGNER_STR
    );

    // 2. Build a real Ed25519 keypair to test full Solana legacy + v0 Transaction wire verification.
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let signer_raw: RawKey = signing_key.verifying_key().to_bytes();
    let signer_addr = Address::new_from_array(signer_raw);
    let payer = Keypair::new();
    let dest = Address::new_unique();

    let dummy_ix = Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(signer_addr, true),
            AccountMeta::new_readonly(dest, false),
        ],
        data: vec![1, 2, 3, 4],
    };

    fn serialize_wire_tx(signatures: &[Signature], msg_bytes: &[u8]) -> Vec<u8> {
        assert!(signatures.len() < 128);
        let mut out = Vec::with_capacity(1 + signatures.len() * 64 + msg_bytes.len());
        out.push(signatures.len() as u8);
        for sig in signatures {
            out.extend_from_slice(sig.as_ref());
        }
        out.extend_from_slice(msg_bytes);
        out
    }

    // Legacy serialized Transaction signed by both payer and signer_addr.
    let msg = Message::new(std::slice::from_ref(&dummy_ix), Some(&payer.pubkey()));
    let msg_bytes = msg.serialize();
    let sig_jup = signing_key.sign(&msg_bytes).to_bytes();
    let sig_payer = payer.sign_message(&msg_bytes);
    let mut tx = Transaction::new_unsigned(msg);
    tx.signatures = vec![sig_payer, Signature::from(sig_jup)];
    let wire_tx = serialize_wire_tx(&tx.signatures, &msg_bytes);
    assert!(verify_signer_in_serialized_tx(&wire_tx, &signer_raw).is_ok());

    // v0 serialized VersionedTransaction signed by both payer and signer_addr.
    let v0_msg = VersionedMessage::V0(
        V0Message::try_compile(&payer.pubkey(), &[dummy_ix], &[], Hash::default()).unwrap(),
    );
    let v0_msg_bytes = v0_msg.serialize();
    let v0_sig_jup = signing_key.sign(&v0_msg_bytes).to_bytes();
    let v0_sig_payer = payer.sign_message(&v0_msg_bytes);
    let v0_tx = VersionedTransaction {
        signatures: vec![v0_sig_payer, Signature::from(v0_sig_jup)],
        message: v0_msg,
    };
    let wire_v0_tx = serialize_wire_tx(&v0_tx.signatures, &v0_msg_bytes);
    assert!(verify_signer_in_serialized_tx(&wire_v0_tx, &signer_raw).is_ok());

    // 3. Forged signature (flip 1 bit) -> MUST fail.
    let mut forged = wire_tx.clone();
    forged[68] ^= 0x01;
    assert!(matches!(
        verify_signer_in_serialized_tx(&forged, &signer_raw),
        Err(UniversalAmmError::InvalidSignature(_))
    ));

    // 4. Tampered message byte after signing -> MUST fail.
    let mut tampered = wire_tx.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    assert!(matches!(
        verify_signer_in_serialized_tx(&tampered, &signer_raw),
        Err(UniversalAmmError::InvalidSignature(_))
    ));

    // 5. Naive account-key presence attack: canonical Jupiter pubkey placed as NON-SIGNER
    // (`is_signer = false`) inside `account_keys` -> MUST fail!
    let jup_addr = Address::new_from_array(canonical_jup_key);
    let naive_ix = Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(jup_addr, false), // non-signer!
        ],
        data: vec![9, 9],
    };
    let naive_tx = Transaction::new_signed_with_payer(
        &[naive_ix],
        Some(&payer.pubkey()),
        &[&payer],
        Hash::default(),
    );
    let naive_msg_bytes = naive_tx.message.serialize();
    let wire_naive_tx = serialize_wire_tx(&naive_tx.signatures, &naive_msg_bytes);
    assert!(matches!(
        verify_jupiter_frontend_signer_in_tx(&wire_naive_tx),
        Err(UniversalAmmError::InvalidSignature(_))
    ));

    // 6. Missing signer & direct invalid raw signature against `sighWH8...` -> MUST fail.
    assert!(matches!(
        verify_jupiter_frontend_signer_in_tx(&wire_tx),
        Err(UniversalAmmError::InvalidSignature(_))
    ));
    assert!(matches!(
        verify_jupiter_frontend_signature(b"hello jupiter", &[0u8; 64]),
        Err(UniversalAmmError::InvalidSignature(_))
    ));
}

#[allow(dead_code)]
struct PoolHarness {
    svm: LiteSVM,
    payer: Keypair,
    pool_state: Address,
    mint_0: Address,
    mint_1: Address,
    user_0: Address,
    user_1: Address,
    prog_0: Address,
    prog_1: Address,
    core: UniversalAmmCore,
}

impl PoolHarness {
    #[allow(clippy::too_many_arguments)]
    fn create(
        dec_a: u8,
        dec_b: u8,
        tax_a: Option<(u16, u64)>,
        tax_b: Option<(u16, u64)>,
        interest_bearing_b: bool,
        init_0: u64,
        init_1: u64,
        trade_fee_rate: u32,
        protocol_fee_rate: u32,
        fund_fee_rate: u32,
        creator_fee_rate: u32,
    ) -> Self {
        let (mut svm, _) = setup_svm_with_universal_amm();
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();

        let ops = Keypair::new();
        svm.airdrop(&ops.pubkey(), 20_000_000_000).unwrap();
        seed_universal_amm_program_data(&mut svm, Some(&ops.pubkey()));

        let (amm_config, _) = derive_amm_config_pda(0);
        let cfg_ix = build_initialize_amm_config_ix(
            &ops.pubkey(),
            &amm_config,
            &Keypair::new().pubkey(),
            &Keypair::new().pubkey(),
            &ops.pubkey(),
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
        send_tx(&mut svm, &ops, &[], &[cfg_ix]);

        let mint_a = match tax_a {
            Some((bps, max_fee)) => (
                create_t22_mint_with_transfer_fee(
                    &mut svm,
                    &payer,
                    &payer.pubkey(),
                    dec_a,
                    bps,
                    max_fee,
                ),
                TOKEN_2022_ID,
            ),
            None => (
                create_spl_mint(&mut svm, &payer, &payer.pubkey(), dec_a),
                SPL_TOKEN_ID,
            ),
        };

        let mint_b = match (tax_b, interest_bearing_b) {
            (Some((bps, max_fee)), false) => (
                create_t22_mint_with_transfer_fee(
                    &mut svm,
                    &payer,
                    &payer.pubkey(),
                    dec_b,
                    bps,
                    max_fee,
                ),
                TOKEN_2022_ID,
            ),
            (None, true) => {
                let mint = Keypair::new();
                let space = 166 + 4 + 52;
                let rent = svm.get_sysvar::<Rent>().minimum_balance(space);
                send_tx(
                    &mut svm,
                    &payer,
                    &[&mint],
                    &[
                        create_account_ix(
                            &payer.pubkey(),
                            &mint.pubkey(),
                            rent,
                            space as u64,
                            &TOKEN_2022_ID,
                        ),
                        ix_t22_init_interest_bearing(&mint.pubkey(), &payer.pubkey(), 500),
                        ix_initialize_mint2(
                            &TOKEN_2022_ID,
                            &mint.pubkey(),
                            dec_b,
                            &payer.pubkey(),
                            None,
                        ),
                    ],
                );
                (mint, TOKEN_2022_ID)
            }
            (None, false) => (
                create_spl_mint(&mut svm, &payer, &payer.pubkey(), dec_b),
                SPL_TOKEN_ID,
            ),
            _ => panic!("invalid test mint combination"),
        };

        let ((m0_kp, prog_0), (m1_kp, prog_1)) =
            if mint_a.0.pubkey().to_bytes() < mint_b.0.pubkey().to_bytes() {
                (mint_a, mint_b)
            } else {
                (mint_b, mint_a)
            };
        let mint_0 = m0_kp.pubkey();
        let mint_1 = m1_kp.pubkey();

        // Mint abundant user funds for 250+ consecutive swaps.
        let fund_0 = init_0.saturating_mul(20);
        let fund_1 = init_1.saturating_mul(20);
        let dec_0 = svm.get_account(&mint_0).unwrap().data[44];
        let dec_1 = svm.get_account(&mint_1).unwrap().data[44];
        let user_0 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &mint_0,
            &prog_0,
            Some(&payer),
            fund_0,
            dec_0,
        );
        let user_1 = create_ata_and_fund(
            &mut svm,
            &payer,
            &payer.pubkey(),
            &mint_1,
            &prog_1,
            Some(&payer),
            fund_1,
            dec_1,
        );

        let (pool_state, _) =
            derive_canonical_pool_pda(CurveType::Cpmm as u8, &amm_config, &mint_0, &mint_1, 0);
        let creator_lp_ata = derive_ata(
            &payer.pubkey(),
            &SPL_TOKEN_ID,
            &derive_lp_mint_pda(&pool_state).0,
        );

        let cur_time = svm.get_sysvar::<Clock>().unix_timestamp;
        let init_ix = build_initialize_ix(
            &payer.pubkey(),
            &amm_config,
            &pool_state,
            false,
            &mint_0,
            &mint_1,
            &user_0,
            &user_1,
            &creator_lp_ata,
            &prog_0,
            &prog_1,
            InitializeIx::new(
                CurveType::Cpmm as u8,
                AddressingMode::CanonicalPda as u8,
                FeeCollectionMode::Compounding as u8,
                0,
                0,
                0,
                0,
                0,
                creator_fee_rate,
                init_0,
                init_1,
                cur_time,
            ),
        );
        send_tx(&mut svm, &payer, &[], &[init_ix]);

        let svm_clock = svm.get_sysvar::<Clock>();
        let clock_ref = BridgeClockRef::from_values(
            svm_clock.slot,
            svm_clock.epoch_start_timestamp,
            svm_clock.epoch,
            svm_clock.leader_schedule_epoch,
            svm_clock.unix_timestamp,
        );
        let pool_acc = svm.get_account(&pool_state).unwrap();
        let mut core = UniversalAmmCore::from_keyed_account(
            pool_state.to_bytes(),
            &pool_acc.data,
            pool_acc.owner.as_array(),
            clock_ref,
        )
        .unwrap();
        snapshot_core_from_svm(&svm, &mut core);

        Self {
            svm,
            payer,
            pool_state,
            mint_0,
            mint_1,
            user_0,
            user_1,
            prog_0,
            prog_1,
            core,
        }
    }

    fn run_randomized_parity_swaps(
        &mut self,
        rng: &mut XorShift64,
        target_executed: usize,
        min_amt: u64,
        max_amt_divisor: u64,
        label: &str,
    ) -> (usize, usize, usize) {
        let jup_id = [99u8; 32];
        let mut attempted = 0usize;
        let mut executed = 0usize;
        let mut skip_quote_err = 0usize;
        let mut skip_zero_output = 0usize;
        let mut skip_insufficient_balance = 0usize;
        let max_attempts = target_executed * 20;

        while executed < target_executed {
            attempted += 1;
            assert!(
                attempted <= max_attempts,
                "{label}: exceeded max_attempts ({max_attempts}); executed={executed}"
            );

            let svm_clock = self.svm.get_sysvar::<Clock>();
            self.core.clock_ref().update_values(
                svm_clock.slot,
                svm_clock.epoch_start_timestamp,
                svm_clock.epoch,
                svm_clock.leader_schedule_epoch,
                svm_clock.unix_timestamp,
            );
            snapshot_core_from_svm(&self.svm, &mut self.core);
            assert!(
                self.core.is_active(),
                "{label}: pool must be active at attempt {attempted}"
            );

            let zero_to_one = (rng.next_u64() & 1) == 0;
            let exact_out = (rng.next_u64() & 1) == 1;
            let (in_mint, out_mint, in_ata, out_ata, out_prog) = if zero_to_one {
                (
                    self.mint_0,
                    self.mint_1,
                    self.user_0,
                    self.user_1,
                    self.prog_1,
                )
            } else {
                (
                    self.mint_1,
                    self.mint_0,
                    self.user_1,
                    self.user_0,
                    self.prog_0,
                )
            };

            let (r0, r1) = self.core.effective_reserves().unwrap();
            let (r_in, r_out) = if zero_to_one { (r0, r1) } else { (r1, r0) };

            let (swap_mode, amount) = if exact_out {
                let cap = (r_out / max_amt_divisor).max(min_amt + 1);
                (BridgeSwapMode::ExactOut, rng.range_u64(min_amt, cap))
            } else {
                let cap = (r_in / max_amt_divisor).max(min_amt + 1);
                (BridgeSwapMode::ExactIn, rng.range_u64(min_amt, cap))
            };

            let Ok(q) = self.core.quote(&BridgeQuoteParams {
                amount,
                input_mint: in_mint.to_bytes(),
                output_mint: out_mint.to_bytes(),
                swap_mode,
                fee_mode: BridgeFeeMode::Normal,
            }) else {
                skip_quote_err += 1;
                continue;
            };
            if q.in_amount == 0 || q.out_amount == 0 {
                skip_zero_output += 1;
                continue;
            }

            // Verify user has sufficient funds; otherwise advance RNG.
            let pre_in = read_token_amount(&self.svm, &in_ata);
            let pre_out = read_token_amount(&self.svm, &out_ata);
            if pre_in < q.in_amount {
                skip_insufficient_balance += 1;
                continue;
            }

            // Periodically test mandatory `min_out = quote + 1` slippage revert (`6026`).
            if executed == 0 && swap_mode == BridgeSwapMode::ExactIn {
                let bad_metas = self
                    .core
                    .get_swap_and_account_metas(&BridgeSwapParams {
                        swap_mode,
                        in_amount: q.in_amount,
                        out_amount: q.out_amount + 1,
                        source_mint: in_mint.to_bytes(),
                        destination_mint: out_mint.to_bytes(),
                        source_token_account: in_ata.to_bytes(),
                        destination_token_account: out_ata.to_bytes(),
                        token_transfer_authority: self.payer.pubkey().to_bytes(),
                        user: self.payer.pubkey().to_bytes(),
                        payer: self.payer.pubkey().to_bytes(),
                        referrer_token_account: None,
                        jupiter_program_id: jup_id,
                        missing_dynamic_accounts_as_default: false,
                        destination_requires_memo: None,
                        referral_requires_memo: None,
                    })
                    .unwrap();
                let bad_ix = core_metas_to_instruction(&bad_metas);
                let err = send_tx_expect_err(&mut self.svm, &self.payer, &[], &[bad_ix]);
                assert!(matches!(
                    err.err,
                    TransactionError::InstructionError(_, InstructionError::Custom(code))
                        if code == ProtocolError::SlippageExceeded as u32
                ));
            }

            let metas = self
                .core
                .get_swap_and_account_metas(&BridgeSwapParams {
                    swap_mode,
                    in_amount: q.in_amount,
                    out_amount: if swap_mode == BridgeSwapMode::ExactOut {
                        amount
                    } else {
                        q.out_amount
                    },
                    source_mint: in_mint.to_bytes(),
                    destination_mint: out_mint.to_bytes(),
                    source_token_account: in_ata.to_bytes(),
                    destination_token_account: out_ata.to_bytes(),
                    token_transfer_authority: self.payer.pubkey().to_bytes(),
                    user: self.payer.pubkey().to_bytes(),
                    payer: self.payer.pubkey().to_bytes(),
                    referrer_token_account: None,
                    jupiter_program_id: jup_id,
                    missing_dynamic_accounts_as_default: false,
                    destination_requires_memo: None,
                    referral_requires_memo: None,
                })
                .unwrap();

            let expected_memo = out_prog == TOKEN_2022_ID;
            assert_eq!(metas.memo_program_appended, expected_memo);
            assert_eq!(metas.account_metas.len(), 13 + usize::from(expected_memo));
            let ix = core_metas_to_instruction(&metas);
            send_tx(&mut self.svm, &self.payer, &[], &[ix]);

            let post_in = read_token_amount(&self.svm, &in_ata);
            let post_out = read_token_amount(&self.svm, &out_ata);
            let actual_in_delta = pre_in - post_in;
            let actual_out_delta = post_out - pre_out;

            assert_eq!(
                actual_in_delta, q.in_amount,
                "1-unit IN mismatch at executed={executed} ({swap_mode:?}, zero_to_one={zero_to_one})"
            );
            assert_eq!(
                actual_out_delta, q.out_amount,
                "1-unit OUT mismatch at executed={executed} ({swap_mode:?}, zero_to_one={zero_to_one})"
            );
            executed += 1;
        }
        let skipped = skip_quote_err + skip_zero_output + skip_insufficient_balance;
        println!(
            "[core parity][{label}] attempted={attempted} executed={executed} skipped={skipped} (quote_err={skip_quote_err}, zero_output={skip_zero_output}, insufficient_balance={skip_insufficient_balance})"
        );
        (attempted, executed, skipped)
    }
}

#[test]
fn litesvm_1050_randomized_swaps_exact_1_unit_parity_across_spl_decimals_and_token2022() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let mut total_attempted = 0usize;
    let mut total_executed = 0usize;
    let mut total_skipped = 0usize;

    // 1. Standard SPL <-> SPL with mismatched decimals (6 vs 9): 250 randomized swaps.
    let mut pool_spl_6_9 = PoolHarness::create(
        6,
        9,
        None,
        None,
        false,
        500_000_000_000,
        500_000_000_000_000,
        2_500,
        120_000,
        80_000,
        500,
    );
    let (a, e, s) = pool_spl_6_9.run_randomized_parity_swaps(&mut rng, 250, 1_000, 40, "spl_6_9");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    // 2. Extreme mismatched decimals (0 vs 9): 200 randomized swaps.
    let mut pool_spl_0_9 = PoolHarness::create(
        0,
        9,
        None,
        None,
        false,
        50_000_000,
        50_000_000_000_000,
        3_000,
        100_000,
        100_000,
        1_000,
    );
    let (a, e, s) = pool_spl_0_9.run_randomized_parity_swaps(&mut rng, 200, 10, 50, "spl_0_9");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    // 3. Token-2022 TransferFeeConfig (200 bps, cap 50_000_000) <-> SPL: 250 randomized swaps.
    let mut pool_t22_spl = PoolHarness::create(
        6,
        9,
        Some((200, 50_000_000)),
        None,
        false,
        200_000_000_000,
        200_000_000_000,
        2_500,
        120_000,
        80_000,
        0,
    );
    let (a, e, s) = pool_t22_spl.run_randomized_parity_swaps(&mut rng, 250, 2_000, 40, "t22_spl");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    // 4. Token-2022 (350 bps, cap 25_000) <-> Token-2022 (150 bps, cap 100_000) mismatched decimals (2 vs 8): 250 swaps.
    let mut pool_t22_t22 = PoolHarness::create(
        2,
        8,
        Some((350, 25_000)),
        Some((150, 100_000)),
        false,
        10_000_000_000,
        100_000_000_000,
        5_000,
        150_000,
        100_000,
        1_000,
    );
    let (a, e, s) = pool_t22_t22.run_randomized_parity_swaps(&mut rng, 250, 500, 40, "t22_t22");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    // 5. 100% TransferFeeConfig (10_000 bps, cap 500) <-> InterestBearingConfig (raw principal): 100 swaps.
    let mut pool_100pct_ib = PoolHarness::create(
        6,
        6,
        Some((10_000, 500)),
        None,
        true,
        50_000_000_000,
        50_000_000_000,
        2_500,
        100_000,
        50_000,
        250,
    );
    let (a, e, s) =
        pool_100pct_ib.run_randomized_parity_swaps(&mut rng, 100, 2_000, 50, "t22_100pct_ib");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    println!(
        "[core parity][TOTAL] attempted={total_attempted} executed={total_executed} skipped={total_skipped}"
    );
    assert!(
        total_executed >= 1_000 && total_executed == 1_050,
        "expected exact 1,050 executed parity swaps (>= 1,000), got {total_executed} (attempted={total_attempted}, skipped={total_skipped})"
    );
}

#[test]
fn litesvm_memo_transfer_trailing_account_parity() {
    let mut h = PoolHarness::create(
        6,
        6,
        Some((150, 100_000)),
        None,
        false,
        50_000_000_000,
        50_000_000_000,
        2_500,
        120_000,
        80_000,
        500,
    );

    // Determine which side is Token-2022 (`TransferFeeConfig`).
    let (src_mint, dst_mint, src_ata, dst_prog) = if h.prog_0 == TOKEN_2022_ID {
        (h.mint_1, h.mint_0, h.user_1, h.prog_0)
    } else {
        (h.mint_0, h.mint_1, h.user_0, h.prog_1)
    };
    assert_eq!(dst_prog, TOKEN_2022_ID);

    // Create a destination Token-2022 account with `ImmutableOwner + TransferFeeAmount + MemoTransfer`.
    let memo_dst = Keypair::new();
    let space = 182 + 5;
    let rent = h.svm.get_sysvar::<Rent>().minimum_balance(space);
    send_tx(
        &mut h.svm,
        &h.payer,
        &[&memo_dst],
        &[
            create_account_ix(
                &h.payer.pubkey(),
                &memo_dst.pubkey(),
                rent,
                space as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &memo_dst.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &memo_dst.pubkey(),
                &dst_mint,
                &h.payer.pubkey(),
            ),
            ix_t22_enable_memo_transfer(&memo_dst.pubkey(), &h.payer.pubkey()),
        ],
    );

    let memo_acc = h.svm.get_account(&memo_dst.pubkey()).unwrap();
    assert!(h
        .core
        .register_destination_account(
            memo_dst.pubkey().to_bytes(),
            &memo_acc.data,
            memo_acc.owner.as_array()
        )
        .unwrap());

    snapshot_core_from_svm(&h.svm, &mut h.core);

    // ExactIn with MemoTransfer -> trailing read-only SPL_MEMO_PROGRAM_ID included.
    let q_in = h
        .core
        .quote(&BridgeQuoteParams {
            amount: 1_000_000,
            input_mint: src_mint.to_bytes(),
            output_mint: dst_mint.to_bytes(),
            swap_mode: BridgeSwapMode::ExactIn,
            fee_mode: BridgeFeeMode::Normal,
        })
        .unwrap();

    let metas_in = h
        .core
        .get_swap_and_account_metas(&BridgeSwapParams {
            swap_mode: BridgeSwapMode::ExactIn,
            in_amount: q_in.in_amount,
            out_amount: q_in.out_amount,
            source_mint: src_mint.to_bytes(),
            destination_mint: dst_mint.to_bytes(),
            source_token_account: src_ata.to_bytes(),
            destination_token_account: memo_dst.pubkey().to_bytes(),
            token_transfer_authority: h.payer.pubkey().to_bytes(),
            user: h.payer.pubkey().to_bytes(),
            payer: h.payer.pubkey().to_bytes(),
            referrer_token_account: None,
            jupiter_program_id: [1u8; 32],
            missing_dynamic_accounts_as_default: false,
            destination_requires_memo: None,
            referral_requires_memo: None,
        })
        .unwrap();
    assert!(metas_in.memo_program_appended);
    assert_eq!(metas_in.account_metas.len(), 14);
    assert_eq!(metas_in.account_metas[13].pubkey, SPL_MEMO_PROGRAM_ID);

    // Negative check: omitting trailing SPL_MEMO_PROGRAM_ID fails with Token-2022 Custom(36) NoMemo.
    let mut no_memo_metas = metas_in.clone();
    no_memo_metas.account_metas.pop();
    let err = send_tx_expect_err(
        &mut h.svm,
        &h.payer,
        &[],
        &[core_metas_to_instruction(&no_memo_metas)],
    );
    assert!(matches!(
        err.err,
        TransactionError::InstructionError(_, InstructionError::Custom(36))
    ));

    let pre_dst = read_token_amount(&h.svm, &memo_dst.pubkey());
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[core_metas_to_instruction(&metas_in)],
    );
    let post_dst = read_token_amount(&h.svm, &memo_dst.pubkey());
    assert_eq!(post_dst - pre_dst, q_in.out_amount);

    // ExactOut with MemoTransfer.
    snapshot_core_from_svm(&h.svm, &mut h.core);
    let target_out = 500_000u64;
    let q_out = h
        .core
        .quote(&BridgeQuoteParams {
            amount: target_out,
            input_mint: src_mint.to_bytes(),
            output_mint: dst_mint.to_bytes(),
            swap_mode: BridgeSwapMode::ExactOut,
            fee_mode: BridgeFeeMode::Normal,
        })
        .unwrap();
    let metas_out = h
        .core
        .get_swap_and_account_metas(&BridgeSwapParams {
            swap_mode: BridgeSwapMode::ExactOut,
            in_amount: q_out.in_amount,
            out_amount: target_out,
            source_mint: src_mint.to_bytes(),
            destination_mint: dst_mint.to_bytes(),
            source_token_account: src_ata.to_bytes(),
            destination_token_account: memo_dst.pubkey().to_bytes(),
            token_transfer_authority: h.payer.pubkey().to_bytes(),
            user: h.payer.pubkey().to_bytes(),
            payer: h.payer.pubkey().to_bytes(),
            referrer_token_account: None,
            jupiter_program_id: [1u8; 32],
            missing_dynamic_accounts_as_default: false,
            destination_requires_memo: None,
            referral_requires_memo: None,
        })
        .unwrap();

    let pre_src = read_token_amount(&h.svm, &src_ata);
    let pre_dst2 = read_token_amount(&h.svm, &memo_dst.pubkey());
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[core_metas_to_instruction(&metas_out)],
    );
    let post_src = read_token_amount(&h.svm, &src_ata);
    let post_dst2 = read_token_amount(&h.svm, &memo_dst.pubkey());
    assert_eq!(pre_src - post_src, q_out.in_amount);
    assert_eq!(post_dst2 - pre_dst2, q_out.out_amount);

    // Silence unused imports if needed by compiler.
    let _ = (
        calculate_inverse_transfer_fee(1, &TransferFeeConfig::NONE),
        create_spl_account,
        ix_mint_to_checked,
        read_pool_state,
        POOL_STATE_SIZE,
        BASE_ACCOUNT_LEN,
    );
}

#[test]
fn litesvm_unregistered_memo_transfer_normal_swap_path_parity() {
    // Pool with BOTH sides Token-2022 TransferFeeConfig (150 bps & 200 bps) so 0->1 and 1->0
    // both exercise MemoTransfer + TransferFeeConfig without calling `register_destination_account`.
    let mut h = PoolHarness::create(
        6,
        6,
        Some((150, 100_000_000)),
        Some((200, 100_000_000)),
        false,
        50_000_000_000,
        50_000_000_000,
        2_500,
        120_000,
        80_000,
        500,
    );
    assert_eq!(h.core.get_accounts_len(), 14);

    let create_memo_t22_account = |svm: &mut LiteSVM, payer: &Keypair, mint: &Address| -> Address {
        let kp = Keypair::new();
        let space = 182 + 5;
        let rent = svm.get_sysvar::<Rent>().minimum_balance(space);
        send_tx(
            svm,
            payer,
            &[&kp],
            &[
                create_account_ix(
                    &payer.pubkey(),
                    &kp.pubkey(),
                    rent,
                    space as u64,
                    &TOKEN_2022_ID,
                ),
                ix_initialize_immutable_owner(&TOKEN_2022_ID, &kp.pubkey()),
                ix_initialize_account3(&TOKEN_2022_ID, &kp.pubkey(), mint, &payer.pubkey()),
                ix_t22_enable_memo_transfer(&kp.pubkey(), &payer.pubkey()),
            ],
        );
        kp.pubkey()
    };

    // Unregistered MemoTransfer destinations for BOTH mint_0 and mint_1.
    let memo_dst_0 = create_memo_t22_account(&mut h.svm, &h.payer, &h.mint_0);
    let memo_dst_1 = create_memo_t22_account(&mut h.svm, &h.payer, &h.mint_1);

    // (a) + (c): Unregistered MemoTransfer + TransferFeeConfig in 0->1 and 1->0, ExactIn and ExactOut,
    // with zero extra transfer tax, 1-unit parity, and zero top-level memo instruction.
    for (direction, src_mint, dst_mint, src_ata, dst_acc, swap_mode, amount) in [
        (
            "0->1 ExactIn",
            h.mint_0,
            h.mint_1,
            h.user_0,
            memo_dst_1,
            BridgeSwapMode::ExactIn,
            2_000_000u64,
        ),
        (
            "0->1 ExactOut",
            h.mint_0,
            h.mint_1,
            h.user_0,
            memo_dst_1,
            BridgeSwapMode::ExactOut,
            1_000_000u64,
        ),
        (
            "1->0 ExactIn",
            h.mint_1,
            h.mint_0,
            h.user_1,
            memo_dst_0,
            BridgeSwapMode::ExactIn,
            2_000_000u64,
        ),
        (
            "1->0 ExactOut",
            h.mint_1,
            h.mint_0,
            h.user_1,
            memo_dst_0,
            BridgeSwapMode::ExactOut,
            1_000_000u64,
        ),
    ] {
        snapshot_core_from_svm(&h.svm, &mut h.core);
        let q = h
            .core
            .quote(&BridgeQuoteParams {
                amount,
                input_mint: src_mint.to_bytes(),
                output_mint: dst_mint.to_bytes(),
                swap_mode,
                fee_mode: BridgeFeeMode::Normal,
            })
            .unwrap();
        assert!(
            q.outbound_transfer_fee > 0,
            "{direction}: expected active TransferFeeConfig"
        );

        let metas = h
            .core
            .get_swap_and_account_metas(&BridgeSwapParams {
                swap_mode,
                in_amount: q.in_amount,
                out_amount: if swap_mode == BridgeSwapMode::ExactOut {
                    amount
                } else {
                    q.out_amount
                },
                source_mint: src_mint.to_bytes(),
                destination_mint: dst_mint.to_bytes(),
                source_token_account: src_ata.to_bytes(),
                destination_token_account: dst_acc.to_bytes(),
                token_transfer_authority: h.payer.pubkey().to_bytes(),
                user: h.payer.pubkey().to_bytes(),
                payer: h.payer.pubkey().to_bytes(),
                referrer_token_account: None,
                jupiter_program_id: [1u8; 32],
                missing_dynamic_accounts_as_default: false,
                destination_requires_memo: None,
                referral_requires_memo: None,
            })
            .unwrap();
        assert!(
            metas.memo_program_appended,
            "{direction}: expected memo_program_appended"
        );
        assert_eq!(
            metas.account_metas.last().unwrap().pubkey,
            SPL_MEMO_PROGRAM_ID
        );
        assert!(!metas.account_metas.last().unwrap().is_writable);

        let ix = core_metas_to_instruction(&metas);
        assert_eq!(
            ix.program_id,
            Address::new_from_array(UNIVERSAL_AMM_PROGRAM_ID)
        );
        let pre_src = read_token_amount(&h.svm, &src_ata);
        let pre_dst = read_token_amount(&h.svm, &dst_acc);
        // Single instruction in tx -> zero top-level spl_memo instruction.
        send_tx(&mut h.svm, &h.payer, &[], &[ix]);
        let post_src = read_token_amount(&h.svm, &src_ata);
        let post_dst = read_token_amount(&h.svm, &dst_acc);
        assert_eq!(
            pre_src - post_src,
            q.in_amount,
            "{direction}: 1-unit IN parity"
        );
        assert_eq!(
            post_dst - pre_dst,
            q.out_amount,
            "{direction}: 1-unit OUT parity"
        );
    }

    // (b) Destination starting WITHOUT MemoTransfer, swapping, then enabling MemoTransfer
    // on-chain WITHOUT refreshing adapter, and swapping again cleanly.
    let mutable_owner = Keypair::new();
    h.svm
        .airdrop(&mutable_owner.pubkey(), 10_000_000_000)
        .unwrap();
    let mutable_ata = derive_ata(&mutable_owner.pubkey(), &TOKEN_2022_ID, &h.mint_1);
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[universal_amm_litesvm_tests::ix_create_ata(
            &h.payer.pubkey(),
            &mutable_owner.pubkey(),
            &h.mint_1,
            &TOKEN_2022_ID,
        )],
    );
    assert!(!account_data_requires_incoming_memo(
        &h.svm.get_account(&mutable_ata).unwrap().data
    ));

    snapshot_core_from_svm(&h.svm, &mut h.core);
    let q_before = h
        .core
        .quote(&BridgeQuoteParams {
            amount: 1_500_000,
            input_mint: h.mint_0.to_bytes(),
            output_mint: h.mint_1.to_bytes(),
            swap_mode: BridgeSwapMode::ExactIn,
            fee_mode: BridgeFeeMode::Normal,
        })
        .unwrap();
    let metas_before = h
        .core
        .get_swap_and_account_metas(&BridgeSwapParams {
            swap_mode: BridgeSwapMode::ExactIn,
            in_amount: q_before.in_amount,
            out_amount: q_before.out_amount,
            source_mint: h.mint_0.to_bytes(),
            destination_mint: h.mint_1.to_bytes(),
            source_token_account: h.user_0.to_bytes(),
            destination_token_account: mutable_ata.to_bytes(),
            token_transfer_authority: h.payer.pubkey().to_bytes(),
            user: h.payer.pubkey().to_bytes(),
            payer: h.payer.pubkey().to_bytes(),
            referrer_token_account: None,
            jupiter_program_id: [1u8; 32],
            missing_dynamic_accounts_as_default: false,
            destination_requires_memo: None,
            referral_requires_memo: None,
        })
        .unwrap();
    let pre_mut_1 = read_token_amount(&h.svm, &mutable_ata);
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[core_metas_to_instruction(&metas_before)],
    );
    assert_eq!(
        read_token_amount(&h.svm, &mutable_ata) - pre_mut_1,
        q_before.out_amount
    );

    // Enable MemoTransfer on-chain via Reallocate + EnableRequiredMemoTransfers WITHOUT refreshing `h.core`!
    send_tx(
        &mut h.svm,
        &h.payer,
        &[&mutable_owner],
        &[
            ix_t22_reallocate_memo_transfer(
                &mutable_ata,
                &h.payer.pubkey(),
                &mutable_owner.pubkey(),
            ),
            ix_t22_enable_memo_transfer(&mutable_ata, &mutable_owner.pubkey()),
        ],
    );
    assert!(account_data_requires_incoming_memo(
        &h.svm.get_account(&mutable_ata).unwrap().data
    ));

    // Quote/build second swap WITHOUT calling `update_from_accounts` or `register_destination_account`:
    let q_after = h
        .core
        .quote(&BridgeQuoteParams {
            amount: q_before.in_amount,
            input_mint: h.mint_0.to_bytes(),
            output_mint: h.mint_1.to_bytes(),
            swap_mode: BridgeSwapMode::ExactIn,
            fee_mode: BridgeFeeMode::Normal,
        })
        .unwrap();
    let metas_after = h
        .core
        .get_swap_and_account_metas(&BridgeSwapParams {
            swap_mode: BridgeSwapMode::ExactIn,
            in_amount: q_after.in_amount,
            out_amount: 1, // Reserves advanced on-chain by swap #1; min_out=1 tests clean MemoTransfer execution without refresh
            source_mint: h.mint_0.to_bytes(),
            destination_mint: h.mint_1.to_bytes(),
            source_token_account: h.user_0.to_bytes(),
            destination_token_account: mutable_ata.to_bytes(),
            token_transfer_authority: h.payer.pubkey().to_bytes(),
            user: h.payer.pubkey().to_bytes(),
            payer: h.payer.pubkey().to_bytes(),
            referrer_token_account: None,
            jupiter_program_id: [1u8; 32],
            missing_dynamic_accounts_as_default: false,
            destination_requires_memo: None,
            referral_requires_memo: None,
        })
        .unwrap();
    assert!(metas_after.memo_program_appended);
    let pre_mut_2 = read_token_amount(&h.svm, &mutable_ata);
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[core_metas_to_instruction(&metas_after)],
    );
    assert!(read_token_amount(&h.svm, &mutable_ata) > pre_mut_2);

    // (d) Unregistered MemoTransfer referral ATA receiving referral fee cleanly when
    // input is Token-2022 and destination is ordinary SPL (output_is_token_2022 == false).
    let mut ref_pool = PoolHarness::create(
        6,
        6,
        Some((150, 100_000_000)),
        None,
        false,
        50_000_000_000,
        50_000_000_000,
        2_500,
        120_000,
        80_000,
        500,
    );
    let (t22_in_mint, spl_out_mint, t22_src_ata, spl_dst_ata) = if ref_pool.prog_0 == TOKEN_2022_ID
    {
        (
            ref_pool.mint_0,
            ref_pool.mint_1,
            ref_pool.user_0,
            ref_pool.user_1,
        )
    } else {
        (
            ref_pool.mint_1,
            ref_pool.mint_0,
            ref_pool.user_1,
            ref_pool.user_0,
        )
    };
    let memo_ref_ata = create_memo_t22_account(&mut ref_pool.svm, &ref_pool.payer, &t22_in_mint);
    snapshot_core_from_svm(&ref_pool.svm, &mut ref_pool.core);
    let q_ref = ref_pool
        .core
        .quote(&BridgeQuoteParams {
            amount: 5_000_000,
            input_mint: t22_in_mint.to_bytes(),
            output_mint: spl_out_mint.to_bytes(),
            swap_mode: BridgeSwapMode::ExactIn,
            fee_mode: BridgeFeeMode::Normal,
        })
        .unwrap();
    let metas_ref = ref_pool
        .core
        .get_swap_and_account_metas(&BridgeSwapParams {
            swap_mode: BridgeSwapMode::ExactIn,
            in_amount: q_ref.in_amount,
            out_amount: q_ref.out_amount,
            source_mint: t22_in_mint.to_bytes(),
            destination_mint: spl_out_mint.to_bytes(),
            source_token_account: t22_src_ata.to_bytes(),
            destination_token_account: spl_dst_ata.to_bytes(),
            token_transfer_authority: ref_pool.payer.pubkey().to_bytes(),
            user: ref_pool.payer.pubkey().to_bytes(),
            payer: ref_pool.payer.pubkey().to_bytes(),
            referrer_token_account: Some(memo_ref_ata.to_bytes()),
            jupiter_program_id: [1u8; 32],
            missing_dynamic_accounts_as_default: false,
            destination_requires_memo: None,
            referral_requires_memo: None,
        })
        .unwrap();
    // Output is SPL (no memo needed for dest), yet referral is Token-2022 so memo MUST be appended!
    assert!(metas_ref.memo_program_appended);
    assert_eq!(metas_ref.account_metas.len(), 15); // 13 fixed + 1 referral + 1 SPL_MEMO_PROGRAM_ID
    assert_eq!(metas_ref.account_metas[13].pubkey, memo_ref_ata.to_bytes());
    assert_eq!(metas_ref.account_metas[14].pubkey, SPL_MEMO_PROGRAM_ID);

    let pre_ref_bal = read_token_amount(&ref_pool.svm, &memo_ref_ata);
    let pre_dst_bal = read_token_amount(&ref_pool.svm, &spl_dst_ata);
    send_tx(
        &mut ref_pool.svm,
        &ref_pool.payer,
        &[],
        &[core_metas_to_instruction(&metas_ref)],
    );
    let post_ref_bal = read_token_amount(&ref_pool.svm, &memo_ref_ata);
    let post_dst_bal = read_token_amount(&ref_pool.svm, &spl_dst_ata);
    assert!(
        post_ref_bal > pre_ref_bal,
        "unregistered MemoTransfer referral ATA must receive referral fee"
    );
    assert_eq!(post_dst_bal - pre_dst_bal, q_ref.out_amount);
}

#[test]
fn snapshot_readiness_gate_fail_closed_invalidation_and_litesvm_epoch_transition() {
    let mut h = PoolHarness::create(
        6,
        6,
        Some((100, 50_000_000)),
        None,
        false,
        50_000_000_000,
        50_000_000_000,
        2_500,
        120_000,
        80_000,
        500,
    );
    let (t22_mint, spl_mint, src_ata, dst_ata) = if h.prog_0 == TOKEN_2022_ID {
        (h.mint_0, h.mint_1, h.user_0, h.user_1)
    } else {
        (h.mint_1, h.mint_0, h.user_1, h.user_0)
    };

    // 1. Fresh taxed pool BEFORE `update_from_accounts` must fail closed.
    let svm_clock = h.svm.get_sysvar::<Clock>();
    let clock_ref = BridgeClockRef::from_values(
        svm_clock.slot,
        svm_clock.epoch_start_timestamp,
        svm_clock.epoch,
        svm_clock.leader_schedule_epoch,
        svm_clock.unix_timestamp,
    );
    let pool_acc = h.svm.get_account(&h.pool_state).unwrap();
    let mut core = UniversalAmmCore::from_keyed_account(
        h.pool_state.to_bytes(),
        &pool_acc.data,
        pool_acc.owner.as_array(),
        clock_ref.clone(),
    )
    .unwrap();
    assert!(!core.is_active());
    let quote_params = BridgeQuoteParams {
        amount: 1_000_000,
        input_mint: t22_mint.to_bytes(),
        output_mint: spl_mint.to_bytes(),
        swap_mode: BridgeSwapMode::ExactIn,
        fee_mode: BridgeFeeMode::Normal,
    };
    let swap_params = BridgeSwapParams {
        swap_mode: BridgeSwapMode::ExactIn,
        in_amount: 1_000_000,
        out_amount: 1,
        source_mint: t22_mint.to_bytes(),
        destination_mint: spl_mint.to_bytes(),
        source_token_account: src_ata.to_bytes(),
        destination_token_account: dst_ata.to_bytes(),
        token_transfer_authority: h.payer.pubkey().to_bytes(),
        user: h.payer.pubkey().to_bytes(),
        payer: h.payer.pubkey().to_bytes(),
        referrer_token_account: None,
        jupiter_program_id: [1u8; 32],
        missing_dynamic_accounts_as_default: false,
        destination_requires_memo: None,
        referral_requires_memo: None,
    };
    assert!(matches!(
        core.quote(&quote_params),
        Err(UniversalAmmError::PoolInactive(_))
    ));
    assert!(matches!(
        core.get_swap_and_account_metas(&swap_params),
        Err(UniversalAmmError::PoolInactive(_))
    ));

    // 2. Valid update -> active and quote succeeds.
    snapshot_core_from_svm(&h.svm, &mut core);
    assert!(core.is_active());
    assert!(core.quote(&quote_params).is_ok());

    // 3. Failed refresh (missing mint account) -> invalidates stale cached state!
    let t22_key = t22_mint.to_bytes();
    let keys = core.get_accounts_to_update();
    let partial: Vec<(RawKey, Account)> = keys
        .iter()
        .filter(|k| *k != &t22_key)
        .filter_map(|k| {
            let addr = Address::new_from_array(*k);
            h.svm.get_account(&addr).map(|acc| (*k, acc))
        })
        .collect();
    assert!(matches!(
        core.update_from_accounts(svm_lookup(&partial)),
        Err(UniversalAmmError::MissingAccount(_))
    ));
    assert!(!core.is_active());
    assert!(matches!(
        core.quote(&quote_params),
        Err(UniversalAmmError::PoolInactive(_))
    ));
    assert!(matches!(
        core.get_swap_and_account_metas(&swap_params),
        Err(UniversalAmmError::PoolInactive(_))
    ));

    // 4. Malformed mint data also leaves snapshot_ready == false; valid update recovers cleanly.
    let mut corrupted: Vec<(RawKey, Account)> = keys
        .iter()
        .filter_map(|k| {
            let addr = Address::new_from_array(*k);
            h.svm.get_account(&addr).map(|acc| (*k, acc))
        })
        .collect();
    for (k, acc) in &mut corrupted {
        if k == &t22_key {
            acc.data.truncate(10);
        }
    }
    assert!(core.update_from_accounts(svm_lookup(&corrupted)).is_err());
    assert!(!core.is_active());

    snapshot_core_from_svm(&h.svm, &mut core);
    assert!(core.is_active());
    assert!(core.quote(&quote_params).is_ok());

    // 5. Schedule SetTransferFee on Token-2022 mint (older=100 bps, newer=400 bps at epoch+2),
    // refresh once at current epoch, verify LiteSVM 1-unit parity in current epoch, then advance
    // ClockRef + LiteSVM Clock to epoch+2 WITHOUT calling update() and verify 1-unit parity!
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[ix_t22_set_transfer_fee(
            &t22_mint,
            &h.payer.pubkey(),
            400,
            100_000_000,
        )],
    );
    snapshot_core_from_svm(&h.svm, &mut core);

    let q_old = core.quote(&quote_params).unwrap();
    assert_eq!(q_old.inbound_transfer_fee, 10_000); // 100 bps of 1_000_000
    let metas_old = core
        .get_swap_and_account_metas(&BridgeSwapParams {
            in_amount: q_old.in_amount,
            out_amount: q_old.out_amount,
            ..swap_params.clone()
        })
        .unwrap();
    let pre_src_1 = read_token_amount(&h.svm, &src_ata);
    let pre_dst_1 = read_token_amount(&h.svm, &dst_ata);
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[core_metas_to_instruction(&metas_old)],
    );
    assert_eq!(
        pre_src_1 - read_token_amount(&h.svm, &src_ata),
        q_old.in_amount
    );
    assert_eq!(
        read_token_amount(&h.svm, &dst_ata) - pre_dst_1,
        q_old.out_amount
    );

    // Refresh reserves at current epoch before advancing epoch, then advance ClockRef ONLY.
    snapshot_core_from_svm(&h.svm, &mut core);
    let mut next_clock = h.svm.get_sysvar::<Clock>();
    next_clock.epoch += 2;
    next_clock.slot += 100;
    next_clock.unix_timestamp += 1_000;
    h.svm.set_sysvar(&next_clock);
    clock_ref.update_values(
        next_clock.slot,
        next_clock.epoch_start_timestamp,
        next_clock.epoch,
        next_clock.leader_schedule_epoch,
        next_clock.unix_timestamp,
    );

    let q_new = core.quote(&quote_params).unwrap();
    assert_eq!(q_new.inbound_transfer_fee, 40_000); // 400 bps of 1_000_000
    let metas_new = core
        .get_swap_and_account_metas(&BridgeSwapParams {
            in_amount: q_new.in_amount,
            out_amount: q_new.out_amount,
            ..swap_params
        })
        .unwrap();
    let pre_src_2 = read_token_amount(&h.svm, &src_ata);
    let pre_dst_2 = read_token_amount(&h.svm, &dst_ata);
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[core_metas_to_instruction(&metas_new)],
    );
    assert_eq!(
        pre_src_2 - read_token_amount(&h.svm, &src_ata),
        q_new.in_amount
    );
    assert_eq!(
        read_token_amount(&h.svm, &dst_ata) - pre_dst_2,
        q_new.out_amount
    );
}
