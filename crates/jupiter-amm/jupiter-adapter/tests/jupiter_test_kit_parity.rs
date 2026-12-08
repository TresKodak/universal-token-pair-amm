//! `jupiter-amm-test-kit`-equivalent LiteSVM 1-unit quote parity suite executed through
//! `jupiter_amm_interface::Amm` (`v0.6.1`) against compiled `universal_amm.so` in Linux Docker.

use std::{fs, path::PathBuf};

use amm_abi::{
    AddressingMode, CurveType, FeeCollectionMode, InitializeAmmConfigIx, InitializeIx, PoolState,
    AMM_CONFIG_SEED, EVENT_AUTHORITY_SEED, POOL_AUTHORITY_SEED, POOL_LP_MINT_SEED, POOL_SEED,
};
use jupiter_amm::{
    derive_pool_authority, jupiter_frontend_signer_pubkey, JUPITER_FRONTEND_SIGNER_STR,
    SPL_MEMO_PROGRAM_ID as RAW_SPL_MEMO_PROGRAM_ID,
};
use jupiter_amm_interface::{
    AccountMap, Amm, AmmContext, ClockRef, FeeMode, KeyedAccount, QuoteParams, SwapMode, SwapParams,
};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_system_interface::instruction as system_ix;
use solana_transaction::Transaction;
use universal_pair_jupiter_adapter::UniversalPairAmm;

const SPL_TOKEN_ID: Pubkey = Pubkey::new_from_array(amm_abi::SPL_TOKEN_PROGRAM_ID);
const TOKEN_2022_ID: Pubkey = Pubkey::new_from_array(amm_abi::SPL_TOKEN_2022_PROGRAM_ID);
const ASSOCIATED_TOKEN_PROGRAM_ID: Pubkey =
    solana_pubkey::pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::new_from_array(amm_abi::SYSTEM_PROGRAM_ID);
const BPF_LOADER_UPGRADEABLE_ID: Pubkey =
    Pubkey::new_from_array(amm_abi::BPF_LOADER_UPGRADEABLE_ID);
const UNIVERSAL_AMM_ID: Pubkey = Pubkey::new_from_array(amm_abi::UNIVERSAL_AMM_PROGRAM_ID);
const SPL_MEMO_PROGRAM_ID: Pubkey = Pubkey::new_from_array(RAW_SPL_MEMO_PROGRAM_ID);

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

fn find_universal_amm_so() -> PathBuf {
    if let Ok(p) = std::env::var("UNIVERSAL_AMM_SO") {
        let path = PathBuf::from(p);
        if path.exists() {
            return path;
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest.join("../../../target/deploy/universal_amm.so"),
        PathBuf::from("/workspace/target/deploy/universal_amm.so"),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    panic!("universal_amm.so not found; build it or set UNIVERSAL_AMM_SO");
}

fn send_tx(svm: &mut LiteSVM, payer: &Keypair, signers: &[&Keypair], ixs: &[Instruction]) {
    let mut all_signers = Vec::with_capacity(signers.len() + 1);
    all_signers.push(payer);
    for s in signers {
        if s.pubkey() != payer.pubkey() {
            all_signers.push(*s);
        }
    }
    svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(
        ixs,
        Some(&payer.pubkey()),
        &all_signers,
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .unwrap_or_else(|e| panic!("transaction failed unexpectedly: {e:?}"));
}

fn seed_program_data(svm: &mut LiteSVM, upgrade_auth: &Pubkey) {
    let (program_data_pda, _) =
        Pubkey::find_program_address(&[UNIVERSAL_AMM_ID.as_ref()], &BPF_LOADER_UPGRADEABLE_ID);
    let mut data = vec![0u8; 45];
    data[0..4].copy_from_slice(&3u32.to_le_bytes());
    data[12] = 1;
    data[13..45].copy_from_slice(upgrade_auth.as_ref());
    let rent = svm.get_sysvar::<Rent>().minimum_balance(data.len());
    svm.set_account(
        program_data_pda,
        Account {
            lamports: rent,
            data,
            owner: BPF_LOADER_UPGRADEABLE_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
}

fn derive_ata(owner: &Pubkey, token_program: &Pubkey, mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
    .0
}

fn read_token_amount(svm: &LiteSVM, account: &Pubkey) -> u64 {
    let acc = svm.get_account(account).unwrap();
    u64::from_le_bytes(acc.data[64..72].try_into().unwrap())
}

fn ix_initialize_mint2(
    token_program: &Pubkey,
    mint: &Pubkey,
    decimals: u8,
    mint_authority: &Pubkey,
) -> Instruction {
    let mut data = Vec::with_capacity(35);
    data.push(20);
    data.push(decimals);
    data.extend_from_slice(mint_authority.as_ref());
    data.push(0);
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_initialize_transfer_fee_config(
    mint: &Pubkey,
    authority: &Pubkey,
    bps: u16,
    max_fee: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(78);
    data.push(26);
    data.push(0);
    data.push(1);
    data.extend_from_slice(authority.as_ref());
    data.push(1);
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&bps.to_le_bytes());
    data.extend_from_slice(&max_fee.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

fn ix_init_interest_bearing(mint: &Pubkey, authority: &Pubkey, rate_bps: i16) -> Instruction {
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

fn ix_create_ata(
    payer: &Pubkey,
    owner: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
) -> Instruction {
    let ata = derive_ata(owner, token_program, mint);
    Instruction {
        program_id: ASSOCIATED_TOKEN_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(ata, false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(*token_program, false),
        ],
        data: vec![0],
    }
}

fn ix_mint_to_checked(
    token_program: &Pubkey,
    mint: &Pubkey,
    dest: &Pubkey,
    auth: &Pubkey,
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
            AccountMeta::new(*dest, false),
            AccountMeta::new_readonly(*auth, true),
        ],
        data,
    }
}

fn create_spl_mint(svm: &mut LiteSVM, payer: &Keypair, decimals: u8) -> Keypair {
    let mint = Keypair::new();
    let rent = svm.get_sysvar::<Rent>().minimum_balance(82);
    send_tx(
        svm,
        payer,
        &[&mint],
        &[
            system_ix::create_account(&payer.pubkey(), &mint.pubkey(), rent, 82, &SPL_TOKEN_ID),
            ix_initialize_mint2(&SPL_TOKEN_ID, &mint.pubkey(), decimals, &payer.pubkey()),
        ],
    );
    mint
}

fn create_t22_tax_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    decimals: u8,
    bps: u16,
    max_fee: u64,
) -> Keypair {
    let mint = Keypair::new();
    let space = 278;
    let rent = svm.get_sysvar::<Rent>().minimum_balance(space);
    send_tx(
        svm,
        payer,
        &[&mint],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &mint.pubkey(),
                rent,
                space as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_transfer_fee_config(&mint.pubkey(), &payer.pubkey(), bps, max_fee),
            ix_initialize_mint2(&TOKEN_2022_ID, &mint.pubkey(), decimals, &payer.pubkey()),
        ],
    );
    mint
}

fn create_t22_ib_mint(svm: &mut LiteSVM, payer: &Keypair, decimals: u8) -> Keypair {
    let mint = Keypair::new();
    let space = 166 + 4 + 52;
    let rent = svm.get_sysvar::<Rent>().minimum_balance(space);
    send_tx(
        svm,
        payer,
        &[&mint],
        &[
            system_ix::create_account(
                &payer.pubkey(),
                &mint.pubkey(),
                rent,
                space as u64,
                &TOKEN_2022_ID,
            ),
            ix_init_interest_bearing(&mint.pubkey(), &payer.pubkey(), 500),
            ix_initialize_mint2(&TOKEN_2022_ID, &mint.pubkey(), decimals, &payer.pubkey()),
        ],
    );
    mint
}

fn ix_t22_reallocate_memo_transfer(
    account: &Pubkey,
    payer: &Pubkey,
    owner: &Pubkey,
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

fn ix_t22_enable_memo_transfer(account: &Pubkey, owner: &Pubkey) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![30, 0],
    }
}

fn ix_t22_immutable_owner(account: &Pubkey) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*account, false)],
        data: vec![22],
    }
}

fn ix_t22_initialize_account3(mint: &Pubkey, account: &Pubkey, owner: &Pubkey) -> Instruction {
    let mut data = Vec::with_capacity(33);
    data.push(18);
    data.extend_from_slice(owner.as_ref());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*mint, false),
        ],
        data,
    }
}

fn ix_t22_set_transfer_fee(
    mint: &Pubkey,
    authority: &Pubkey,
    bps: u16,
    max_fee: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.push(26);
    data.push(5);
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

fn single_entry_referrer_map<S: std::hash::BuildHasher + Default>(
    mint: Pubkey,
    ata: Pubkey,
) -> std::collections::HashMap<Pubkey, Pubkey, S> {
    let mut map = std::collections::HashMap::with_hasher(S::default());
    map.insert(mint, ata);
    map
}

fn build_account_map(svm: &LiteSVM, keys: &[Pubkey]) -> AccountMap {
    let mut map: AccountMap = AccountMap::default();
    for key in keys {
        if let Some(acc) = svm.get_account(key) {
            map.insert(*key, acc);
        }
    }
    map
}

struct TestKitHarness {
    svm: LiteSVM,
    payer: Keypair,
    mint_0: Pubkey,
    mint_1: Pubkey,
    prog_0: Pubkey,
    prog_1: Pubkey,
    user_0: Pubkey,
    user_1: Pubkey,
    clock_ref: ClockRef,
    amm: UniversalPairAmm,
}

impl TestKitHarness {
    #[allow(clippy::too_many_arguments)]
    fn new(
        dec_a: u8,
        dec_b: u8,
        tax_a: Option<(u16, u64)>,
        tax_b: Option<(u16, u64)>,
        ib_b: bool,
        init_0: u64,
        init_1: u64,
    ) -> Self {
        let mut svm = LiteSVM::new();
        let so_bytes = fs::read(find_universal_amm_so()).expect("failed reading universal_amm.so");
        svm.add_program(UNIVERSAL_AMM_ID, &so_bytes)
            .expect("loading universal_amm.so into LiteSVM must succeed");

        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
        let ops = Keypair::new();
        svm.airdrop(&ops.pubkey(), 20_000_000_000).unwrap();
        seed_program_data(&mut svm, &ops.pubkey());

        let (amm_config, _) = Pubkey::find_program_address(
            &[AMM_CONFIG_SEED, &0u16.to_le_bytes()],
            &UNIVERSAL_AMM_ID,
        );
        let (event_authority, _) =
            Pubkey::find_program_address(&[EVENT_AUTHORITY_SEED], &UNIVERSAL_AMM_ID);
        let (program_data, _) =
            Pubkey::find_program_address(&[UNIVERSAL_AMM_ID.as_ref()], &BPF_LOADER_UPGRADEABLE_ID);

        let cfg_ix = Instruction {
            program_id: UNIVERSAL_AMM_ID,
            accounts: vec![
                AccountMeta::new(ops.pubkey(), true),
                AccountMeta::new(amm_config, false),
                AccountMeta::new_readonly(Pubkey::new_unique(), false),
                AccountMeta::new_readonly(Pubkey::new_unique(), false),
                AccountMeta::new_readonly(ops.pubkey(), false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
                AccountMeta::new_readonly(program_data, false),
                AccountMeta::new_readonly(ops.pubkey(), false),
                AccountMeta::new_readonly(event_authority, false),
                AccountMeta::new_readonly(UNIVERSAL_AMM_ID, false),
            ],
            data: InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 500, 200_000, 1, 0)
                .encode()
                .to_vec(),
        };
        send_tx(&mut svm, &ops, &[], &[cfg_ix]);

        let mint_a = match tax_a {
            Some((bps, max_fee)) => (
                create_t22_tax_mint(&mut svm, &payer, dec_a, bps, max_fee),
                TOKEN_2022_ID,
            ),
            None => (create_spl_mint(&mut svm, &payer, dec_a), SPL_TOKEN_ID),
        };
        let mint_b = match (tax_b, ib_b) {
            (Some((bps, max_fee)), false) => (
                create_t22_tax_mint(&mut svm, &payer, dec_b, bps, max_fee),
                TOKEN_2022_ID,
            ),
            (None, true) => (create_t22_ib_mint(&mut svm, &payer, dec_b), TOKEN_2022_ID),
            (None, false) => (create_spl_mint(&mut svm, &payer, dec_b), SPL_TOKEN_ID),
            _ => panic!("invalid mint b config"),
        };

        let ((m0, prog_0), (m1, prog_1)) =
            if mint_a.0.pubkey().to_bytes() < mint_b.0.pubkey().to_bytes() {
                (mint_a, mint_b)
            } else {
                (mint_b, mint_a)
            };
        let mint_0 = m0.pubkey();
        let mint_1 = m1.pubkey();
        let d0 = svm.get_account(&mint_0).unwrap().data[44];
        let d1 = svm.get_account(&mint_1).unwrap().data[44];

        let user_0 = derive_ata(&payer.pubkey(), &prog_0, &mint_0);
        let user_1 = derive_ata(&payer.pubkey(), &prog_1, &mint_1);
        send_tx(
            &mut svm,
            &payer,
            &[],
            &[
                ix_create_ata(&payer.pubkey(), &payer.pubkey(), &mint_0, &prog_0),
                ix_create_ata(&payer.pubkey(), &payer.pubkey(), &mint_1, &prog_1),
                ix_mint_to_checked(
                    &prog_0,
                    &mint_0,
                    &user_0,
                    &payer.pubkey(),
                    init_0.saturating_mul(20),
                    d0,
                ),
                ix_mint_to_checked(
                    &prog_1,
                    &mint_1,
                    &user_1,
                    &payer.pubkey(),
                    init_1.saturating_mul(20),
                    d1,
                ),
            ],
        );

        let (pool_state, _) = Pubkey::find_program_address(
            &[
                POOL_SEED,
                &[CurveType::Cpmm as u8],
                amm_config.as_ref(),
                mint_0.as_ref(),
                mint_1.as_ref(),
                &0u16.to_le_bytes(),
            ],
            &UNIVERSAL_AMM_ID,
        );
        let (pool_authority, _) = Pubkey::find_program_address(
            &[POOL_AUTHORITY_SEED, pool_state.as_ref()],
            &UNIVERSAL_AMM_ID,
        );
        let (lp_mint, _) = Pubkey::find_program_address(
            &[POOL_LP_MINT_SEED, pool_state.as_ref()],
            &UNIVERSAL_AMM_ID,
        );
        let (vault_0, _) = Pubkey::find_program_address(
            &[
                amm_abi::POOL_VAULT_SEED,
                pool_state.as_ref(),
                mint_0.as_ref(),
            ],
            &UNIVERSAL_AMM_ID,
        );
        let (vault_1, _) = Pubkey::find_program_address(
            &[
                amm_abi::POOL_VAULT_SEED,
                pool_state.as_ref(),
                mint_1.as_ref(),
            ],
            &UNIVERSAL_AMM_ID,
        );
        let creator_lp = derive_ata(&payer.pubkey(), &SPL_TOKEN_ID, &lp_mint);
        let now = svm.get_sysvar::<Clock>().unix_timestamp;

        let init_ix = Instruction {
            program_id: UNIVERSAL_AMM_ID,
            accounts: vec![
                AccountMeta::new(payer.pubkey(), true),
                AccountMeta::new_readonly(amm_config, false),
                AccountMeta::new_readonly(pool_authority, false),
                AccountMeta::new(pool_state, false),
                AccountMeta::new_readonly(mint_0, false),
                AccountMeta::new_readonly(mint_1, false),
                AccountMeta::new(lp_mint, false),
                AccountMeta::new(user_0, false),
                AccountMeta::new(user_1, false),
                AccountMeta::new(creator_lp, false),
                AccountMeta::new(vault_0, false),
                AccountMeta::new(vault_1, false),
                AccountMeta::new_readonly(prog_0, false),
                AccountMeta::new_readonly(prog_1, false),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
                AccountMeta::new_readonly(event_authority, false),
                AccountMeta::new_readonly(UNIVERSAL_AMM_ID, false),
                AccountMeta::new_readonly(ASSOCIATED_TOKEN_PROGRAM_ID, false),
            ],
            data: InitializeIx::new(
                CurveType::Cpmm as u8,
                AddressingMode::CanonicalPda as u8,
                FeeCollectionMode::Compounding as u8,
                0,
                0,
                0,
                0,
                0,
                500,
                init_0,
                init_1,
                now,
            )
            .encode()
            .to_vec(),
        };
        send_tx(&mut svm, &payer, &[], &[init_ix]);

        let svm_clock = svm.get_sysvar::<Clock>();
        let clock_ref = ClockRef::from(svm_clock);
        let amm_context = AmmContext {
            clock_ref: clock_ref.clone(),
        };
        let pool_acc = svm.get_account(&pool_state).unwrap();
        let keyed = KeyedAccount {
            key: pool_state,
            account: pool_acc,
            params: None,
        };
        let mut amm = UniversalPairAmm::from_keyed_account(&keyed, &amm_context)
            .expect("Amm::from_keyed_account must succeed");

        let expected_accounts_len =
            13 + usize::from(prog_0 == TOKEN_2022_ID || prog_1 == TOKEN_2022_ID);
        assert_eq!(amm.label(), "Universal Pair");
        assert_eq!(amm.program_id(), UNIVERSAL_AMM_ID);
        assert_eq!(amm.key(), pool_state);
        assert!(amm.supports_exact_out());
        assert!(!amm.has_dynamic_accounts());
        assert_eq!(amm.get_accounts_len(), expected_accounts_len);
        assert_eq!(amm.get_reserve_mints(), vec![mint_0, mint_1]);
        // Fail-closed prior to initial `Amm::update`.
        assert!(!amm.is_active());

        let map = build_account_map(&svm, &amm.get_accounts_to_update());
        amm.update(&map).expect("initial Amm::update must succeed");
        assert!(amm.is_active());

        Self {
            svm,
            payer,
            mint_0,
            mint_1,
            prog_0,
            prog_1,
            user_0,
            user_1,
            clock_ref,
            amm,
        }
    }

    fn run_swaps(
        &mut self,
        rng: &mut XorShift64,
        target_executed: usize,
        min_amt: u64,
        divisor: u64,
        label: &str,
    ) -> (usize, usize, usize) {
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
            self.clock_ref.update(svm_clock);
            let map = build_account_map(&self.svm, &self.amm.get_accounts_to_update());
            self.amm.update(&map).unwrap();
            assert!(self.amm.is_active());

            let pool_acc = self.svm.get_account(&self.amm.key()).unwrap();
            let pool = PoolState::from_bytes(&pool_acc.data).unwrap();
            let r0 = pool.vault_0_amount
                - pool.protocol_fees_token_0
                - pool.fund_fees_token_0
                - pool.creator_fees_token_0;
            let r1 = pool.vault_1_amount
                - pool.protocol_fees_token_1
                - pool.fund_fees_token_1
                - pool.creator_fees_token_1;

            let zero_to_one = (rng.next_u64() & 1) == 0;
            let exact_out = (rng.next_u64() & 1) == 1;
            let (in_mint, out_mint, in_ata, out_ata, r_in, r_out, out_prog) = if zero_to_one {
                (
                    self.mint_0,
                    self.mint_1,
                    self.user_0,
                    self.user_1,
                    r0,
                    r1,
                    self.prog_1,
                )
            } else {
                (
                    self.mint_1,
                    self.mint_0,
                    self.user_1,
                    self.user_0,
                    r1,
                    r0,
                    self.prog_0,
                )
            };

            let (swap_mode, amount) = if exact_out {
                let cap = (r_out / divisor).max(min_amt + 1);
                (SwapMode::ExactOut, rng.range_u64(min_amt, cap))
            } else {
                let cap = (r_in / divisor).max(min_amt + 1);
                (SwapMode::ExactIn, rng.range_u64(min_amt, cap))
            };

            let Ok(q) = self.amm.quote(&QuoteParams {
                amount,
                input_mint: in_mint,
                output_mint: out_mint,
                swap_mode,
                fee_mode: FeeMode::Normal,
            }) else {
                skip_quote_err += 1;
                continue;
            };
            if q.in_amount == 0 || q.out_amount == 0 {
                skip_zero_output += 1;
                continue;
            }
            assert_eq!(q.fee_mint, in_mint);

            let pre_in = read_token_amount(&self.svm, &in_ata);
            let pre_out = read_token_amount(&self.svm, &out_ata);
            if pre_in < q.in_amount {
                skip_insufficient_balance += 1;
                continue;
            }

            let swap_params = SwapParams {
                swap_mode,
                in_amount: q.in_amount,
                out_amount: if swap_mode == SwapMode::ExactOut {
                    amount
                } else {
                    q.out_amount
                },
                source_mint: in_mint,
                destination_mint: out_mint,
                source_token_account: in_ata,
                destination_token_account: out_ata,
                token_transfer_authority: self.payer.pubkey(),
                user: self.payer.pubkey(),
                payer: self.payer.pubkey(),
                quote_mint_to_referrer: None,
                jupiter_program_id: &UNIVERSAL_AMM_ID,
                missing_dynamic_accounts_as_default: false,
            };
            let ix = self
                .amm
                .get_universal_swap_instruction(&swap_params, None)
                .expect("production get_universal_swap_instruction must succeed");
            assert_eq!(ix.program_id, self.amm.program_id());
            let expected_memo = out_prog == TOKEN_2022_ID;
            assert_eq!(ix.accounts.len(), 13 + usize::from(expected_memo));
            if expected_memo {
                assert_eq!(ix.accounts.last().unwrap().pubkey, SPL_MEMO_PROGRAM_ID);
                assert!(!ix.accounts.last().unwrap().is_writable);
            }

            send_tx(&mut self.svm, &self.payer, &[], &[ix]);

            let post_in = read_token_amount(&self.svm, &in_ata);
            let post_out = read_token_amount(&self.svm, &out_ata);
            assert_eq!(
                pre_in - post_in,
                q.in_amount,
                "Exact 1-unit IN mismatch at executed={executed}"
            );
            assert_eq!(
                post_out - pre_out,
                q.out_amount,
                "Exact 1-unit OUT mismatch at executed={executed}"
            );
            executed += 1;
        }
        let skipped = skip_quote_err + skip_zero_output + skip_insufficient_balance;
        println!(
            "[jupiter-adapter][{label}] attempted={attempted} executed={executed} skipped={skipped} (quote_err={skip_quote_err}, zero_output={skip_zero_output}, insufficient_balance={skip_insufficient_balance})"
        );
        (attempted, executed, skipped)
    }
}

#[test]
fn jupiter_amm_interface_v061_litesvm_1050_swap_parity_suite() {
    let mut rng = XorShift64(0xA5A5_5A5A_1234_5678);
    let mut total_attempted = 0usize;
    let mut total_executed = 0usize;
    let mut total_skipped = 0usize;

    let mut spl_6_9 = TestKitHarness::new(
        6,
        9,
        None,
        None,
        false,
        500_000_000_000,
        500_000_000_000_000,
    );
    let (a, e, s) = spl_6_9.run_swaps(&mut rng, 250, 1_000, 40, "spl_6_9");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    let mut spl_0_9 = TestKitHarness::new(0, 9, None, None, false, 50_000_000, 50_000_000_000_000);
    let (a, e, s) = spl_0_9.run_swaps(&mut rng, 200, 10, 50, "spl_0_9");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    let mut t22_spl = TestKitHarness::new(
        6,
        9,
        Some((200, 50_000_000)),
        None,
        false,
        200_000_000_000,
        200_000_000_000,
    );
    let (a, e, s) = t22_spl.run_swaps(&mut rng, 250, 2_000, 40, "t22_spl");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    let mut t22_t22 = TestKitHarness::new(
        2,
        8,
        Some((350, 25_000)),
        Some((150, 100_000)),
        false,
        10_000_000_000,
        100_000_000_000,
    );
    let (a, e, s) = t22_t22.run_swaps(&mut rng, 250, 500, 40, "t22_t22");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    let mut t22_100pct_ib = TestKitHarness::new(
        6,
        6,
        Some((10_000, 500)),
        None,
        true,
        50_000_000_000,
        50_000_000_000,
    );
    let (a, e, s) = t22_100pct_ib.run_swaps(&mut rng, 100, 2_000, 50, "t22_100pct_ib");
    total_attempted += a;
    total_executed += e;
    total_skipped += s;

    println!(
        "[jupiter-adapter][TOTAL] attempted={total_attempted} executed={total_executed} skipped={total_skipped}"
    );
    assert!(
        total_executed >= 1_000 && total_executed == 1_050,
        "expected exact 1,050 executed swaps through production builder (>= 1,000), got {total_executed} (attempted={total_attempted}, skipped={total_skipped})"
    );
}

#[test]
fn amm_get_swap_and_account_metas_fails_closed_without_raydium_cp_placeholder() {
    let mut h = TestKitHarness::new(6, 9, None, None, false, 100_000_000_000, 100_000_000_000);
    let q = h
        .amm
        .quote(&QuoteParams {
            amount: 1_000_000,
            input_mint: h.mint_0,
            output_mint: h.mint_1,
            swap_mode: SwapMode::ExactIn,
            fee_mode: FeeMode::Normal,
        })
        .unwrap();

    let swap_params = SwapParams {
        swap_mode: SwapMode::ExactIn,
        in_amount: q.in_amount,
        out_amount: q.out_amount,
        source_mint: h.mint_0,
        destination_mint: h.mint_1,
        source_token_account: h.user_0,
        destination_token_account: h.user_1,
        token_transfer_authority: h.payer.pubkey(),
        user: h.payer.pubkey(),
        payer: h.payer.pubkey(),
        quote_mint_to_referrer: None,
        jupiter_program_id: &UNIVERSAL_AMM_ID,
        missing_dynamic_accounts_as_default: false,
    };

    // Stock `jupiter-amm-interface = 0.6.1` `Amm::get_swap_and_account_metas` MUST fail closed
    // and NEVER emit `Swap::RaydiumCP` as routable.
    let trait_amm: Box<dyn Amm + Send + Sync> = h.amm.clone_amm();
    let trait_err = trait_amm
        .get_swap_and_account_metas(&swap_params)
        .err()
        .expect("Amm::get_swap_and_account_metas MUST fail closed on stock 0.6.1");
    let direct_err = h
        .amm
        .get_swap_and_account_metas(&swap_params)
        .err()
        .expect("UniversalPairAmm::get_swap_and_account_metas MUST fail closed on stock 0.6.1");
    assert!(trait_err.to_string().contains("TRE-40"));
    assert!(direct_err.to_string().contains("Swap::UniversalPair"));

    // Production direct builder succeeds and executes cleanly in LiteSVM.
    let ix = h
        .amm
        .get_universal_swap_instruction(&swap_params, None)
        .expect("get_universal_swap_instruction must succeed");
    let pre_in = read_token_amount(&h.svm, &h.user_0);
    let pre_out = read_token_amount(&h.svm, &h.user_1);
    send_tx(&mut h.svm, &h.payer, &[], &[ix]);
    assert_eq!(pre_in - read_token_amount(&h.svm, &h.user_0), q.in_amount);
    assert_eq!(read_token_amount(&h.svm, &h.user_1) - pre_out, q.out_amount);
}

#[test]
fn jupiter_adapter_unregistered_memo_transfer_normal_swap_path_parity() {
    let mut h = TestKitHarness::new(
        6,
        6,
        Some((150, 100_000_000)),
        Some((200, 100_000_000)),
        false,
        50_000_000_000,
        50_000_000_000,
    );
    assert_eq!(h.amm.get_accounts_len(), 14);

    let create_memo_t22_account = |svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey| -> Pubkey {
        let kp = Keypair::new();
        let space = 182 + 5;
        let rent = svm.get_sysvar::<Rent>().minimum_balance(space);
        send_tx(
            svm,
            payer,
            &[&kp],
            &[
                system_ix::create_account(
                    &payer.pubkey(),
                    &kp.pubkey(),
                    rent,
                    space as u64,
                    &TOKEN_2022_ID,
                ),
                ix_t22_immutable_owner(&kp.pubkey()),
                ix_t22_initialize_account3(mint, &kp.pubkey(), &payer.pubkey()),
                ix_t22_enable_memo_transfer(&kp.pubkey(), &payer.pubkey()),
            ],
        );
        kp.pubkey()
    };

    // Unregistered MemoTransfer destinations (never calling `register_destination_account`).
    let memo_dst_0 = create_memo_t22_account(&mut h.svm, &h.payer, &h.mint_0);
    let memo_dst_1 = create_memo_t22_account(&mut h.svm, &h.payer, &h.mint_1);

    // (a) + (c): 0->1 and 1->0, ExactIn and ExactOut, MemoTransfer + TransferFeeConfig 1-unit parity,
    // zero extra transfer tax, and zero top-level memo instruction.
    for (label, src_mint, dst_mint, src_ata, dst_acc, swap_mode, amount) in [
        (
            "0->1 ExactIn",
            h.mint_0,
            h.mint_1,
            h.user_0,
            memo_dst_1,
            SwapMode::ExactIn,
            2_000_000u64,
        ),
        (
            "0->1 ExactOut",
            h.mint_0,
            h.mint_1,
            h.user_0,
            memo_dst_1,
            SwapMode::ExactOut,
            1_000_000u64,
        ),
        (
            "1->0 ExactIn",
            h.mint_1,
            h.mint_0,
            h.user_1,
            memo_dst_0,
            SwapMode::ExactIn,
            2_000_000u64,
        ),
        (
            "1->0 ExactOut",
            h.mint_1,
            h.mint_0,
            h.user_1,
            memo_dst_0,
            SwapMode::ExactOut,
            1_000_000u64,
        ),
    ] {
        let map = build_account_map(&h.svm, &h.amm.get_accounts_to_update());
        h.amm.update(&map).unwrap();
        let q = h
            .amm
            .quote(&QuoteParams {
                amount,
                input_mint: src_mint,
                output_mint: dst_mint,
                swap_mode,
                fee_mode: FeeMode::Normal,
            })
            .unwrap();
        let swap_params = SwapParams {
            swap_mode,
            in_amount: q.in_amount,
            out_amount: if swap_mode == SwapMode::ExactOut {
                amount
            } else {
                q.out_amount
            },
            source_mint: src_mint,
            destination_mint: dst_mint,
            source_token_account: src_ata,
            destination_token_account: dst_acc,
            token_transfer_authority: h.payer.pubkey(),
            user: h.payer.pubkey(),
            payer: h.payer.pubkey(),
            quote_mint_to_referrer: None,
            jupiter_program_id: &UNIVERSAL_AMM_ID,
            missing_dynamic_accounts_as_default: false,
        };
        let ix = h
            .amm
            .get_universal_swap_instruction(&swap_params, None)
            .unwrap();
        assert_eq!(ix.program_id, UNIVERSAL_AMM_ID);
        assert_eq!(
            ix.accounts.last().unwrap().pubkey,
            SPL_MEMO_PROGRAM_ID,
            "{label}"
        );

        let pre_src = read_token_amount(&h.svm, &src_ata);
        let pre_dst = read_token_amount(&h.svm, &dst_acc);
        send_tx(&mut h.svm, &h.payer, &[], &[ix]);
        assert_eq!(
            pre_src - read_token_amount(&h.svm, &src_ata),
            q.in_amount,
            "{label} IN"
        );
        assert_eq!(
            read_token_amount(&h.svm, &dst_acc) - pre_dst,
            q.out_amount,
            "{label} OUT"
        );
    }

    // (b) Destination starts WITHOUT MemoTransfer, swaps, then enables MemoTransfer on-chain
    // WITHOUT refreshing adapter, and swaps again cleanly.
    let mutable_owner = Keypair::new();
    h.svm
        .airdrop(&mutable_owner.pubkey(), 10_000_000_000)
        .unwrap();
    let mutable_ata = derive_ata(&mutable_owner.pubkey(), &TOKEN_2022_ID, &h.mint_1);
    send_tx(
        &mut h.svm,
        &h.payer,
        &[],
        &[ix_create_ata(
            &h.payer.pubkey(),
            &mutable_owner.pubkey(),
            &h.mint_1,
            &TOKEN_2022_ID,
        )],
    );

    let map = build_account_map(&h.svm, &h.amm.get_accounts_to_update());
    h.amm.update(&map).unwrap();
    let q_b1 = h
        .amm
        .quote(&QuoteParams {
            amount: 1_500_000,
            input_mint: h.mint_0,
            output_mint: h.mint_1,
            swap_mode: SwapMode::ExactIn,
            fee_mode: FeeMode::Normal,
        })
        .unwrap();
    let ix_b1 = h
        .amm
        .get_universal_swap_instruction(
            &SwapParams {
                swap_mode: SwapMode::ExactIn,
                in_amount: q_b1.in_amount,
                out_amount: q_b1.out_amount,
                source_mint: h.mint_0,
                destination_mint: h.mint_1,
                source_token_account: h.user_0,
                destination_token_account: mutable_ata,
                token_transfer_authority: h.payer.pubkey(),
                user: h.payer.pubkey(),
                payer: h.payer.pubkey(),
                quote_mint_to_referrer: None,
                jupiter_program_id: &UNIVERSAL_AMM_ID,
                missing_dynamic_accounts_as_default: false,
            },
            None,
        )
        .unwrap();
    let pre_b1 = read_token_amount(&h.svm, &mutable_ata);
    send_tx(&mut h.svm, &h.payer, &[], &[ix_b1]);
    assert_eq!(
        read_token_amount(&h.svm, &mutable_ata) - pre_b1,
        q_b1.out_amount
    );

    // Mutate ATA on-chain to require MemoTransfer WITHOUT refreshing `h.amm`.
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
    let ix_b2 = h
        .amm
        .get_universal_swap_instruction(
            &SwapParams {
                swap_mode: SwapMode::ExactIn,
                in_amount: q_b1.in_amount,
                out_amount: 1,
                source_mint: h.mint_0,
                destination_mint: h.mint_1,
                source_token_account: h.user_0,
                destination_token_account: mutable_ata,
                token_transfer_authority: h.payer.pubkey(),
                user: h.payer.pubkey(),
                payer: h.payer.pubkey(),
                quote_mint_to_referrer: None,
                jupiter_program_id: &UNIVERSAL_AMM_ID,
                missing_dynamic_accounts_as_default: false,
            },
            None,
        )
        .unwrap();
    assert_eq!(ix_b2.accounts.last().unwrap().pubkey, SPL_MEMO_PROGRAM_ID);
    let pre_b2 = read_token_amount(&h.svm, &mutable_ata);
    send_tx(&mut h.svm, &h.payer, &[], &[ix_b2]);
    assert!(read_token_amount(&h.svm, &mutable_ata) > pre_b2);

    // (d) Unregistered MemoTransfer referral ATA receiving referral fee cleanly (T22 -> SPL).
    let mut ref_h = TestKitHarness::new(
        6,
        6,
        Some((150, 100_000_000)),
        None,
        false,
        50_000_000_000,
        50_000_000_000,
    );
    let (t22_in_mint, spl_out_mint, t22_src_ata, spl_dst_ata) = if ref_h.prog_0 == TOKEN_2022_ID {
        (ref_h.mint_0, ref_h.mint_1, ref_h.user_0, ref_h.user_1)
    } else {
        (ref_h.mint_1, ref_h.mint_0, ref_h.user_1, ref_h.user_0)
    };
    let memo_ref_ata = create_memo_t22_account(&mut ref_h.svm, &ref_h.payer, &t22_in_mint);
    let q_ref = ref_h
        .amm
        .quote(&QuoteParams {
            amount: 5_000_000,
            input_mint: t22_in_mint,
            output_mint: spl_out_mint,
            swap_mode: SwapMode::ExactIn,
            fee_mode: FeeMode::Normal,
        })
        .unwrap();
    let ref_map = single_entry_referrer_map(t22_in_mint, memo_ref_ata);
    let ix_ref = ref_h
        .amm
        .get_universal_swap_instruction(
            &SwapParams {
                swap_mode: SwapMode::ExactIn,
                in_amount: q_ref.in_amount,
                out_amount: q_ref.out_amount,
                source_mint: t22_in_mint,
                destination_mint: spl_out_mint,
                source_token_account: t22_src_ata,
                destination_token_account: spl_dst_ata,
                token_transfer_authority: ref_h.payer.pubkey(),
                user: ref_h.payer.pubkey(),
                payer: ref_h.payer.pubkey(),
                quote_mint_to_referrer: Some(&ref_map),
                jupiter_program_id: &UNIVERSAL_AMM_ID,
                missing_dynamic_accounts_as_default: false,
            },
            None,
        )
        .unwrap();
    assert_eq!(ix_ref.accounts.len(), 15);
    assert_eq!(ix_ref.accounts[13].pubkey, memo_ref_ata);
    assert_eq!(ix_ref.accounts[14].pubkey, SPL_MEMO_PROGRAM_ID);

    let pre_ref = read_token_amount(&ref_h.svm, &memo_ref_ata);
    let pre_dst = read_token_amount(&ref_h.svm, &spl_dst_ata);
    send_tx(&mut ref_h.svm, &ref_h.payer, &[], &[ix_ref]);
    assert!(read_token_amount(&ref_h.svm, &memo_ref_ata) > pre_ref);
    assert_eq!(
        read_token_amount(&ref_h.svm, &spl_dst_ata) - pre_dst,
        q_ref.out_amount
    );
}

#[test]
fn jupiter_adapter_snapshot_readiness_invalidation_and_epoch_transition() {
    let mut h = TestKitHarness::new(
        6,
        6,
        Some((100, 50_000_000)),
        None,
        false,
        50_000_000_000,
        50_000_000_000,
    );
    let (t22_mint, spl_mint, src_ata, dst_ata) = if h.prog_0 == TOKEN_2022_ID {
        (h.mint_0, h.mint_1, h.user_0, h.user_1)
    } else {
        (h.mint_1, h.mint_0, h.user_1, h.user_0)
    };

    // Failed refresh (missing mint account) invalidates stale cached snapshot!
    let mut partial_map = build_account_map(&h.svm, &h.amm.get_accounts_to_update());
    partial_map.remove(&t22_mint);
    assert!(h.amm.update(&partial_map).is_err());
    assert!(!h.amm.is_active());
    assert!(h
        .amm
        .quote(&QuoteParams {
            amount: 1_000_000,
            input_mint: t22_mint,
            output_mint: spl_mint,
            swap_mode: SwapMode::ExactIn,
            fee_mode: FeeMode::Normal,
        })
        .is_err());
    assert!(h
        .amm
        .get_universal_swap_instruction(
            &SwapParams {
                swap_mode: SwapMode::ExactIn,
                in_amount: 1_000_000,
                out_amount: 1,
                source_mint: t22_mint,
                destination_mint: spl_mint,
                source_token_account: src_ata,
                destination_token_account: dst_ata,
                token_transfer_authority: h.payer.pubkey(),
                user: h.payer.pubkey(),
                payer: h.payer.pubkey(),
                quote_mint_to_referrer: None,
                jupiter_program_id: &UNIVERSAL_AMM_ID,
                missing_dynamic_accounts_as_default: false,
            },
            None
        )
        .is_err());

    // Recover via valid `Amm::update`.
    let full_map = build_account_map(&h.svm, &h.amm.get_accounts_to_update());
    h.amm.update(&full_map).unwrap();
    assert!(h.amm.is_active());

    // Schedule SetTransferFee (100 bps -> 400 bps at epoch + 2), refresh at current epoch,
    // advance Clock + ClockRef without `Amm::update`, and verify LiteSVM 1-unit parity.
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
    let map = build_account_map(&h.svm, &h.amm.get_accounts_to_update());
    h.amm.update(&map).unwrap();

    let mut next_clock = h.svm.get_sysvar::<Clock>();
    next_clock.epoch += 2;
    next_clock.slot += 100;
    next_clock.unix_timestamp += 1_000;
    h.svm.set_sysvar(&next_clock);
    h.clock_ref.update(next_clock);

    let q_new = h
        .amm
        .quote(&QuoteParams {
            amount: 1_000_000,
            input_mint: t22_mint,
            output_mint: spl_mint,
            swap_mode: SwapMode::ExactIn,
            fee_mode: FeeMode::Normal,
        })
        .unwrap();
    let ix_new = h
        .amm
        .get_universal_swap_instruction(
            &SwapParams {
                swap_mode: SwapMode::ExactIn,
                in_amount: q_new.in_amount,
                out_amount: q_new.out_amount,
                source_mint: t22_mint,
                destination_mint: spl_mint,
                source_token_account: src_ata,
                destination_token_account: dst_ata,
                token_transfer_authority: h.payer.pubkey(),
                user: h.payer.pubkey(),
                payer: h.payer.pubkey(),
                quote_mint_to_referrer: None,
                jupiter_program_id: &UNIVERSAL_AMM_ID,
                missing_dynamic_accounts_as_default: false,
            },
            None,
        )
        .unwrap();
    let pre_in = read_token_amount(&h.svm, &src_ata);
    let pre_out = read_token_amount(&h.svm, &dst_ata);
    send_tx(&mut h.svm, &h.payer, &[], &[ix_new]);
    assert_eq!(
        pre_in - read_token_amount(&h.svm, &src_ata),
        q_new.in_amount
    );
    assert_eq!(
        read_token_amount(&h.svm, &dst_ata) - pre_out,
        q_new.out_amount
    );
}

#[test]
fn jupiter_amm_interface_frontend_signer_verification_and_pda_consistency() {
    let pool = Pubkey::new_unique();
    let (auth, _) = derive_pool_authority(&pool.to_bytes(), &UNIVERSAL_AMM_ID.to_bytes());
    let (expected, _) =
        Pubkey::find_program_address(&[POOL_AUTHORITY_SEED, pool.as_ref()], &UNIVERSAL_AMM_ID);
    assert_eq!(auth, expected.to_bytes());

    let jup_pk = Pubkey::new_from_array(jupiter_frontend_signer_pubkey());
    assert_eq!(jup_pk.to_string(), JUPITER_FRONTEND_SIGNER_STR);

    // Naive non-signer inclusion MUST fail cryptographic verification.
    let payer = Keypair::new();
    let ix = Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(jup_pk, false),
        ],
        data: vec![1, 2],
    };
    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&[&payer], msg, Default::default());
    let mut wire = vec![tx.signatures.len() as u8];
    for s in &tx.signatures {
        wire.extend_from_slice(s.as_ref());
    }
    wire.extend_from_slice(&tx.message.serialize());
    assert!(UniversalPairAmm::verify_frontend_signer_in_tx(&wire).is_err());
    assert!(UniversalPairAmm::verify_frontend_signature(b"test", &[0u8; 64]).is_err());
}
