//! Shared LiteSVM test harness utilities for `universal-amm` and `lp-escrow` (`TRE-25`).

use amm_abi::{
    decode_cpi_event, AmmConfig, AmmEvent, CleanupUnactivatedPoolIx,
    CollectCreatorFeePermissionlessIx, CollectProtocolAndFundFeesIx, DepositIx, ExtendedPoolState,
    InitializeAmmConfigIx, InitializeIx, PoolState, SwapBaseInIx, SwapBaseOutIx, TwapExtension,
    UpdatePoolStatusIx, WithdrawIx, AMM_CONFIG_SEED, EVENT_AUTHORITY_SEED, POOL_AUTHORITY_SEED,
    POOL_LP_MINT_SEED, POOL_SEED, POOL_VAULT_SEED,
};
use litesvm::{
    types::{FailedTransactionMetadata, TransactionMetadata},
    LiteSVM,
};
use solana_account::Account;
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_system_interface::instruction as system_ix;
use solana_transaction::Transaction;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    time::SystemTime,
};

pub const SPL_TOKEN_ID: Address = address!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022_ID: Address = address!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const ASSOCIATED_TOKEN_PROGRAM_ID: Address =
    address!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
pub const SYSTEM_PROGRAM_ID: Address = address!("11111111111111111111111111111111");
pub const NATIVE_MINT_ID: Address = address!("So11111111111111111111111111111111111111112");
pub const TOKEN_2022_NATIVE_MINT_ID: Address =
    address!("9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP");
pub const BPF_LOADER_UPGRADEABLE_ID: Address =
    address!("BPFLoaderUpgradeab1e11111111111111111111111");
pub const SPL_MEMO_ID: Address = address!("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");

pub const BASE_MINT_LEN: usize = 82;
pub const BASE_ACCOUNT_LEN: usize = 165;
pub const MINT_WITH_TRANSFER_FEE_LEN: usize = 278;
pub const ACCOUNT_IMMUTABLE_OWNER_LEN: usize = 170;
pub const ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN: usize = 182;

static UNIVERSAL_AMM_SBF_ONCE: OnceLock<PathBuf> = OnceLock::new();
static LP_ESCROW_SBF_ONCE: OnceLock<PathBuf> = OnceLock::new();

/// Resolves the workspace root directory from `tests/litesvm`.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("tests/litesvm must reside two directories below workspace root")
        .to_path_buf()
}

fn newest_mtime_in_dir(dir: &Path) -> Option<SystemTime> {
    let mut latest: Option<SystemTime> = None;
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let candidate = if path.is_dir() {
            newest_mtime_in_dir(&path)
        } else {
            fs::metadata(&path).ok().and_then(|m| m.modified().ok())
        };
        if let Some(t) = candidate {
            latest = Some(match latest {
                Some(prev) if prev >= t => prev,
                _ => t,
            });
        }
    }
    latest
}

fn build_sbf_if_needed(program_dir_name: &str, so_filename: &str) -> PathBuf {
    let root = workspace_root();
    let deploy_dir = env::var("SBF_OUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("target").join("deploy"));
    let so_path = deploy_dir.join(so_filename);
    let prog_dir = root.join("programs").join(program_dir_name);
    let src_dir = prog_dir.join("src");
    let manifest_path = prog_dir.join("Cargo.toml");

    let needs_rebuild = match (
        fs::metadata(&so_path).ok().and_then(|m| m.modified().ok()),
        newest_mtime_in_dir(&src_dir),
    ) {
        (Some(so_t), Some(src_t)) => src_t > so_t,
        (Some(_), None) => false,
        _ => true,
    };

    if !needs_rebuild && so_path.exists() {
        return so_path;
    }

    let mut cmd = Command::new(if cfg!(windows) {
        "cargo-build-sbf.exe"
    } else {
        "cargo-build-sbf"
    });
    cmd.current_dir(&root)
        .arg("--manifest-path")
        .arg(&manifest_path)
        .arg("--sbf-out-dir")
        .arg(&deploy_dir);

    if env::var_os("HOME").is_none() {
        if let Some(user_profile) = env::var_os("USERPROFILE") {
            cmd.env("HOME", user_profile);
        }
    }

    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn cargo-build-sbf for {program_dir_name}: {e}"));
    assert!(
        status.success(),
        "cargo-build-sbf failed for {program_dir_name} with status: {status}"
    );
    assert!(
        so_path.exists(),
        "expected compiled SBF binary at {}",
        so_path.display()
    );
    so_path
}

/// Resolves `universal_amm.so`, rebuilding via `cargo-build-sbf` if missing or stale.
pub fn ensure_universal_amm_sbf_binary() -> PathBuf {
    UNIVERSAL_AMM_SBF_ONCE
        .get_or_init(|| build_sbf_if_needed("universal-amm", "universal_amm.so"))
        .clone()
}

/// Resolves `lp_escrow.so`, rebuilding via `cargo-build-sbf` if missing or stale.
pub fn ensure_lp_escrow_sbf_binary() -> PathBuf {
    LP_ESCROW_SBF_ONCE
        .get_or_init(|| build_sbf_if_needed("lp-escrow", "lp_escrow.so"))
        .clone()
}

/// Instantiates a fresh `LiteSVM` environment with `universal_amm.so` deployed at `universal_amm::ID`.
pub fn setup_svm_with_universal_amm() -> (LiteSVM, Address) {
    let so_path = ensure_universal_amm_sbf_binary();
    let program_bytes = fs::read(&so_path)
        .unwrap_or_else(|err| panic!("failed reading {}: {err}", so_path.display()));

    let program_id = Address::new_from_array(universal_amm::ID);
    let mut svm = LiteSVM::new();
    svm.add_program(program_id, &program_bytes)
        .expect("loading universal_amm.so into LiteSVM must succeed");

    (svm, program_id)
}

/// Instantiates a fresh `LiteSVM` environment with both `universal_amm.so` and `lp_escrow.so`.
pub fn setup_svm_with_both_programs() -> (LiteSVM, Address, Address) {
    let (mut svm, universal_amm_id) = setup_svm_with_universal_amm();
    let escrow_path = ensure_lp_escrow_sbf_binary();
    let escrow_bytes = fs::read(&escrow_path)
        .unwrap_or_else(|err| panic!("failed reading {}: {err}", escrow_path.display()));
    let lp_escrow_id = Address::new_from_array(lp_escrow::ID);
    svm.add_program(lp_escrow_id, &escrow_bytes)
        .expect("loading lp_escrow.so into LiteSVM must succeed");

    (svm, universal_amm_id, lp_escrow_id)
}

/// Seeds the canonical SPL Token native wSOL mint (`So111...112`) into LiteSVM.
pub fn seed_spl_native_mint(svm: &mut LiteSVM) {
    let mut mint_data = vec![0u8; BASE_MINT_LEN];
    mint_data[44] = 9; // decimals = 9
    mint_data[45] = 1; // is_initialized = true
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    svm.set_account(
        NATIVE_MINT_ID,
        Account {
            lamports: rent,
            data: mint_data,
            owner: SPL_TOKEN_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("seeding NATIVE_MINT_ID in LiteSVM must succeed");
}

/// Seeds the canonical Token-2022 native wSOL mint (`9pan9...ejP`) into LiteSVM.
pub fn seed_token_2022_native_mint(svm: &mut LiteSVM) {
    let mut mint_data = vec![0u8; BASE_MINT_LEN];
    mint_data[44] = 9; // decimals = 9
    mint_data[45] = 1; // is_initialized = true
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    svm.set_account(
        TOKEN_2022_NATIVE_MINT_ID,
        Account {
            lamports: rent,
            data: mint_data,
            owner: TOKEN_2022_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("seeding TOKEN_2022_NATIVE_MINT_ID in LiteSVM must succeed");
}

/// Derives the canonical BPF Loader Upgradeable `ProgramData` PDA for `universal-amm`.
pub fn derive_universal_amm_program_data_pda() -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(&[program_id.as_ref()], &BPF_LOADER_UPGRADEABLE_ID)
}

/// Seeds `UpgradeableLoaderState::ProgramData` bytes (`3u32` LE + `0u64` slot + Option tag + 32B pubkey)
/// for `universal-amm` into LiteSVM, owned by `BPF_LOADER_UPGRADEABLE_ID`.
pub fn seed_universal_amm_program_data(
    svm: &mut LiteSVM,
    upgrade_authority: Option<&Address>,
) -> Address {
    let (program_data_pda, _) = derive_universal_amm_program_data_pda();
    let mut data = vec![0u8; 45];
    data[0..4].copy_from_slice(&3u32.to_le_bytes());
    data[4..12].copy_from_slice(&0u64.to_le_bytes());
    if let Some(auth) = upgrade_authority {
        data[12] = 1;
        data[13..45].copy_from_slice(auth.as_ref());
    } else {
        data[12] = 0;
    }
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
    .expect("seeding universal-amm ProgramData in LiteSVM must succeed");
    program_data_pda
}

/// Sends a transaction and asserts it succeeds.
pub fn send_tx(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: &[Instruction],
) -> TransactionMetadata {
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
        .unwrap_or_else(|e| panic!("transaction failed unexpectedly: {e:?}"))
}

/// Sends a transaction and asserts it fails, returning the failure metadata.
pub fn send_tx_expect_err(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: &[Instruction],
) -> FailedTransactionMetadata {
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
        .expect_err("expected transaction to fail")
}

// ── PDA & ATA Derivation Helpers ─────────────────────────────────────────────

pub fn derive_amm_config_pda(index: u16) -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(&[AMM_CONFIG_SEED, &index.to_le_bytes()], &program_id)
}

pub fn derive_canonical_pool_pda(
    curve_type: u8,
    amm_config: &Address,
    token_0_mint: &Address,
    token_1_mint: &Address,
    pool_nonce: u16,
) -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(
        &[
            POOL_SEED,
            &[curve_type],
            amm_config.as_ref(),
            token_0_mint.as_ref(),
            token_1_mint.as_ref(),
            &pool_nonce.to_le_bytes(),
        ],
        &program_id,
    )
}

pub fn derive_pool_authority_pda(pool_state: &Address) -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(&[POOL_AUTHORITY_SEED, pool_state.as_ref()], &program_id)
}

pub fn derive_lp_mint_pda(pool_state: &Address) -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(&[POOL_LP_MINT_SEED, pool_state.as_ref()], &program_id)
}

pub fn derive_vault_pda(pool_state: &Address, mint: &Address) -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(
        &[POOL_VAULT_SEED, pool_state.as_ref(), mint.as_ref()],
        &program_id,
    )
}

pub fn derive_event_authority_pda() -> (Address, u8) {
    let program_id = Address::new_from_array(universal_amm::ID);
    Address::find_program_address(&[EVENT_AUTHORITY_SEED], &program_id)
}

pub fn derive_ata(owner: &Address, token_program: &Address, mint: &Address) -> Address {
    Address::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
    .0
}

pub fn sort_mint_pair(a: Keypair, b: Keypair) -> (Keypair, Keypair) {
    if a.pubkey().to_bytes() < b.pubkey().to_bytes() {
        (a, b)
    } else {
        (b, a)
    }
}

// ── SPL & Token-2022 Low-Level Instruction Builders ──────────────────────────

pub fn create_account_ix(
    payer: &Address,
    new_account: &Address,
    lamports: u64,
    space: u64,
    owner: &Address,
) -> Instruction {
    system_ix::create_account(payer, new_account, lamports, space, owner)
}

pub fn ix_create_ata(
    payer: &Address,
    owner: &Address,
    mint: &Address,
    token_program: &Address,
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
        data: vec![0], // Create
    }
}

pub fn ix_initialize_mint2(
    token_program: &Address,
    mint: &Address,
    decimals: u8,
    mint_authority: &Address,
    freeze_authority: Option<&Address>,
) -> Instruction {
    let mut data = Vec::with_capacity(67);
    data.push(20);
    data.push(decimals);
    data.extend_from_slice(mint_authority.as_ref());
    match freeze_authority {
        Some(f) => {
            data.push(1);
            data.extend_from_slice(f.as_ref());
        }
        None => data.push(0),
    }
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

pub fn ix_initialize_transfer_fee_config(
    mint: &Address,
    config_authority: Option<&Address>,
    withdraw_authority: Option<&Address>,
    fee_bps: u16,
    maximum_fee: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(78);
    data.push(26);
    data.push(0);
    match config_authority {
        Some(a) => {
            data.push(1);
            data.extend_from_slice(a.as_ref());
        }
        None => data.push(0),
    }
    match withdraw_authority {
        Some(a) => {
            data.push(1);
            data.extend_from_slice(a.as_ref());
        }
        None => data.push(0),
    }
    data.extend_from_slice(&fee_bps.to_le_bytes());
    data.extend_from_slice(&maximum_fee.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

pub fn ix_initialize_immutable_owner(token_program: &Address, account: &Address) -> Instruction {
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new(*account, false)],
        data: vec![22],
    }
}

pub fn ix_initialize_account3(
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

pub fn ix_mint_to_checked(
    token_program: &Address,
    mint: &Address,
    destination: &Address,
    mint_authority: &Address,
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
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*mint_authority, true),
        ],
        data,
    }
}

pub fn ix_transfer_checked(
    token_program: &Address,
    source: &Address,
    mint: &Address,
    destination: &Address,
    authority: &Address,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(12);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

/// Creates a funded SPL Token mint.
pub fn create_spl_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint_authority: &Address,
    decimals: u8,
) -> Keypair {
    let mint = Keypair::new();
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    send_tx(
        svm,
        payer,
        &[&mint],
        &[
            create_account_ix(
                &payer.pubkey(),
                &mint.pubkey(),
                rent,
                BASE_MINT_LEN as u64,
                &SPL_TOKEN_ID,
            ),
            ix_initialize_mint2(
                &SPL_TOKEN_ID,
                &mint.pubkey(),
                decimals,
                mint_authority,
                None,
            ),
        ],
    );
    mint
}

/// Creates an SPL Token account (and optionally mints `initial_amount` when `mint_authority` is `Some`).
pub fn create_spl_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    owner: &Address,
) -> Keypair {
    let account = Keypair::new();
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_ACCOUNT_LEN);
    send_tx(
        svm,
        payer,
        &[&account],
        &[
            create_account_ix(
                &payer.pubkey(),
                &account.pubkey(),
                rent,
                BASE_ACCOUNT_LEN as u64,
                &SPL_TOKEN_ID,
            ),
            ix_initialize_account3(&SPL_TOKEN_ID, &account.pubkey(), mint, owner),
        ],
    );
    account
}

/// Creates a Token-2022 mint with `TransferFeeConfig` (`ext = 1`).
pub fn create_t22_mint_with_transfer_fee(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint_authority: &Address,
    decimals: u8,
    fee_bps: u16,
    max_fee: u64,
) -> Keypair {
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
                Some(mint_authority),
                Some(mint_authority),
                fee_bps,
                max_fee,
            ),
            ix_initialize_mint2(
                &TOKEN_2022_ID,
                &mint.pubkey(),
                decimals,
                mint_authority,
                None,
            ),
        ],
    );
    mint
}

/// Creates a Token-2022 account with `ImmutableOwner` (and `TransferFeeAmount` space when `with_transfer_fee`).
pub fn create_t22_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    owner: &Address,
    with_transfer_fee: bool,
) -> Keypair {
    let account = Keypair::new();
    let len = if with_transfer_fee {
        ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN
    } else {
        ACCOUNT_IMMUTABLE_OWNER_LEN
    };
    let rent = svm.get_sysvar::<Rent>().minimum_balance(len);
    send_tx(
        svm,
        payer,
        &[&account],
        &[
            create_account_ix(
                &payer.pubkey(),
                &account.pubkey(),
                rent,
                len as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &account.pubkey()),
            ix_initialize_account3(&TOKEN_2022_ID, &account.pubkey(), mint, owner),
        ],
    );
    account
}

/// Creates a canonical ATA for `owner` and optionally mints `amount` tokens into it.
#[allow(clippy::too_many_arguments)]
pub fn create_ata_and_fund(
    svm: &mut LiteSVM,
    payer: &Keypair,
    owner: &Address,
    mint: &Address,
    token_program: &Address,
    mint_authority: Option<&Keypair>,
    amount: u64,
    decimals: u8,
) -> Address {
    let ata = derive_ata(owner, token_program, mint);
    let mut ixs = Vec::new();
    if svm.get_account(&ata).is_none() {
        ixs.push(ix_create_ata(&payer.pubkey(), owner, mint, token_program));
    }
    let mut signers = Vec::new();
    if amount > 0 {
        let auth = mint_authority.expect("mint_authority required when amount > 0");
        ixs.push(ix_mint_to_checked(
            token_program,
            mint,
            &ata,
            &auth.pubkey(),
            amount,
            decimals,
        ));
        signers.push(auth);
    }
    if !ixs.is_empty() {
        send_tx(svm, payer, &signers, &ixs);
    }
    ata
}

// ── State & Event Readers ────────────────────────────────────────────────────

pub fn read_token_amount(svm: &LiteSVM, account: &Address) -> u64 {
    let acc = svm
        .get_account(account)
        .expect("token account must exist in LiteSVM");
    assert!(acc.data.len() >= 72, "token account data too short");
    u64::from_le_bytes(acc.data[64..72].try_into().unwrap())
}

pub fn read_mint_supply(svm: &LiteSVM, mint: &Address) -> u64 {
    let acc = svm
        .get_account(mint)
        .expect("mint account must exist in LiteSVM");
    assert!(acc.data.len() >= 44, "mint data too short");
    u64::from_le_bytes(acc.data[36..44].try_into().unwrap())
}

pub fn read_amm_config(svm: &LiteSVM, amm_config: &Address) -> AmmConfig {
    let acc = svm
        .get_account(amm_config)
        .expect("AmmConfig account must exist");
    *AmmConfig::from_bytes(&acc.data).expect("valid AmmConfig bytes")
}

pub fn read_pool_state(svm: &LiteSVM, pool_state: &Address) -> PoolState {
    let acc = svm
        .get_account(pool_state)
        .expect("PoolState account must exist");
    *PoolState::from_bytes(&acc.data).expect("valid PoolState bytes")
}

pub fn read_extended_pool_state(svm: &LiteSVM, pool_state: &Address) -> (PoolState, TwapExtension) {
    let acc = svm
        .get_account(pool_state)
        .expect("PoolState account must exist");
    let ext = ExtendedPoolState::from_bytes(&acc.data).expect("valid ExtendedPoolState bytes");
    (ext.base, ext.twap)
}

/// Decodes all `universal-amm` `emit_cpi!` events from `meta.inner_instructions`.
pub fn decode_events_from_meta(meta: &TransactionMetadata) -> Vec<AmmEvent> {
    let mut out = Vec::new();
    for outer_slot in &meta.inner_instructions {
        for inner in outer_slot {
            if let Ok(ev) = decode_cpi_event(&inner.instruction.data) {
                out.push(ev);
            }
        }
    }
    out
}

// ── Universal AMM Instruction Builders ───────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn build_initialize_amm_config_ix_with_proof(
    authority: &Address,
    ops_authority: &Address,
    governance_proof: &Address,
    amm_config: &Address,
    protocol_fee_recipient: &Address,
    fund_fee_recipient: &Address,
    emergency_pause_authority: &Address,
    args: InitializeAmmConfigIx,
) -> Instruction {
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(*authority, true),
            AccountMeta::new(*amm_config, false),
            AccountMeta::new_readonly(*protocol_fee_recipient, false),
            AccountMeta::new_readonly(*fund_fee_recipient, false),
            AccountMeta::new_readonly(*emergency_pause_authority, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(*governance_proof, false),
            AccountMeta::new_readonly(*ops_authority, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: args.encode().to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_initialize_amm_config_ix(
    ops_authority: &Address,
    amm_config: &Address,
    protocol_fee_recipient: &Address,
    fund_fee_recipient: &Address,
    emergency_pause_authority: &Address,
    args: InitializeAmmConfigIx,
) -> Instruction {
    let (program_data, _) = derive_universal_amm_program_data_pda();
    build_initialize_amm_config_ix_with_proof(
        ops_authority,
        ops_authority,
        &program_data,
        amm_config,
        protocol_fee_recipient,
        fund_fee_recipient,
        emergency_pause_authority,
        args,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_initialize_ix(
    creator: &Address,
    amm_config: &Address,
    pool_state: &Address,
    pool_is_signer: bool,
    token_0_mint: &Address,
    token_1_mint: &Address,
    creator_token_0: &Address,
    creator_token_1: &Address,
    creator_lp_ata: &Address,
    token_0_program: &Address,
    token_1_program: &Address,
    args: InitializeIx,
) -> Instruction {
    build_initialize_ix_with_extra(
        creator,
        amm_config,
        pool_state,
        pool_is_signer,
        token_0_mint,
        token_1_mint,
        creator_token_0,
        creator_token_1,
        creator_lp_ata,
        false,
        token_0_program,
        token_1_program,
        args,
        &[AccountMeta::new_readonly(
            ASSOCIATED_TOKEN_PROGRAM_ID,
            false,
        )],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_initialize_ix_with_extra(
    creator: &Address,
    amm_config: &Address,
    pool_state: &Address,
    pool_is_signer: bool,
    token_0_mint: &Address,
    token_1_mint: &Address,
    creator_token_0: &Address,
    creator_token_1: &Address,
    creator_lp_ata: &Address,
    creator_lp_is_signer: bool,
    token_0_program: &Address,
    token_1_program: &Address,
    args: InitializeIx,
    extra_accounts: &[AccountMeta],
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (lp_mint, _) = derive_lp_mint_pda(pool_state);
    let (token_0_vault, _) = derive_vault_pda(pool_state, token_0_mint);
    let (token_1_vault, _) = derive_vault_pda(pool_state, token_1_mint);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);

    let mut accounts = vec![
        AccountMeta::new(*creator, true),
        AccountMeta::new_readonly(*amm_config, false),
        AccountMeta::new_readonly(pool_authority, false),
        AccountMeta::new(*pool_state, pool_is_signer),
        AccountMeta::new_readonly(*token_0_mint, false),
        AccountMeta::new_readonly(*token_1_mint, false),
        AccountMeta::new(lp_mint, false),
        AccountMeta::new(*creator_token_0, false),
        AccountMeta::new(*creator_token_1, false),
        AccountMeta::new(*creator_lp_ata, creator_lp_is_signer),
        AccountMeta::new(token_0_vault, false),
        AccountMeta::new(token_1_vault, false),
        AccountMeta::new_readonly(*token_0_program, false),
        AccountMeta::new_readonly(*token_1_program, false),
        AccountMeta::new_readonly(SPL_TOKEN_ID, false),
        AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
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

#[allow(clippy::too_many_arguments)]
pub fn build_deposit_ix(
    depositor: &Address,
    pool_state: &Address,
    user_token_0: &Address,
    user_token_1: &Address,
    user_lp_token: &Address,
    pool: &PoolState,
    args: DepositIx,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);

    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*depositor, true),
            AccountMeta::new_readonly(pool_authority, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new(Address::new_from_array(pool.lp_mint), false),
            AccountMeta::new(*user_token_0, false),
            AccountMeta::new(*user_token_1, false),
            AccountMeta::new(*user_lp_token, false),
            AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
            AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_program), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_program), false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: args.encode().to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_withdraw_ix(
    withdrawer: &Address,
    pool_state: &Address,
    user_token_0: &Address,
    user_token_1: &Address,
    user_lp_token: &Address,
    pool: &PoolState,
    args: WithdrawIx,
) -> Instruction {
    build_withdraw_ix_with_extra(
        withdrawer,
        pool_state,
        user_token_0,
        user_token_1,
        user_lp_token,
        pool,
        args,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_withdraw_ix_with_extra(
    withdrawer: &Address,
    pool_state: &Address,
    user_token_0: &Address,
    user_token_1: &Address,
    user_lp_token: &Address,
    pool: &PoolState,
    args: WithdrawIx,
    extra_accounts: &[AccountMeta],
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);

    let mut accounts = vec![
        AccountMeta::new_readonly(*withdrawer, true),
        AccountMeta::new_readonly(pool_authority, false),
        AccountMeta::new(*pool_state, false),
        AccountMeta::new(Address::new_from_array(pool.lp_mint), false),
        AccountMeta::new(*user_token_0, false),
        AccountMeta::new(*user_token_1, false),
        AccountMeta::new(*user_lp_token, false),
        AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
        AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
        AccountMeta::new_readonly(Address::new_from_array(pool.token_0_mint), false),
        AccountMeta::new_readonly(Address::new_from_array(pool.token_1_mint), false),
        AccountMeta::new_readonly(Address::new_from_array(pool.token_0_program), false),
        AccountMeta::new_readonly(Address::new_from_array(pool.token_1_program), false),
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

#[allow(clippy::too_many_arguments)]
pub fn build_swap_base_in_ix(
    payer: &Address,
    pool_state: &Address,
    user_input_token: &Address,
    user_output_token: &Address,
    zero_for_one: bool,
    pool: &PoolState,
    referral_opt: Option<&Address>,
    args: SwapBaseInIx,
) -> Instruction {
    build_swap_base_in_ix_with_extra(
        payer,
        pool_state,
        user_input_token,
        user_output_token,
        zero_for_one,
        pool,
        referral_opt,
        args,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_swap_base_in_ix_with_extra(
    payer: &Address,
    pool_state: &Address,
    user_input_token: &Address,
    user_output_token: &Address,
    zero_for_one: bool,
    pool: &PoolState,
    referral_opt: Option<&Address>,
    args: SwapBaseInIx,
    extra_accounts: &[AccountMeta],
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);

    let (in_vault, out_vault, in_prog, out_prog, in_mint, out_mint) = if zero_for_one {
        (
            pool.token_0_vault,
            pool.token_1_vault,
            pool.token_0_program,
            pool.token_1_program,
            pool.token_0_mint,
            pool.token_1_mint,
        )
    } else {
        (
            pool.token_1_vault,
            pool.token_0_vault,
            pool.token_1_program,
            pool.token_0_program,
            pool.token_1_mint,
            pool.token_0_mint,
        )
    };

    let mut accounts = vec![
        AccountMeta::new_readonly(*payer, true),
        AccountMeta::new_readonly(pool_authority, false),
        AccountMeta::new(*pool_state, false),
        AccountMeta::new(*user_input_token, false),
        AccountMeta::new(*user_output_token, false),
        AccountMeta::new(Address::new_from_array(in_vault), false),
        AccountMeta::new(Address::new_from_array(out_vault), false),
        AccountMeta::new_readonly(Address::new_from_array(in_prog), false),
        AccountMeta::new_readonly(Address::new_from_array(out_prog), false),
        AccountMeta::new_readonly(Address::new_from_array(in_mint), false),
        AccountMeta::new_readonly(Address::new_from_array(out_mint), false),
        AccountMeta::new_readonly(event_authority, false),
        AccountMeta::new_readonly(program_id, false),
    ];
    if let Some(ref_acc) = referral_opt {
        accounts.push(AccountMeta::new(*ref_acc, false));
    }
    accounts.extend_from_slice(extra_accounts);

    Instruction {
        program_id,
        accounts,
        data: args.encode().to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_swap_base_out_ix(
    payer: &Address,
    pool_state: &Address,
    user_input_token: &Address,
    user_output_token: &Address,
    zero_for_one: bool,
    pool: &PoolState,
    referral_opt: Option<&Address>,
    args: SwapBaseOutIx,
) -> Instruction {
    build_swap_base_out_ix_with_extra(
        payer,
        pool_state,
        user_input_token,
        user_output_token,
        zero_for_one,
        pool,
        referral_opt,
        args,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_swap_base_out_ix_with_extra(
    payer: &Address,
    pool_state: &Address,
    user_input_token: &Address,
    user_output_token: &Address,
    zero_for_one: bool,
    pool: &PoolState,
    referral_opt: Option<&Address>,
    args: SwapBaseOutIx,
    extra_accounts: &[AccountMeta],
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);

    let (in_vault, out_vault, in_prog, out_prog, in_mint, out_mint) = if zero_for_one {
        (
            pool.token_0_vault,
            pool.token_1_vault,
            pool.token_0_program,
            pool.token_1_program,
            pool.token_0_mint,
            pool.token_1_mint,
        )
    } else {
        (
            pool.token_1_vault,
            pool.token_0_vault,
            pool.token_1_program,
            pool.token_0_program,
            pool.token_1_mint,
            pool.token_0_mint,
        )
    };

    let mut accounts = vec![
        AccountMeta::new_readonly(*payer, true),
        AccountMeta::new_readonly(pool_authority, false),
        AccountMeta::new(*pool_state, false),
        AccountMeta::new(*user_input_token, false),
        AccountMeta::new(*user_output_token, false),
        AccountMeta::new(Address::new_from_array(in_vault), false),
        AccountMeta::new(Address::new_from_array(out_vault), false),
        AccountMeta::new_readonly(Address::new_from_array(in_prog), false),
        AccountMeta::new_readonly(Address::new_from_array(out_prog), false),
        AccountMeta::new_readonly(Address::new_from_array(in_mint), false),
        AccountMeta::new_readonly(Address::new_from_array(out_mint), false),
        AccountMeta::new_readonly(event_authority, false),
        AccountMeta::new_readonly(program_id, false),
    ];
    if let Some(ref_acc) = referral_opt {
        accounts.push(AccountMeta::new(*ref_acc, false));
    }
    accounts.extend_from_slice(extra_accounts);

    Instruction {
        program_id,
        accounts,
        data: args.encode().to_vec(),
    }
}

pub fn build_update_pool_status_ix(
    authority: &Address,
    amm_config: &Address,
    pool_state: &Address,
    new_status: u8,
) -> Instruction {
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*authority, true),
            AccountMeta::new_readonly(*amm_config, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: UpdatePoolStatusIx::new(new_status).encode().to_vec(),
    }
}

pub fn build_update_pool_status_ix_with_program_data(
    authority: &Address,
    amm_config: &Address,
    pool_state: &Address,
    program_data: &Address,
    new_status: u8,
) -> Instruction {
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*authority, true),
            AccountMeta::new_readonly(*amm_config, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
            AccountMeta::new_readonly(*program_data, false),
        ],
        data: UpdatePoolStatusIx::new(new_status).encode().to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_collect_protocol_and_fund_fees_ix(
    ops_authority: &Address,
    amm_config: &Address,
    pool_state: &Address,
    pool: &PoolState,
    protocol_recipient_token_0: &Address,
    protocol_recipient_token_1: &Address,
    fund_recipient_token_0: &Address,
    fund_recipient_token_1: &Address,
    args: CollectProtocolAndFundFeesIx,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*ops_authority, true),
            AccountMeta::new_readonly(*amm_config, false),
            AccountMeta::new_readonly(pool_authority, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
            AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
            AccountMeta::new(*protocol_recipient_token_0, false),
            AccountMeta::new(*protocol_recipient_token_1, false),
            AccountMeta::new(*fund_recipient_token_0, false),
            AccountMeta::new(*fund_recipient_token_1, false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_program), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_program), false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: args.encode().to_vec(),
    }
}

pub fn build_collect_creator_fee_permissionless_ix(
    crank: &Address,
    pool_state: &Address,
    pool: &PoolState,
    creator_token_0: &Address,
    creator_token_1: &Address,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*crank, true),
            AccountMeta::new_readonly(pool_authority, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
            AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
            AccountMeta::new(*creator_token_0, false),
            AccountMeta::new(*creator_token_1, false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_mint), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_program), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_program), false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: CollectCreatorFeePermissionlessIx::new(0, 0)
            .encode()
            .to_vec(),
    }
}

pub fn build_cleanup_unactivated_pool_ix(
    caller: &Address,
    pool_state: &Address,
    pool_creator_recipient: &Address,
    pool: &PoolState,
) -> Instruction {
    let (pool_authority, _) = derive_pool_authority_pda(pool_state);
    let (event_authority, _) = derive_event_authority_pda();
    let program_id = Address::new_from_array(universal_amm::ID);
    Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(*caller, true),
            AccountMeta::new_readonly(pool_authority, false),
            AccountMeta::new(*pool_state, false),
            AccountMeta::new(*pool_creator_recipient, false),
            AccountMeta::new(Address::new_from_array(pool.token_0_vault), false),
            AccountMeta::new(Address::new_from_array(pool.token_1_vault), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_0_program), false),
            AccountMeta::new_readonly(Address::new_from_array(pool.token_1_program), false),
            AccountMeta::new_readonly(event_authority, false),
            AccountMeta::new_readonly(program_id, false),
        ],
        data: CleanupUnactivatedPoolIx::new().encode().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_authority_pda_matches_precomputed_constant() {
        let (pda, bump) = derive_event_authority_pda();
        assert_eq!(pda.to_bytes(), universal_amm::events::EVENT_AUTHORITY_PDA);
        assert_eq!(bump, universal_amm::events::EVENT_AUTHORITY_BUMP);
    }
}
