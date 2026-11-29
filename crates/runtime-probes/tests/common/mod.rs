#![allow(dead_code)]

use litesvm::{types::TransactionMetadata, LiteSVM};
use runtime_probes::PROBE_PROGRAM_ID;
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_system_interface::instruction as system_ix;
use solana_transaction::Transaction;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

pub const SPL_TOKEN_ID: Address = address!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022_ID: Address = address!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const NATIVE_MINT_ID: Address = address!("So11111111111111111111111111111111111111112");

/// Exact `spl_token_2022::extension::ExtensionType` `u16` TLV tags.
pub const EXT_TRANSFER_FEE_CONFIG: u16 = 1;
pub const EXT_TRANSFER_FEE_AMOUNT: u16 = 2;
pub const EXT_IMMUTABLE_OWNER: u16 = 7;
pub const EXT_CPI_GUARD: u16 = 11;

/// Base SPL Token Mint size (`82` B) and Token Account size (`165` B).
pub const BASE_MINT_LEN: usize = 82;
pub const BASE_ACCOUNT_LEN: usize = 165;

/// Token-2022 Mint with `TransferFeeConfig`:
/// `165` (padded base) + `1` (`AccountType::Mint`) + `4` (TLV header) + `108` (`TransferFeeConfig`) = `278` B.
pub const MINT_WITH_TRANSFER_FEE_LEN: usize = 278;

/// Token-2022 Account with `ImmutableOwner`:
/// `165` (base) + `1` (`AccountType::Account`) + `4` (TLV header, `0` B body) = `170` B.
pub const ACCOUNT_IMMUTABLE_OWNER_LEN: usize = 170;

/// Token-2022 Account with `ImmutableOwner` + `TransferFeeAmount`:
/// `170` + `4` (TLV header) + `8` (`withheld_amount: u64`) = `182` B.
pub const ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN: usize = 182;

/// Token-2022 Account with `ImmutableOwner` + `CpiGuard`:
/// `170` + `4` (TLV header) + `1` (`lock_cpi: bool`) = `175` B.
pub const ACCOUNT_IMMUTABLE_OWNER_CPI_GUARD_LEN: usize = 175;

/// Token-2022 Account with `ImmutableOwner` + `TransferFeeAmount` + `CpiGuard`:
/// `182` + `4` + `1` = `187` B.
pub const ACCOUNT_IMMUTABLE_OWNER_FEE_CPI_GUARD_LEN: usize = 187;

static PROBE_SBF_ONCE: OnceLock<PathBuf> = OnceLock::new();

pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/runtime-probes must reside two directories below workspace root")
        .to_path_buf()
}

pub fn ensure_probe_sbf_binary() -> PathBuf {
    PROBE_SBF_ONCE
        .get_or_init(|| {
            let root = workspace_root();
            let deploy_dir = env::var("SBF_OUT_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| root.join("target").join("deploy"));
            let so_path = deploy_dir.join("runtime_probes.so");
            let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
            let lib_src = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .join("lib.rs");

            let needs_rebuild = match (fs::metadata(&so_path), fs::metadata(&lib_src)) {
                (Ok(so_meta), Ok(src_meta)) => {
                    let so_mtime = so_meta.modified().ok();
                    let src_mtime = src_meta.modified().ok();
                    match (so_mtime, src_mtime) {
                        (Some(so_t), Some(src_t)) => src_t > so_t,
                        _ => false,
                    }
                }
                _ => true,
            };

            if !needs_rebuild {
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
                .arg("--features")
                .arg("sbf-probe")
                .arg("--sbf-out-dir")
                .arg(&deploy_dir);

            if env::var_os("HOME").is_none() {
                if let Some(user_profile) = env::var_os("USERPROFILE") {
                    cmd.env("HOME", user_profile);
                }
            }

            let status = cmd
                .status()
                .expect("failed to spawn cargo-build-sbf for runtime_probes.so");
            assert!(
                status.success(),
                "cargo-build-sbf failed for runtime-probes with status: {status}"
            );
            assert!(
                so_path.exists(),
                "expected compiled SBF binary at {}",
                so_path.display()
            );
            so_path
        })
        .clone()
}

pub fn setup_svm_with_probe_program() -> (LiteSVM, Address, Keypair) {
    let so_path = ensure_probe_sbf_binary();
    let program_bytes =
        fs::read(&so_path).unwrap_or_else(|e| panic!("failed reading {}: {e}", so_path.display()));
    let program_id = Address::new_from_array(PROBE_PROGRAM_ID);

    let mut svm = LiteSVM::new();
    svm.add_program(program_id, &program_bytes)
        .expect("loading runtime_probes.so into LiteSVM must succeed");

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10 * LAMPORTS_PER_SOL)
        .expect("payer airdrop must succeed");

    (svm, program_id, payer)
}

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
    let tx = Transaction::new_signed_with_payer(
        ixs,
        Some(&payer.pubkey()),
        &all_signers,
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .unwrap_or_else(|e| panic!("transaction failed unexpectedly: {e:?}"))
}

pub fn create_account_ix(
    payer: &Address,
    new_account: &Address,
    lamports: u64,
    space: u64,
    owner: &Address,
) -> Instruction {
    system_ix::create_account(payer, new_account, lamports, space, owner)
}

pub fn transfer_lamports_ix(from: &Address, to: &Address, lamports: u64) -> Instruction {
    system_ix::transfer(from, to, lamports)
}

pub fn ix_initialize_mint2(
    token_program: &Address,
    mint: &Address,
    decimals: u8,
    mint_authority: &Address,
    freeze_authority: Option<&Address>,
) -> Instruction {
    let mut data = Vec::with_capacity(67);
    data.push(20); // InitializeMint2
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
    data.push(26); // TransferFeeExtension
    data.push(0); // InitializeTransferFeeConfig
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
        data: vec![22], // InitializeImmutableOwner
    }
}

pub fn ix_initialize_account3(
    token_program: &Address,
    account: &Address,
    mint: &Address,
    owner: &Address,
) -> Instruction {
    let mut data = Vec::with_capacity(33);
    data.push(18); // InitializeAccount3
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

pub fn ix_enable_cpi_guard(account: &Address, owner: &Address) -> Instruction {
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![34, 0], // CpiGuardExtension :: Enable
    }
}

pub fn ix_get_account_data_size(
    token_program: &Address,
    mint: &Address,
    extension_types: &[u16],
) -> Instruction {
    let mut data = Vec::with_capacity(1 + 2 * extension_types.len());
    data.push(21); // GetAccountDataSize
    for ext in extension_types {
        data.extend_from_slice(&ext.to_le_bytes());
    }
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new_readonly(*mint, false)],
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
    data.push(14); // MintToChecked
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
    data.push(12); // TransferChecked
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

pub fn ix_transfer_checked_with_fee(
    source: &Address,
    mint: &Address,
    destination: &Address,
    authority: &Address,
    amount: u64,
    decimals: u8,
    fee: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(19);
    data.push(26); // TransferFeeExtension
    data.push(1); // TransferCheckedWithFee
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    data.extend_from_slice(&fee.to_le_bytes());
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

pub fn ix_harvest_withheld_tokens_to_mint(mint: &Address, sources: &[&Address]) -> Instruction {
    let mut accounts = Vec::with_capacity(1 + sources.len());
    accounts.push(AccountMeta::new(*mint, false));
    for src in sources {
        accounts.push(AccountMeta::new(**src, false));
    }
    Instruction {
        program_id: TOKEN_2022_ID,
        accounts,
        data: vec![26, 4], // TransferFeeExtension :: HarvestWithheldTokensToMint
    }
}

pub fn ix_approve_checked(
    token_program: &Address,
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
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(*delegate, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data,
    }
}

pub fn ix_revoke(token_program: &Address, source: &Address, owner: &Address) -> Instruction {
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![5], // Revoke
    }
}

pub fn ix_close_account(
    token_program: &Address,
    account: &Address,
    destination: &Address,
    owner: &Address,
) -> Instruction {
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data: vec![9], // CloseAccount
    }
}

pub fn ix_sync_native(token_program: &Address, native_account: &Address) -> Instruction {
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new(*native_account, false)],
        data: vec![17], // SyncNative
    }
}

pub fn ix_withdraw_excess_lamports(
    token_program: &Address,
    source: &Address,
    destination: &Address,
    authority: &Address,
) -> Instruction {
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data: vec![38], // WithdrawExcessLamports
    }
}

pub fn ix_unwrap_lamports(
    token_program: &Address,
    source: &Address,
    destination: &Address,
    authority: &Address,
    amount: Option<u64>,
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(45); // UnwrapLamports (p-token discriminant 45)
    match amount {
        Some(amt) => {
            data.push(1);
            data.extend_from_slice(&amt.to_le_bytes());
        }
        None => data.push(0),
    }
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

/// Reads the `amount: u64` field at byte offset `64..72` of an SPL Token / Token-2022 account.
pub fn read_token_amount(svm: &LiteSVM, account: &Address) -> u64 {
    let acc = svm
        .get_account(account)
        .expect("token account must exist in LiteSVM");
    assert!(acc.data.len() >= 72, "token account data too short");
    u64::from_le_bytes(acc.data[64..72].try_into().unwrap())
}

/// Reads `is_native: COption<u64>` at byte offset `109..121` of an SPL Token / Token-2022 account.
pub fn read_is_native(svm: &LiteSVM, account: &Address) -> Option<u64> {
    let acc = svm
        .get_account(account)
        .expect("token account must exist in LiteSVM");
    assert!(acc.data.len() >= 121, "token account data too short");
    let tag = u32::from_le_bytes(acc.data[109..113].try_into().unwrap());
    if tag == 1 {
        Some(u64::from_le_bytes(acc.data[113..121].try_into().unwrap()))
    } else {
        None
    }
}

/// Returns the raw byte slice of TLV extension `target_ext` starting at offset `166`
/// (`165B` base + `1B` AccountType), if present.
pub fn tlv_extension_value(data: &[u8], target_ext: u16) -> Option<&[u8]> {
    if data.len() <= 166 {
        return None;
    }
    let mut cursor = 166usize;
    while cursor + 4 <= data.len() {
        let ext_type = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
        let ext_len = usize::from(u16::from_le_bytes([data[cursor + 2], data[cursor + 3]]));
        if ext_type == 0 {
            break;
        }
        let val_start = cursor + 4;
        let val_end = val_start.checked_add(ext_len)?;
        if val_end > data.len() {
            return None;
        }
        if ext_type == target_ext {
            return Some(&data[val_start..val_end]);
        }
        cursor = val_end;
    }
    None
}

/// Scans Token-2022 TLV records starting at byte `166` (`165B` base + `1B` AccountType) for `target_ext`.
pub fn tlv_contains_extension(data: &[u8], target_ext: u16) -> bool {
    tlv_extension_value(data, target_ext).is_some()
}

/// Reads `TransferFeeAmount.withheld_amount` (`ext = 2`, bytes `0..8`) from a Token-2022 account.
pub fn read_account_withheld_amount(svm: &LiteSVM, account: &Address) -> u64 {
    let acc = svm
        .get_account(account)
        .expect("token account must exist in LiteSVM");
    let val = tlv_extension_value(&acc.data, EXT_TRANSFER_FEE_AMOUNT)
        .expect("token account must carry TransferFeeAmount TLV (ext=2)");
    assert_eq!(val.len(), 8, "TransferFeeAmount TLV body must be 8 bytes");
    u64::from_le_bytes(val[0..8].try_into().unwrap())
}

/// Reads `TransferFeeConfig.withheld_amount` (`ext = 1`, bytes `64..72`) from a Token-2022 mint.
pub fn read_mint_withheld_amount(svm: &LiteSVM, mint: &Address) -> u64 {
    let acc = svm
        .get_account(mint)
        .expect("mint account must exist in LiteSVM");
    let val = tlv_extension_value(&acc.data, EXT_TRANSFER_FEE_CONFIG)
        .expect("mint must carry TransferFeeConfig TLV (ext=1)");
    assert_eq!(
        val.len(),
        108,
        "TransferFeeConfig TLV body must be 108 bytes"
    );
    u64::from_le_bytes(val[64..72].try_into().unwrap())
}

/// Seeds the canonical SPL Token native wSOL mint (`So11111111111111111111111111111111111111112`)
/// into LiteSVM (which does not pre-populate `NATIVE_MINT_ID` in `LiteSVM::new()`).
pub fn seed_spl_native_mint(svm: &mut LiteSVM) {
    let mut mint_data = vec![0u8; BASE_MINT_LEN];
    mint_data[44] = 9; // decimals = 9
    mint_data[45] = 1; // is_initialized = true
    let rent = svm.get_sysvar::<Rent>().minimum_balance(BASE_MINT_LEN);
    svm.set_account(
        NATIVE_MINT_ID,
        solana_account::Account {
            lamports: rent,
            data: mint_data,
            owner: SPL_TOKEN_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("seeding NATIVE_MINT_ID in LiteSVM must succeed");
}

/// Helper to create a funded SPL Token mint + return its keypair.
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

/// Helper to create an SPL Token account.
pub fn create_spl_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Address,
    owner: &Address,
    extra_lamports: u64,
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
                rent + extra_lamports,
                BASE_ACCOUNT_LEN as u64,
                &SPL_TOKEN_ID,
            ),
            ix_initialize_account3(&SPL_TOKEN_ID, &account.pubkey(), mint, owner),
        ],
    );
    account
}
