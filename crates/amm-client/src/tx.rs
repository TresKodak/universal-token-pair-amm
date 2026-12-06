use std::collections::BTreeSet;

use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::{v0, AddressLookupTableAccount, VersionedMessage};

use crate::pda::COMPUTE_BUDGET_PROGRAM_ID;

/// Solana v0 legacy/ALT-free MTU ceiling (bytes).
pub const SOLANA_TX_V0_MAX_BYTES: usize = 1_232;
/// Solana Transaction v1 payload ceiling (`SPEC.md` §1.3, `REQ-ECO-010`).
pub const SOLANA_TX_V1_MAX_BYTES: usize = 4_096;
/// Solana v0 base account key cap (without ALTs).
pub const SOLANA_TX_V0_MAX_ACCOUNTS: usize = 64;
/// Solana Transaction v1 / SIMD-0596 account cap (`SPEC.md` §1.3).
pub const SOLANA_TX_V1_MAX_ACCOUNTS: usize = 96;
/// Default runtime account storage overhead per loaded account in bytes.
pub const SOLANA_ACCOUNT_OVERHEAD_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionVersionTarget {
    V0,
    V1,
}

/// Computes `ceil(simulated_cu * 1.10)` with a floor of `1` CU and cap of `1_400_000` CU.
pub fn compute_cu_limit_with_buffer(simulated_cu: u32) -> Result<u32, String> {
    if simulated_cu == 0 {
        return Err("simulated_cu must be > 0".to_string());
    }
    let buffered = (u64::from(simulated_cu) * 110).div_ceil(100);
    Ok(buffered.clamp(1, 1_400_000) as u32)
}

/// Estimates exact loaded accounts byte size to pass to `SetLoadedAccountsDataSizeLimit`,
/// eliminating Solana's default 64 MiB (`16,000` CU phantom) loaded-data penalty.
pub fn estimate_loaded_accounts_data_size_limit(
    account_data_lengths: &[usize],
    extra_bytes: usize,
) -> u32 {
    let sum: usize = account_data_lengths
        .iter()
        .map(|&len| len.saturating_add(SOLANA_ACCOUNT_OVERHEAD_BYTES))
        .fold(extra_bytes, usize::saturating_add);
    let capped = sum.clamp(1, 64 * 1024 * 1024);
    capped as u32
}

pub fn count_unique_transaction_accounts(payer: &Address, instructions: &[Instruction]) -> usize {
    let mut keys = BTreeSet::new();
    keys.insert(payer.to_bytes());
    for ix in instructions {
        keys.insert(ix.program_id.to_bytes());
        for meta in &ix.accounts {
            keys.insert(meta.pubkey.to_bytes());
        }
    }
    keys.len()
}

#[derive(Clone, Debug)]
pub struct BuiltV0TransactionMessage {
    pub message: VersionedMessage,
    pub instructions: Vec<Instruction>,
    pub compute_unit_limit: u32,
    pub loaded_accounts_data_size_limit: u32,
    pub unique_account_count: usize,
    pub serialized_byte_size: usize,
}

/// Builds a Solana v0 transaction message prepending:
/// - `SetComputeUnitLimit(ceil(simulated_cu * 1.10))`
/// - `SetLoadedAccountsDataSizeLimit(loaded_accounts_data_size_bytes)`
/// - optional `SetComputeUnitPrice(micro_lamports_per_cu)`
///
/// Enforces `unique_accounts <= 64` (without ALTs) and total wire size `<= 1,232` bytes.
pub fn build_v0_compute_budget_message(
    fee_payer: &Address,
    recent_blockhash: Hash,
    instructions: &[Instruction],
    address_lookup_tables: &[AddressLookupTableAccount],
    simulated_cu: u32,
    loaded_accounts_data_size_bytes: u32,
    micro_lamports_per_cu: Option<u64>,
) -> Result<BuiltV0TransactionMessage, String> {
    let cu_limit = compute_cu_limit_with_buffer(simulated_cu)?;
    let loaded_bytes = loaded_accounts_data_size_bytes.max(1);

    let filtered: Vec<Instruction> = instructions
        .iter()
        .filter(|ix| ix.program_id != COMPUTE_BUDGET_PROGRAM_ID)
        .cloned()
        .collect();

    let mut final_ixs = Vec::with_capacity(filtered.len() + 3);
    final_ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(cu_limit));
    final_ixs.push(ComputeBudgetInstruction::set_loaded_accounts_data_size_limit(loaded_bytes));
    if let Some(price) = micro_lamports_per_cu {
        final_ixs.push(ComputeBudgetInstruction::set_compute_unit_price(price));
    }
    final_ixs.extend(filtered);

    let unique_account_count = count_unique_transaction_accounts(fee_payer, &final_ixs);
    if address_lookup_tables.is_empty() && unique_account_count > SOLANA_TX_V0_MAX_ACCOUNTS {
        return Err(format!(
            "Transaction v0 account count {unique_account_count} exceeds limit {SOLANA_TX_V0_MAX_ACCOUNTS}"
        ));
    }

    let compiled = v0::Message::try_compile(
        fee_payer,
        &final_ixs,
        address_lookup_tables,
        recent_blockhash,
    )
    .map_err(|e| format!("v0::Message::try_compile failed: {e}"))?;
    let num_sigs = usize::from(compiled.header.num_required_signatures);
    let msg = VersionedMessage::V0(compiled);
    let msg_bytes = msg.serialize();
    // Signature section overhead: compact-u16 length (1B for <128 sigs) + 64B * num_sigs
    let sig_len_overhead = if num_sigs < 128 { 1 } else { 2 };
    let serialized_byte_size = sig_len_overhead + num_sigs * 64 + msg_bytes.len();
    if serialized_byte_size > SOLANA_TX_V0_MAX_BYTES {
        return Err(format!(
            "Transaction v0 byte size {serialized_byte_size} exceeds limit {SOLANA_TX_V0_MAX_BYTES}"
        ));
    }

    Ok(BuiltV0TransactionMessage {
        message: msg,
        instructions: final_ixs,
        compute_unit_limit: cu_limit,
        loaded_accounts_data_size_limit: loaded_bytes,
        unique_account_count,
        serialized_byte_size,
    })
}

/// Native header compute configuration for Solana Transaction v1 (`4,096 B` / `96` accounts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V1TransactionConfig {
    pub compute_unit_limit: u32,
    pub loaded_accounts_data_size_limit: u32,
    pub priority_fee_lamports: Option<u64>,
    pub heap_size: Option<u32>,
}

/// Modular Solana Transaction v1 abstraction (`<= 4,096 B`, `<= 96` accounts) without
/// prepending `ComputeBudget111...` instructions (`compute_unit_limit` and
/// `loaded_accounts_data_size_limit` live natively in the v1 transaction config header).
#[derive(Clone, Debug)]
pub struct V1TransactionMessage {
    pub fee_payer: Address,
    pub recent_blockhash: Hash,
    pub config: V1TransactionConfig,
    pub instructions: Vec<Instruction>,
    pub unique_account_count: usize,
    pub estimated_wire_bytes: usize,
}

/// Builds a Solana Transaction v1 abstraction enforcing `<= 96` unique accounts and `<= 4,096 B`
/// payload budget while setting native `V1TransactionConfig` compute and loaded-data limits.
pub fn build_v1_transaction_message(
    fee_payer: &Address,
    recent_blockhash: Hash,
    instructions: &[Instruction],
    simulated_cu: u32,
    loaded_accounts_data_size_bytes: u32,
    priority_fee_lamports: Option<u64>,
    heap_size: Option<u32>,
) -> Result<V1TransactionMessage, String> {
    let cu_limit = compute_cu_limit_with_buffer(simulated_cu)?;
    let loaded_bytes = loaded_accounts_data_size_bytes.max(1);

    let body_ixs: Vec<Instruction> = instructions
        .iter()
        .filter(|ix| ix.program_id != COMPUTE_BUDGET_PROGRAM_ID)
        .cloned()
        .collect();

    let unique_account_count = count_unique_transaction_accounts(fee_payer, &body_ixs);
    if unique_account_count > SOLANA_TX_V1_MAX_ACCOUNTS {
        return Err(format!(
            "Transaction v1 account count {unique_account_count} exceeds limit {SOLANA_TX_V1_MAX_ACCOUNTS}"
        ));
    }

    // Conservative deterministic v1 wire size estimate:
    // header (4B) + config mask & fields (~24B) + 32B blockhash + compact accounts (32B * unique)
    // + signature slots (~64B per signer) + per-instruction overhead & data
    let mut signers = BTreeSet::new();
    signers.insert(fee_payer.to_bytes());
    let mut ix_bytes: usize = 0;
    for ix in &body_ixs {
        for meta in &ix.accounts {
            if meta.is_signer {
                signers.insert(meta.pubkey.to_bytes());
            }
        }
        ix_bytes += 4 + ix.accounts.len() + ix.data.len();
    }
    let config_bytes = 2
        + 4
        + 4
        + if priority_fee_lamports.is_some() {
            8
        } else {
            0
        }
        + if heap_size.is_some() { 4 } else { 0 };
    let estimated_wire_bytes =
        4 + signers.len() * 64 + config_bytes + 32 + unique_account_count * 32 + ix_bytes;

    if estimated_wire_bytes > SOLANA_TX_V1_MAX_BYTES {
        return Err(format!(
            "Transaction v1 byte size {estimated_wire_bytes} exceeds limit {SOLANA_TX_V1_MAX_BYTES}"
        ));
    }

    Ok(V1TransactionMessage {
        fee_payer: *fee_payer,
        recent_blockhash,
        config: V1TransactionConfig {
            compute_unit_limit: cu_limit,
            loaded_accounts_data_size_limit: loaded_bytes,
            priority_fee_lamports,
            heap_size,
        },
        instructions: body_ixs,
        unique_account_count,
        estimated_wire_bytes,
    })
}
