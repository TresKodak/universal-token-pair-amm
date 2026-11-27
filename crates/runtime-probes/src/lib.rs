//! Empirical Solana runtime & Pinocchio SBF probe program (TRE-49).
//!
//! Built as a `#![no_std]` Pinocchio crate matching `programs/universal-amm`:
//! - `lazy_program_entrypoint!`, `no_allocator!`, `nostd_panic_handler!`
//! - Zero heap allocations; stack-allocated CPI descriptors and `emit_cpi!` buffers
//! - Probes real SBF `Rent::get()`, Self-CPI `emit_cpi!` (with `6009` anti-spoofing),
//!   SPL Token / Token-2022 `TransferChecked` CPIs, simulated 2-leg CPMM swap CU envelopes,
//!   and Token-2022 `CpiGuard` CPI restrictions.

#![no_std]

#[cfg(not(target_os = "solana"))]
extern crate std;

use core::mem::MaybeUninit;
use pinocchio::{
    account_info::AccountInfo,
    cpi::{invoke, invoke_signed, set_return_data},
    entrypoint::{InstructionContext, MaybeAccount},
    instruction::{AccountMeta, Instruction, Seed, Signer},
    program_error::ProgramError,
    pubkey::{find_program_address, Pubkey},
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};

#[cfg(all(target_os = "solana", feature = "sbf-probe"))]
use pinocchio::{lazy_program_entrypoint, no_allocator, nostd_panic_handler};

/// Deterministic 32-byte program identifier for the TRE-49 runtime probe program.
pub const PROBE_PROGRAM_ID: Pubkey = [
    0x50, 0x52, 0x4f, 0x42, 0x45, 0x5f, 0x54, 0x52, 0x45, 0x34, 0x39, 0x5f, 0x55, 0x6e, 0x69, 0x76,
    0x65, 0x72, 0x73, 0x61, 0x6c, 0x50, 0x61, 0x69, 0x72, 0x52, 0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65,
];

/// Canonical Self-CPI `event_authority` PDA seed (`docs/EVENTS.md` Section 1.2).
pub const EVENT_AUTHORITY_SEED: &[u8] = b"__event_authority";

/// Canonical vault authority PDA seed used in simulated swap CU baselines.
pub const VAULT_AUTHORITY_SEED: &[u8] = b"vault_authority";

/// Canonical 8-byte Self-CPI outer wrapper tag (`docs/EVENTS.md` Section 1.3).
pub const EVENT_IX_TAG_LE: [u8; 8] = [0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d];

/// Canonical `SwapEvent` discriminator `sha256("event:SwapEvent")[0..8]` (`docs/EVENTS.md` Section 2).
pub const SWAP_EVENT_DISCRIMINATOR: [u8; 8] = [0x40, 0xc6, 0xcd, 0xe8, 0x26, 0x08, 0x71, 0xe2];

/// Exact wire length of `SwapEvent` inner instruction (`8B tag + 8B disc + 224B payload = 240B`).
pub const SWAP_EVENT_WIRE_LEN: usize = 240;

/// Canonical `UnauthorizedEventEmission` error code (`docs/TOKEN_2022_MATRIX.md` Section 5).
pub const ERR_UNAUTHORIZED_EVENT_EMISSION: u32 = 6009;

/// Instruction opcodes supported by the runtime probe SBF program.
pub const OP_NOOP_PING: u8 = 0x00;
pub const OP_QUERY_RENT: u8 = 0x01;
pub const OP_EMIT_SELF_CPI_EVENT: u8 = 0x02;
pub const OP_CPI_TRANSFER_CHECKED: u8 = 0x03;
pub const OP_SIMULATED_SWAP_BASELINE: u8 = 0x04;
pub const OP_CPI_ENABLE_CPI_GUARD: u8 = 0x05;

/// Maximum accounts parsed onto the stack by the probe entrypoint.
const MAX_PROBE_ACCOUNTS: usize = 16;

#[cfg(all(target_os = "solana", feature = "sbf-probe"))]
lazy_program_entrypoint!(process_instruction);
#[cfg(all(target_os = "solana", feature = "sbf-probe"))]
no_allocator!();
#[cfg(all(target_os = "solana", feature = "sbf-probe"))]
nostd_panic_handler!();

/// Parses up to `MAX_PROBE_ACCOUNTS` from Pinocchio's `InstructionContext` onto the stack
/// without heap allocation, resolving any duplicate account indices cleanly.
#[inline]
fn collect_accounts(
    context: &mut InstructionContext,
    storage: &mut [MaybeUninit<AccountInfo>; MAX_PROBE_ACCOUNTS],
) -> Result<usize, ProgramError> {
    let mut count = 0usize;
    while context.remaining() > 0 {
        if count >= MAX_PROBE_ACCOUNTS {
            return Err(ProgramError::InvalidArgument);
        }
        let next = context.next_account()?;
        let info = match next {
            MaybeAccount::Account(acc) => acc,
            MaybeAccount::Duplicated(orig_idx) => {
                let idx = usize::from(orig_idx);
                if idx >= count {
                    return Err(ProgramError::InvalidAccountData);
                }
                // SAFETY: All indices `< count` have already been initialized in `storage`.
                unsafe { storage[idx].assume_init_ref().clone() }
            }
        };
        storage[count].write(info);
        count += 1;
    }
    Ok(count)
}

/// Pinocchio SBF lazy entrypoint for all runtime probe instructions.
pub fn process_instruction(mut context: InstructionContext) -> ProgramResult {
    const UNINIT: MaybeUninit<AccountInfo> = MaybeUninit::uninit();
    let mut account_storage = [UNINIT; MAX_PROBE_ACCOUNTS];
    let account_count = collect_accounts(&mut context, &mut account_storage)?;

    let program_id = context.program_id()?;
    if program_id != &PROBE_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    let data = context.instruction_data()?;
    // SAFETY: First `account_count` elements were written by `collect_accounts`.
    let accounts: &[AccountInfo] = unsafe {
        core::slice::from_raw_parts(
            account_storage.as_ptr() as *const AccountInfo,
            account_count,
        )
    };

    // 1. Self-CPI `emit_cpi!` receiver guard (`docs/EVENTS.md` Section 1.3).
    if data.len() >= 8 && data[..8] == EVENT_IX_TAG_LE {
        return process_self_cpi_event_receiver(program_id, accounts, data);
    }

    let (&opcode, payload) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;

    match opcode {
        OP_NOOP_PING => Ok(()),
        OP_QUERY_RENT => process_query_rent(payload),
        OP_EMIT_SELF_CPI_EVENT => process_emit_self_cpi(program_id, accounts, payload),
        OP_CPI_TRANSFER_CHECKED => process_cpi_transfer_checked(accounts, payload),
        OP_SIMULATED_SWAP_BASELINE => {
            process_simulated_swap_baseline(program_id, accounts, payload)
        }
        OP_CPI_ENABLE_CPI_GUARD => process_cpi_enable_cpi_guard(accounts),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Anti-spoofing guard for Self-CPI `emit_cpi!` inner instructions.
///
/// Requires `accounts[0]` to be the canonical `[b"__event_authority"]` PDA **and** `is_signer == true`.
/// Any top-level or unauthorized third-party call reverts with `Custom(6009)` (`UnauthorizedEventEmission`).
#[inline]
fn process_self_cpi_event_receiver(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 16 || accounts.is_empty() {
        return Err(ProgramError::Custom(ERR_UNAUTHORIZED_EVENT_EMISSION));
    }
    let event_authority = &accounts[0];
    if !event_authority.is_signer() {
        return Err(ProgramError::Custom(ERR_UNAUTHORIZED_EVENT_EMISSION));
    }
    let (expected_pda, _bump) = find_program_address(&[EVENT_AUTHORITY_SEED], program_id);
    if event_authority.key() != &expected_pda {
        return Err(ProgramError::Custom(ERR_UNAUTHORIZED_EVENT_EMISSION));
    }
    Ok(())
}

/// Queries `Rent::get()?` inside SBF and returns `[lamports_per_byte_year, exemption_threshold_bits, minimum_balance]`.
#[inline]
fn process_query_rent(payload: &[u8]) -> ProgramResult {
    if payload.len() != 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let data_len = u64::from_le_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]) as usize;

    let rent = Rent::get()?;
    let min_balance = rent.minimum_balance(data_len);

    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&rent.lamports_per_byte_year.to_le_bytes());
    out[8..16].copy_from_slice(&rent.exemption_threshold.to_bits().to_le_bytes());
    out[16..24].copy_from_slice(&min_balance.to_le_bytes());
    set_return_data(&out);
    Ok(())
}

/// Emits a canonical 240-byte `SwapEvent` Self-CPI inner instruction signed by read-only `event_authority` PDA.
///
/// Accounts:
/// 0. `[READ]` `event_authority` PDA `[b"__event_authority"]`
/// 1. `[READ]` `probe_program` (`PROBE_PROGRAM_ID`)
///
/// Payload: `[event_authority_bump: u8, amount_in: u64 LE, amount_out: u64 LE]` (`17` bytes).
#[inline]
fn process_emit_self_cpi(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    if accounts.len() < 2 || payload.len() != 17 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let bump = payload[0];
    let amount_in = read_u64_le(&payload[1..9]);
    let amount_out = read_u64_le(&payload[9..17]);

    let event_authority = &accounts[0];
    emit_swap_event_self_cpi(program_id, event_authority, bump, amount_in, amount_out)
}

#[inline]
fn emit_swap_event_self_cpi(
    program_id: &Pubkey,
    event_authority: &AccountInfo,
    bump: u8,
    amount_in: u64,
    amount_out: u64,
) -> ProgramResult {
    let mut wire = [0u8; SWAP_EVENT_WIRE_LEN];
    wire[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
    wire[8..16].copy_from_slice(&SWAP_EVENT_DISCRIMINATOR);
    // Populate SwapEvent wire offsets (`docs/EVENTS.md` Section 3.4):
    // 112..120 = gross_amount_in, 120..128 = net_amount_in,
    // 128..136 = gross_amount_out, 136..144 = net_amount_out
    wire[112..120].copy_from_slice(&amount_in.to_le_bytes());
    wire[120..128].copy_from_slice(&amount_in.to_le_bytes());
    wire[128..136].copy_from_slice(&amount_out.to_le_bytes());
    wire[136..144].copy_from_slice(&amount_out.to_le_bytes());

    let cpi_metas = [AccountMeta::readonly_signer(event_authority.key())];
    let cpi_ix = Instruction {
        program_id,
        accounts: &cpi_metas,
        data: &wire,
    };
    let bump_seed = [bump];
    let seeds = [Seed::from(EVENT_AUTHORITY_SEED), Seed::from(&bump_seed)];
    let signer = Signer::from(&seeds);

    invoke_signed(&cpi_ix, &[event_authority], &[signer])
}

/// Executes a Pinocchio CPI `TransferChecked` (discriminant `12`) to SPL Token or Token-2022.
///
/// Accounts:
/// 0. `[WRITE]` source token account
/// 1. `[READ]` mint account
/// 2. `[WRITE]` destination token account
/// 3. `[READ, SIGNER]` authority (or PDA when `use_pda_bump` is `Some`)
/// 4. `[READ]` token program (`spl_token` or `spl_token_2022`)
///
/// Payload: `[amount: u64 LE, decimals: u8, use_pda: u8, pda_bump: u8]` (`11` bytes).
#[inline]
fn process_cpi_transfer_checked(accounts: &[AccountInfo], payload: &[u8]) -> ProgramResult {
    if accounts.len() < 5 || payload.len() != 11 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount = read_u64_le(&payload[0..8]);
    let decimals = payload[8];
    let use_pda = payload[9];
    let pda_bump = payload[10];

    cpi_transfer_checked(
        &accounts[4],
        &accounts[0],
        &accounts[1],
        &accounts[2],
        &accounts[3],
        amount,
        decimals,
        if use_pda == 1 { Some(pda_bump) } else { None },
    )
}

/// Executes a realistic Pinocchio hot-path 2-leg CPMM swap envelope inside one transaction:
/// 1. Zero-copy reserve read + checked constant-product math + reserve write on `512`-byte `pool_state`
/// 2. Inbound CPI `TransferChecked` (`user_in -> vault_in`, signed by `trader`)
/// 3. Outbound CPI `TransferChecked` (`vault_out -> user_out`, signed by `vault_authority` PDA)
/// 4. Self-CPI `emit_cpi!` (`240`-byte `SwapEvent`, signed by read-only `event_authority` PDA)
///
/// Accounts (`13` fixed, matching `SPEC.md` Section 5.4 `SwapBaseIn` account envelope):
/// 0. `[READ, SIGNER]` trader
/// 1. `[READ]` vault_authority PDA `[b"vault_authority"]`
/// 2. `[WRITE]` pool_state (`512` B owned by `PROBE_PROGRAM_ID`)
/// 3. `[WRITE]` user_input_token
/// 4. `[WRITE]` user_output_token
/// 5. `[WRITE]` input_vault
/// 6. `[WRITE]` output_vault
/// 7. `[READ]` input_token_program
/// 8. `[READ]` output_token_program
/// 9. `[READ]` input_token_mint
/// 10. `[READ]` output_token_mint
/// 11. `[READ]` event_authority PDA `[b"__event_authority"]`
/// 12. `[READ]` probe_program (`PROBE_PROGRAM_ID`)
///
/// Payload (`20` bytes):
/// `[amount_in: u64 LE, decimals_in: u8, decimals_out: u8, vault_bump: u8, event_bump: u8, trade_fee_ppm: u32 LE, min_out: u32 LE]`
#[inline]
fn process_simulated_swap_baseline(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    payload: &[u8],
) -> ProgramResult {
    if accounts.len() < 13 || payload.len() != 20 {
        return Err(ProgramError::InvalidInstructionData);
    }

    let trader = &accounts[0];
    let vault_authority = &accounts[1];
    let pool_state = &accounts[2];
    let user_in = &accounts[3];
    let user_out = &accounts[4];
    let vault_in = &accounts[5];
    let vault_out = &accounts[6];
    let token_in_program = &accounts[7];
    let token_out_program = &accounts[8];
    let mint_in = &accounts[9];
    let mint_out = &accounts[10];
    let event_authority = &accounts[11];

    if !trader.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !pool_state.is_owned_by(program_id) || pool_state.data_len() < 512 {
        return Err(ProgramError::InvalidAccountData);
    }

    let amount_in = read_u64_le(&payload[0..8]);
    let decimals_in = payload[8];
    let decimals_out = payload[9];
    let vault_bump = payload[10];
    let event_bump = payload[11];
    let trade_fee_ppm = u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);
    let min_out = u64::from(u32::from_le_bytes([
        payload[16],
        payload[17],
        payload[18],
        payload[19],
    ]));

    // Measure pre-transfer inbound vault balance (byte offsets 64..72 of SPL/Token-2022 account).
    let pre_vault_in_amount = read_spl_account_amount(vault_in)?;

    // CPI 1: Inbound TransferChecked (`user_in -> vault_in`).
    cpi_transfer_checked(
        token_in_program,
        user_in,
        mint_in,
        vault_in,
        trader,
        amount_in,
        decimals_in,
        None,
    )?;

    // Measure exact post-transfer-fee net receipt (`post_vault - pre_vault`).
    let post_vault_in_amount = read_spl_account_amount(vault_in)?;
    let net_in = post_vault_in_amount
        .checked_sub(pre_vault_in_amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    if net_in == 0 {
        return Err(ProgramError::InvalidArgument);
    }

    // Zero-copy read of tracked reserves at `PoolState` offsets 344..360 (`SPEC.md` Section 2.2).
    let (r_in, r_out) = {
        let state = pool_state.try_borrow_data()?;
        (read_u64_le(&state[344..352]), read_u64_le(&state[352..360]))
    };

    // Checked CPMM constant-product math with pool-favoring rounding (`ceil` fee, `floor` out).
    let fee = if trade_fee_ppm == 0 {
        0u64
    } else {
        let num = u128::from(net_in)
            .checked_mul(u128::from(trade_fee_ppm))
            .ok_or(ProgramError::ArithmeticOverflow)?;
        let ceil_fee = num
            .checked_add(999_999)
            .ok_or(ProgramError::ArithmeticOverflow)?
            / 1_000_000;
        u64::try_from(ceil_fee).map_err(|_| ProgramError::ArithmeticOverflow)?
    };
    let dx_net = net_in
        .checked_sub(fee)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    let denom = u128::from(r_in)
        .checked_add(u128::from(dx_net))
        .ok_or(ProgramError::ArithmeticOverflow)?;
    let dy_out_u128 = u128::from(r_out)
        .checked_mul(u128::from(dx_net))
        .ok_or(ProgramError::ArithmeticOverflow)?
        / denom;
    let dy_out = u64::try_from(dy_out_u128).map_err(|_| ProgramError::ArithmeticOverflow)?;
    if dy_out < min_out || dy_out == 0 {
        return Err(ProgramError::InvalidArgument);
    }

    let new_r_in = r_in
        .checked_add(net_in)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    let new_r_out = r_out
        .checked_sub(dy_out)
        .ok_or(ProgramError::ArithmeticOverflow)?;

    // Invariant assertion: k_after >= k_before.
    let k_before = u128::from(r_in)
        .checked_mul(u128::from(r_out))
        .ok_or(ProgramError::ArithmeticOverflow)?;
    let k_after = u128::from(new_r_in)
        .checked_mul(u128::from(new_r_out))
        .ok_or(ProgramError::ArithmeticOverflow)?;
    if k_after < k_before {
        return Err(ProgramError::InvalidAccountData);
    }

    // Write updated reserves back into 512-byte `pool_state`.
    {
        let mut state = pool_state.try_borrow_mut_data()?;
        state[344..352].copy_from_slice(&new_r_in.to_le_bytes());
        state[352..360].copy_from_slice(&new_r_out.to_le_bytes());
    }

    // CPI 2: Outbound TransferChecked (`vault_out -> user_out`) signed by `vault_authority` PDA.
    cpi_transfer_checked(
        token_out_program,
        vault_out,
        mint_out,
        user_out,
        vault_authority,
        dy_out,
        decimals_out,
        Some(vault_bump),
    )?;

    // CPI 3: Self-CPI `emit_cpi!` (`240`-byte `SwapEvent`).
    emit_swap_event_self_cpi(program_id, event_authority, event_bump, amount_in, dy_out)
}

/// Attempts to invoke Token-2022 `CpiGuard::Enable` (`[34, 0]`) via CPI to prove Token-2022 blocks it.
///
/// Accounts:
/// 0. `[WRITE]` token account
/// 1. `[READ, SIGNER]` owner
/// 2. `[READ]` token_2022_program
#[inline]
fn process_cpi_enable_cpi_guard(accounts: &[AccountInfo]) -> ProgramResult {
    if accounts.len() < 3 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let data = [34u8, 0u8];
    let metas = [
        AccountMeta::writable(accounts[0].key()),
        AccountMeta::readonly_signer(accounts[1].key()),
    ];
    let ix = Instruction {
        program_id: accounts[2].key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[&accounts[0], &accounts[1]])
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn cpi_transfer_checked(
    token_program: &AccountInfo,
    source: &AccountInfo,
    mint: &AccountInfo,
    destination: &AccountInfo,
    authority: &AccountInfo,
    amount: u64,
    decimals: u8,
    vault_pda_bump: Option<u8>,
) -> ProgramResult {
    let mut data = [0u8; 10];
    data[0] = 12; // SPL Token & Token-2022 `TransferChecked`
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;

    let metas = [
        AccountMeta::writable(source.key()),
        AccountMeta::readonly(mint.key()),
        AccountMeta::writable(destination.key()),
        AccountMeta::readonly_signer(authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };

    if let Some(bump) = vault_pda_bump {
        let bump_seed = [bump];
        let seeds = [Seed::from(VAULT_AUTHORITY_SEED), Seed::from(&bump_seed)];
        let signer = Signer::from(&seeds);
        invoke_signed(&ix, &[source, mint, destination, authority], &[signer])
    } else {
        invoke(&ix, &[source, mint, destination, authority])
    }
}

#[inline]
fn read_spl_account_amount(account: &AccountInfo) -> Result<u64, ProgramError> {
    let data = account.try_borrow_data()?;
    if data.len() < 72 {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(read_u64_le(&data[64..72]))
}

#[inline]
fn read_u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_normative_spec() {
        assert_eq!(
            EVENT_IX_TAG_LE,
            [0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d]
        );
        assert_eq!(
            SWAP_EVENT_DISCRIMINATOR,
            [0x40, 0xc6, 0xcd, 0xe8, 0x26, 0x08, 0x71, 0xe2]
        );
        assert_eq!(SWAP_EVENT_WIRE_LEN, 240);
        assert_eq!(ERR_UNAUTHORIZED_EVENT_EMISSION, 6009);
    }
}
