//! Self-CPI (`emit_cpi!`) event emitter and anti-spoofing receiver for `lp-escrow`.

use amm_abi::{
    verify_event_authority_signer, ExcessLamportsSweptEvent, LpLockEvent, ProtocolError,
    EVENT_AUTHORITY_SEED, EVENT_WIRE_HEADER_LEN,
};
use pinocchio::{
    account_info::AccountInfo,
    cpi::invoke_signed,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    program_error::ProgramError,
    pubkey::Pubkey,
    ProgramResult,
};

use crate::error::to_program_error;

/// Precomputed canonical PDA for `[b"__event_authority"]` under `lp_escrow::ID`.
pub const LP_ESCROW_EVENT_AUTHORITY_PDA: Pubkey = [
    0x15, 0x94, 0x08, 0x2d, 0xf1, 0xeb, 0xed, 0x4a, 0x37, 0xbd, 0x0f, 0x8a, 0x59, 0xdf, 0xde, 0x68,
    0xd5, 0x38, 0xf3, 0x91, 0xbe, 0xa4, 0x67, 0x56, 0x4f, 0x93, 0x2a, 0xa0, 0x20, 0xf7, 0xf6, 0xce,
];

/// Precomputed canonical bump for [`LP_ESCROW_EVENT_AUTHORITY_PDA`].
pub const LP_ESCROW_EVENT_AUTHORITY_BUMP: u8 = 251;

/// Anti-spoofing Self-CPI receiver entrypoint guard (`EVENTS.md` §1.3).
///
/// Reverts with [`ProtocolError::UnauthorizedEventEmission`] (`6009`) if `accounts[0]`
/// is not the signed [`LP_ESCROW_EVENT_AUTHORITY_PDA`] or the wire payload is truncated.
#[inline(never)]
pub fn process_self_cpi_event_receiver(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < EVENT_WIRE_HEADER_LEN || accounts.is_empty() {
        return Err(to_program_error(ProtocolError::UnauthorizedEventEmission));
    }
    let event_authority = &accounts[0];
    verify_event_authority_signer(
        event_authority.key(),
        &LP_ESCROW_EVENT_AUTHORITY_PDA,
        event_authority.is_signer(),
    )
    .map_err(to_program_error)
}

#[inline(never)]
fn emit_self_cpi_wire(
    event_authority: &AccountInfo,
    lp_escrow_program: &AccountInfo,
    wire_data: &[u8],
) -> ProgramResult {
    if lp_escrow_program.key() != &crate::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if event_authority.key() != &LP_ESCROW_EVENT_AUTHORITY_PDA {
        return Err(to_program_error(ProtocolError::UnauthorizedEventEmission));
    }

    let cpi_metas = [AccountMeta::readonly_signer(event_authority.key())];
    let cpi_ix = Instruction {
        program_id: &crate::ID,
        accounts: &cpi_metas,
        data: wire_data,
    };
    let bump_seed = [LP_ESCROW_EVENT_AUTHORITY_BUMP];
    let seeds = [Seed::from(EVENT_AUTHORITY_SEED), Seed::from(&bump_seed)];
    let signer = Signer::from(&seeds);

    invoke_signed(&cpi_ix, &[event_authority], &[signer])
}

/// Emits [`LpLockEvent`] (`208` B wire) via `lp-escrow` Self-CPI.
#[inline(never)]
pub fn emit_lp_lock_event(
    event_authority: &AccountInfo,
    lp_escrow_program: &AccountInfo,
    event: &LpLockEvent,
) -> ProgramResult {
    let wire = event.encode_wire();
    emit_self_cpi_wire(event_authority, lp_escrow_program, &wire)
}

/// Emits [`ExcessLamportsSweptEvent`] (`152` B wire) via `lp-escrow` Self-CPI.
#[inline(never)]
pub fn emit_excess_lamports_swept_event(
    event_authority: &AccountInfo,
    lp_escrow_program: &AccountInfo,
    event: &ExcessLamportsSweptEvent,
) -> ProgramResult {
    let wire = event.encode_wire();
    emit_self_cpi_wire(event_authority, lp_escrow_program, &wire)
}
