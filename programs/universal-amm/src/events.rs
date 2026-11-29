//! Self-CPI (`emit_cpi!`) event emission and anti-spoofing receiver (`EVENTS.md`).

use amm_abi::{
    verify_event_authority_signer, ProtocolError, EVENT_AUTHORITY_SEED, EVENT_WIRE_HEADER_LEN,
};
use pinocchio::{
    account_info::AccountInfo,
    cpi::invoke_signed,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    pubkey::Pubkey,
    ProgramResult,
};

use crate::error::{to_program_error, AmmResult};

/// Precomputed `find_program_address(&[b"__event_authority"], &universal_amm::ID)` (`EVENTS.md` §1.2).
pub const EVENT_AUTHORITY_PDA: Pubkey = [
    214, 242, 192, 222, 142, 129, 196, 252, 116, 61, 200, 83, 131, 133, 67, 105, 17, 40, 234, 121,
    28, 134, 82, 29, 34, 213, 129, 3, 255, 218, 158, 167,
];

/// Precomputed canonical PDA bump for [`EVENT_AUTHORITY_PDA`].
pub const EVENT_AUTHORITY_BUMP: u8 = 253;

/// Verifies `event_authority` and `universal_amm_program` accounts passed to an outer instruction.
#[inline]
pub fn verify_event_accounts(
    event_authority: &AccountInfo,
    universal_amm_program: &AccountInfo,
) -> AmmResult {
    if event_authority.key() != &EVENT_AUTHORITY_PDA {
        return Err(ProtocolError::UnauthorizedEventEmission.into());
    }
    if universal_amm_program.key() != &crate::ID {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    Ok(())
}

/// Entrypoint receiver for Self-CPI `emit_cpi!` instructions (`data[0..8] == EVENT_IX_TAG_LE`).
///
/// Reverts with `UnauthorizedEventEmission` (`6009`) unless `accounts[0]` is
/// [`EVENT_AUTHORITY_PDA`] and `is_signer() == true`.
#[inline(never)]
pub fn process_event_cpi(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < EVENT_WIRE_HEADER_LEN || accounts.is_empty() {
        return Err(to_program_error(ProtocolError::UnauthorizedEventEmission));
    }
    let event_authority = &accounts[0];
    verify_event_authority_signer(
        event_authority.key(),
        &EVENT_AUTHORITY_PDA,
        event_authority.is_signer(),
    )
    .map_err(to_program_error)
}

/// Emits a pre-encoded Self-CPI wire payload signed by read-only [`EVENT_AUTHORITY_PDA`].
#[inline]
pub fn emit_cpi_wire(event_authority: &AccountInfo, wire: &[u8]) -> AmmResult {
    if event_authority.key() != &EVENT_AUTHORITY_PDA {
        return Err(ProtocolError::UnauthorizedEventEmission.into());
    }
    let metas = [AccountMeta::readonly_signer(event_authority.key())];
    let ix = Instruction {
        program_id: &crate::ID,
        accounts: &metas,
        data: wire,
    };
    let bump_seed = [EVENT_AUTHORITY_BUMP];
    let seeds = [Seed::from(EVENT_AUTHORITY_SEED), Seed::from(&bump_seed)];
    let signer = Signer::from(&seeds);
    invoke_signed(&ix, &[event_authority], &[signer])?;
    Ok(())
}
