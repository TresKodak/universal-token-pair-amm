//! Lock & Earn LP Escrow `no_std` Pinocchio SBF program stub (M1 scaffold).
//!
//! Per Blueprint Section 2.3, escrows fungible LP tokens or Position NFTs under
//! permanent or cliff/linear vesting schedules while minting a transferable Fee Key NFT.

#![no_std]

#[cfg(all(feature = "no-entrypoint", not(target_os = "solana")))]
extern crate std;

use pinocchio::{
    entrypoint::InstructionContext, msg, program_error::ProgramError, pubkey::Pubkey, ProgramResult,
};

#[cfg(not(feature = "no-entrypoint"))]
use pinocchio::{lazy_program_entrypoint, no_allocator, nostd_panic_handler};

/// Canonical 32-byte program identifier for `lp-escrow`.
pub const ID: Pubkey = [
    0x0d, 0x91, 0x4c, 0x50, 0x45, 0x53, 0x43, 0x52, 0x4c, 0x6f, 0x63, 0x6b, 0x41, 0x6e, 0x64, 0x45,
    0x61, 0x72, 0x6e, 0x45, 0x73, 0x63, 0x72, 0x6f, 0x77, 0x56, 0x31, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Health / smoke-check instruction discriminator.
pub const IX_PING: u8 = 0x00;

/// Permanent non-withdrawable LP lock mode (fee stream remains claimable via Fee Key NFT).
pub const LOCK_MODE_PERMANENT: u8 = 0;
/// Linear vesting LP lock mode.
pub const LOCK_MODE_LINEAR_VESTING: u8 = 1;
/// Cliff + linear vesting LP lock mode.
pub const LOCK_MODE_CLIFF_VESTING: u8 = 2;

#[cfg(not(feature = "no-entrypoint"))]
lazy_program_entrypoint!(process_instruction);
#[cfg(not(feature = "no-entrypoint"))]
no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
nostd_panic_handler!();

pub fn process_instruction(mut context: InstructionContext) -> ProgramResult {
    while context.remaining() > 0 {
        let _ = context.next_account()?;
    }

    let program_id = context.program_id()?;
    if program_id != &ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    let instruction_data = context.instruction_data()?;
    dispatch_opcode(instruction_data)
}

#[inline]
pub fn dispatch_opcode(instruction_data: &[u8]) -> ProgramResult {
    let (&opcode, _payload) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;

    match opcode {
        IX_PING => {
            msg!("lp-escrow: ping ok");
            Ok(())
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_and_lock_mode_constants_are_distinct() {
        assert_eq!(dispatch_opcode(&[IX_PING]), Ok(()));
        assert_eq!(
            dispatch_opcode(&[]),
            Err(ProgramError::InvalidInstructionData)
        );
        assert_ne!(LOCK_MODE_PERMANENT, LOCK_MODE_LINEAR_VESTING);
        assert_ne!(LOCK_MODE_LINEAR_VESTING, LOCK_MODE_CLIFF_VESTING);
    }
}
