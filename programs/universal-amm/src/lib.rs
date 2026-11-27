//! Zero-copy `no_std` Pinocchio SBF program entrypoint stub for Universal AMM (M1 scaffold).
//!
//! Architecture invariants from Blueprint Section 2.1:
//! - `lazy_program_entrypoint!`, `no_allocator!`, and `nostd_panic_handler!` for minimal CU & `.so` size
//! - Pool-local fee & TWAP state (zero shared global writable accounts under SIMD-0286 12M CU cap)
//! - Granular `u8` status bitmask so emergency halts never freeze LP withdrawals

#![no_std]

#[cfg(all(feature = "no-entrypoint", not(target_os = "solana")))]
extern crate std;

use pinocchio::{
    entrypoint::InstructionContext, msg, program_error::ProgramError, pubkey::Pubkey, ProgramResult,
};

#[cfg(not(feature = "no-entrypoint"))]
use pinocchio::{lazy_program_entrypoint, no_allocator, nostd_panic_handler};

/// Canonical 32-byte program identifier for `universal-amm`.
pub const ID: Pubkey = [
    0x0d, 0x91, 0x55, 0x41, 0x4d, 0x4d, 0x00, 0x01, 0x55, 0x6e, 0x69, 0x76, 0x65, 0x72, 0x73, 0x61,
    0x6c, 0x50, 0x61, 0x69, 0x72, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x56, 0x31, 0x00, 0x00, 0x01,
];

/// Health / smoke-check instruction discriminator used by LiteSVM integration verification.
pub const IX_PING: u8 = 0x00;

/// PoolState status bit 0: deposits disabled.
pub const STATUS_DISABLE_DEPOSITS: u8 = 1 << 0;
/// PoolState status bit 1: withdrawals disabled.
pub const STATUS_DISABLE_WITHDRAWALS: u8 = 1 << 1;
/// PoolState status bit 2: swaps and zaps disabled.
pub const STATUS_DISABLE_SWAPS: u8 = 1 << 2;
/// PoolState status bit 3: emergency withdraw-only circuit breaker.
pub const STATUS_EMERGENCY_WITHDRAW_ONLY: u8 = 1 << 3;

#[cfg(not(feature = "no-entrypoint"))]
lazy_program_entrypoint!(process_instruction);
#[cfg(not(feature = "no-entrypoint"))]
no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
nostd_panic_handler!();

/// Returns whether LP withdrawals remain permitted for a given `PoolState` status bitmask.
#[inline(always)]
pub const fn withdrawals_permitted(status: u8) -> bool {
    if (status & STATUS_EMERGENCY_WITHDRAW_ONLY) != 0 {
        return true;
    }
    (status & STATUS_DISABLE_WITHDRAWALS) == 0
}

/// Dispatches raw zero-copy SBF instructions via Pinocchio `InstructionContext`.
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

/// Validates and dispatches instruction opcode bytes.
#[inline]
pub fn dispatch_opcode(instruction_data: &[u8]) -> ProgramResult {
    let (&opcode, _payload) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;

    match opcode {
        IX_PING => {
            msg!("universal-amm: ping ok");
            Ok(())
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_opcode_dispatches_cleanly() {
        assert_eq!(dispatch_opcode(&[IX_PING]), Ok(()));
    }

    #[test]
    fn empty_or_unknown_opcode_fails_deterministically() {
        assert_eq!(
            dispatch_opcode(&[]),
            Err(ProgramError::InvalidInstructionData)
        );
        assert_eq!(
            dispatch_opcode(&[0xff]),
            Err(ProgramError::InvalidInstructionData)
        );
    }

    #[test]
    fn emergency_withdraw_only_preserves_lp_exit_right() {
        let halted = STATUS_DISABLE_DEPOSITS
            | STATUS_DISABLE_SWAPS
            | STATUS_DISABLE_WITHDRAWALS
            | STATUS_EMERGENCY_WITHDRAW_ONLY;
        assert!(withdrawals_permitted(halted));
        assert!(!withdrawals_permitted(STATUS_DISABLE_WITHDRAWALS));
        assert!(withdrawals_permitted(0));
    }
}
