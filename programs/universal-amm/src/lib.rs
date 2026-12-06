//! Zero-copy `#![no_std]` Pinocchio SBF Universal AMM engine (`TRE-25`).
//!
//! Architecture invariants:
//! - `lazy_program_entrypoint!`, `no_allocator!`, and `nostd_panic_handler!`
//! - Zero shared global write locks on hot paths (SIMD-0286)
//! - Dynamic `Rent::get()?.minimum_balance(data_len)` across all allocations (SIMD-0437)
//! - Sovereign `Withdraw` unconditionally permitted under `STATUS_EMERGENCY_WITHDRAW_ONLY` (`0x08`)

#![no_std]

#[cfg(all(feature = "no-entrypoint", not(target_os = "solana")))]
extern crate std;
#[cfg(all(test, not(feature = "no-entrypoint"), not(target_os = "solana")))]
extern crate std;

pub mod cpi;
pub mod entrypoint;
pub mod error;
pub mod events;
pub mod firewall;
#[cfg(feature = "idl-build")]
pub mod idl;
pub mod instructions;
pub mod state;

pub use amm_abi::{
    PoolStatus, STATUS_DISABLE_DEPOSIT, STATUS_DISABLE_SWAP, STATUS_DISABLE_WITHDRAW,
    STATUS_EMERGENCY_WITHDRAW_ONLY, UNIVERSAL_AMM_PROGRAM_ID,
};
use pinocchio::pubkey::Pubkey;

#[cfg(not(feature = "no-entrypoint"))]
use entrypoint::process_instruction;
#[cfg(not(feature = "no-entrypoint"))]
use pinocchio::{lazy_program_entrypoint, no_allocator, nostd_panic_handler};

/// Canonical 32-byte program identifier for `universal-amm`.
pub const ID: Pubkey = UNIVERSAL_AMM_PROGRAM_ID;

#[cfg(not(feature = "no-entrypoint"))]
lazy_program_entrypoint!(process_instruction);
#[cfg(not(feature = "no-entrypoint"))]
no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
nostd_panic_handler!();

/// Returns whether LP withdrawals remain permitted for a given `PoolState` status bitmask.
#[inline(always)]
pub const fn withdrawals_permitted(status: u8) -> bool {
    PoolStatus::from_raw_unchecked(status).can_withdraw()
}

#[cfg(test)]
mod tests {
    use super::*;
    use amm_abi::{
        decode_instruction, AmmInstruction, ProtocolError, IX_INITIALIZE, IX_INITIALIZE_AMM_CONFIG,
    };
    use pinocchio::program_error::ProgramError;

    #[test]
    fn empty_or_unknown_opcode_fails_with_6000() {
        assert_eq!(
            entrypoint::dispatch(&[], &[]),
            Err(ProgramError::Custom(
                ProtocolError::InvalidInstructionDiscriminant.code()
            ))
        );
        assert_eq!(
            entrypoint::dispatch(&[], &[0xff]),
            Err(ProgramError::Custom(
                ProtocolError::InvalidInstructionDiscriminant.code()
            ))
        );
    }

    #[test]
    fn zap_and_reclaim_stubs_return_invalid_discriminant_6000() {
        let zap_in = amm_abi::ZapInIx::new(0, 100, 1).encode();
        let zap_out = amm_abi::ZapOutIx::new(0, 100, 1).encode();
        let reclaim = amm_abi::CollectExcessLamportsIx::new(0).encode();

        let expected = Err(ProgramError::Custom(
            ProtocolError::InvalidInstructionDiscriminant.code(),
        ));
        assert_eq!(entrypoint::dispatch(&[], &zap_in), expected);
        assert_eq!(entrypoint::dispatch(&[], &zap_out), expected);
        assert_eq!(entrypoint::dispatch(&[], &reclaim), expected);
    }

    #[test]
    fn emergency_withdraw_only_preserves_lp_exit_right() {
        let halted = STATUS_DISABLE_DEPOSIT
            | STATUS_DISABLE_SWAP
            | STATUS_DISABLE_WITHDRAW
            | STATUS_EMERGENCY_WITHDRAW_ONLY;
        assert!(withdrawals_permitted(halted));
        assert!(!withdrawals_permitted(STATUS_DISABLE_WITHDRAW));
        assert!(withdrawals_permitted(0));
    }

    #[test]
    fn opcode_00_is_initialize_and_0c_is_amm_config() {
        let init_bytes =
            amm_abi::InitializeIx::new(0, 0, 0, 0, 0, 0, 0, 0, 0, 10_000, 10_000, 0).encode();
        assert_eq!(init_bytes[0], IX_INITIALIZE);
        assert!(matches!(
            decode_instruction(&init_bytes),
            Ok(AmmInstruction::Initialize(_))
        ));

        let cfg_bytes =
            amm_abi::InitializeAmmConfigIx::new(0, 0, 2_500, 120_000, 80_000, 5_000, 200_000, 1, 0)
                .encode();
        assert_eq!(cfg_bytes[0], IX_INITIALIZE_AMM_CONFIG);
        assert!(matches!(
            decode_instruction(&cfg_bytes),
            Ok(AmmInstruction::InitializeAmmConfig(_))
        ));
    }
}
