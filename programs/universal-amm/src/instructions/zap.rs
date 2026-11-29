//! Wave 2C stub for `ZapIn` (`0x05`) and `ZapOut` (`0x06`).

use amm_abi::ProtocolError;
use pinocchio::{account_info::AccountInfo, ProgramResult};

use crate::error::to_program_error;

#[inline(never)]
pub fn process_zap_in(_accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    Err(to_program_error(ProtocolError::InvalidInstructionDiscriminant))
}

#[inline(never)]
pub fn process_zap_out(_accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    Err(to_program_error(ProtocolError::InvalidInstructionDiscriminant))
}
