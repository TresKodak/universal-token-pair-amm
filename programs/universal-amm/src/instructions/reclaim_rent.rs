//! Wave 2B stub for `CollectExcessLamports` (`0x0A`).

use amm_abi::ProtocolError;
use pinocchio::{account_info::AccountInfo, ProgramResult};

use crate::error::to_program_error;

#[inline(never)]
pub fn process(_accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    Err(to_program_error(ProtocolError::InvalidInstructionDiscriminant))
}
