//! Program error conversion helpers mapping `amm-abi` and `amm-math` errors
//! deterministically to canonical `ProgramError::Custom(6000..=6077)` codes.

use amm_abi::{AbiError, ProtocolError};
use amm_math::MathError;
use pinocchio::program_error::ProgramError;

/// Converts a canonical [`ProtocolError`] to `ProgramError::Custom(code)`.
#[inline(always)]
pub const fn to_program_error(err: ProtocolError) -> ProgramError {
    ProgramError::Custom(err.code())
}

/// Converts a zero-copy decoding [`AbiError`] to its canonical [`ProtocolError`].
#[inline(always)]
pub const fn map_abi_error(err: AbiError) -> ProgramError {
    ProgramError::Custom(err.to_protocol_error().code())
}

/// Converts an `amm-math` [`MathError`] via [`MathError::canonical_protocol_code`] (`AR-M1-002`).
#[inline(always)]
pub const fn map_math_error(err: MathError) -> ProgramError {
    ProgramError::Custom(err.canonical_protocol_code())
}
