//! Unified error translation between `amm-abi` (`ProtocolError`, `AbiError`),
//! `amm-math` (`MathError`), and Pinocchio `ProgramError`.
//!
//! Enforces `AR-M1-002`:
//! - Translates `MathError` strictly via `MathError::canonical_protocol_code()` (never `.code()`).
//! - Maps transfer-fee `MathError::Overflow` explicitly to `ProtocolError::TransferFeeCalculationOverflow` (`6029`).

use amm_abi::{AbiError, ProtocolError};
use amm_math::MathError;
use pinocchio::program_error::ProgramError;

/// Unified internal error type allowing zero-overhead `?` across ABI, math,
/// firewall, and Pinocchio CPI calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AmmError {
    Protocol(ProtocolError),
    Runtime(ProgramError),
}

pub type AmmResult<T = ()> = Result<T, AmmError>;

impl AmmError {
    #[inline(always)]
    pub fn into_program_error(self) -> ProgramError {
        match self {
            Self::Protocol(e) => ProgramError::Custom(e.code()),
            Self::Runtime(e) => e,
        }
    }
}

impl From<ProtocolError> for AmmError {
    #[inline(always)]
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl From<AbiError> for AmmError {
    #[inline(always)]
    fn from(err: AbiError) -> Self {
        Self::Protocol(err.to_protocol_error())
    }
}

impl From<MathError> for AmmError {
    #[inline(always)]
    fn from(err: MathError) -> Self {
        let code = err.canonical_protocol_code();
        let proto = match ProtocolError::from_code(code) {
            Some(p) => p,
            None => ProtocolError::MathOverflow,
        };
        Self::Protocol(proto)
    }
}

impl From<ProgramError> for AmmError {
    #[inline(always)]
    fn from(err: ProgramError) -> Self {
        Self::Runtime(err)
    }
}

impl From<AmmError> for ProgramError {
    #[inline(always)]
    fn from(err: AmmError) -> Self {
        err.into_program_error()
    }
}

/// Converts a `ProtocolError` directly into Pinocchio `ProgramError::Custom`.
#[inline(always)]
pub const fn to_program_error(err: ProtocolError) -> ProgramError {
    ProgramError::Custom(err.code())
}

/// Wraps `calculate_transfer_fee` / `calculate_inverse_transfer_fee` errors so
/// `MathError::Overflow` surfaces as `TransferFeeCalculationOverflow` (`6029`, `AR-M1-002`).
#[inline(always)]
pub fn map_transfer_fee_error(err: MathError) -> AmmError {
    if err == MathError::Overflow {
        AmmError::Protocol(ProtocolError::TransferFeeCalculationOverflow)
    } else {
        AmmError::from(err)
    }
}
