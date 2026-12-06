//! Lock & Earn LP Escrow, cliff/linear vesting, and transferable Fee Key NFT Pinocchio SBF program.
//!
//! Implements `SPEC.md` §§2.5, 3, 5.8–5.11, 6 and `EVENTS.md` §§1–3:
//! - `0x07` `LockLp` (Permanent or CliffLinearVesting, CLMM full-range guard, 1-of-1 Fee Key NFT)
//! - `0x08` `ClaimLockedFee` (compounding excess LP share fee claims via `universal-amm` CPI)
//! - `0x09` `UnlockVestedLp` (unconditional sovereign exit under `AR-M1-006` dual-actor math)
//! - `0x0A` `CollectExcessLamports` (Shape 0 rent-floor sweep on `LpEscrowState`)
//! - Self-CPI (`EVENT_IX_TAG_LE`) anti-spoofing receiver (`Custom(6009)`)

#![no_std]

#[cfg(any(test, all(feature = "no-entrypoint", not(target_os = "solana"))))]
extern crate std;

pub mod cpi;
pub mod error;
pub mod events;
#[cfg(feature = "idl-build")]
pub mod idl;
pub mod instructions;
pub mod vesting;

use core::mem::MaybeUninit;

use amm_abi::{
    ProtocolError, EVENT_IX_TAG_LE, IX_CLAIM_LOCKED_FEE, IX_COLLECT_EXCESS_LAMPORTS, IX_LOCK_LP,
    IX_UNLOCK_VESTED_LP, LP_ESCROW_PROGRAM_ID,
};
use pinocchio::{
    account_info::AccountInfo,
    cpi::MAX_CPI_ACCOUNTS,
    entrypoint::{InstructionContext, MaybeAccount},
    program_error::ProgramError,
    pubkey::Pubkey,
    ProgramResult,
};

#[cfg(not(feature = "no-entrypoint"))]
use pinocchio::{lazy_program_entrypoint, no_allocator, nostd_panic_handler};

use crate::error::to_program_error;

/// Canonical 32-byte program identifier for `lp-escrow`.
pub const ID: Pubkey = LP_ESCROW_PROGRAM_ID;

/// Permanent non-withdrawable LP lock mode (`SPEC.md` §2.5).
pub const LOCK_MODE_PERMANENT: u8 = 0;

/// Cliff + linear vesting LP lock mode (`SPEC.md` §2.5).
pub const LOCK_MODE_CLIFF_LINEAR_VESTING: u8 = 1;

pub use events::{LP_ESCROW_EVENT_AUTHORITY_BUMP, LP_ESCROW_EVENT_AUTHORITY_PDA};

#[cfg(not(feature = "no-entrypoint"))]
lazy_program_entrypoint!(process_instruction);
#[cfg(not(feature = "no-entrypoint"))]
no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
nostd_panic_handler!();

/// Parses accounts from Pinocchio's `InstructionContext` onto the stack without heap allocation.
#[inline]
fn collect_accounts(
    context: &mut InstructionContext,
    storage: &mut [MaybeUninit<AccountInfo>; MAX_CPI_ACCOUNTS],
) -> Result<usize, ProgramError> {
    let mut count = 0usize;
    while context.remaining() > 0 {
        if count >= MAX_CPI_ACCOUNTS {
            return Err(ProgramError::InvalidArgument);
        }
        let info = match context.next_account()? {
            MaybeAccount::Account(acc) => acc,
            MaybeAccount::Duplicated(orig_idx) => {
                let idx = usize::from(orig_idx);
                if idx >= count {
                    return Err(ProgramError::InvalidAccountData);
                }
                // SAFETY: All indices `< count` were initialized in `storage`.
                unsafe { storage[idx].assume_init_ref().clone() }
            }
        };
        storage[count].write(info);
        count += 1;
    }
    Ok(count)
}

/// Pinocchio lazy entrypoint for `lp-escrow`.
pub fn process_instruction(mut context: InstructionContext) -> ProgramResult {
    const UNINIT: MaybeUninit<AccountInfo> = MaybeUninit::uninit();
    let mut account_storage = [UNINIT; MAX_CPI_ACCOUNTS];
    let account_count = collect_accounts(&mut context, &mut account_storage)?;

    let program_id = context.program_id()?;
    if program_id != &ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    let data = context.instruction_data()?;
    // SAFETY: First `account_count` entries were initialized by `collect_accounts`.
    let accounts: &[AccountInfo] = unsafe {
        core::slice::from_raw_parts(
            account_storage.as_ptr() as *const AccountInfo,
            account_count,
        )
    };

    dispatch_instruction(accounts, data)
}

/// Dispatches Self-CPI event authentication (`EVENT_IX_TAG_LE`) and instructions `0x07..=0x0A`.
#[inline]
pub fn dispatch_instruction(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() >= 8 && data[0..8] == EVENT_IX_TAG_LE {
        return events::process_self_cpi_event_receiver(accounts, data);
    }

    let (&opcode, _) = data.split_first().ok_or(to_program_error(
        ProtocolError::InvalidInstructionDiscriminant,
    ))?;

    match opcode {
        IX_LOCK_LP => instructions::lock_lp::process_lock_lp(accounts, data),
        IX_CLAIM_LOCKED_FEE => {
            instructions::claim_locked_fee::process_claim_locked_fee(accounts, data)
        }
        IX_UNLOCK_VESTED_LP => {
            instructions::unlock_vested_lp::process_unlock_vested_lp(accounts, data)
        }
        IX_COLLECT_EXCESS_LAMPORTS => {
            instructions::collect_excess_lamports::process_collect_excess_lamports(accounts, data)
        }
        _ => Err(to_program_error(
            ProtocolError::InvalidInstructionDiscriminant,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amm_abi::{EVENT_AUTHORITY_SEED, LP_LOCK_EVENT_DISCRIMINATOR};

    /// Pure-Rust SHA-256 implementation for host unit-test verification of `LP_ESCROW_EVENT_AUTHORITY_PDA`.
    fn sha256(input: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];

        let mut msg = std::vec::Vec::from(input);
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());

        for chunk in msg.chunks_exact(64) {
            let mut w = [0u32; 64];
            for (i, word) in w[..16].iter_mut().enumerate() {
                let b = &chunk[i * 4..i * 4 + 4];
                *word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }

            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let temp1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }

        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[test]
    fn event_authority_pda_matches_sha256_pda_preimage() {
        let mut preimage = std::vec::Vec::new();
        preimage.extend_from_slice(EVENT_AUTHORITY_SEED);
        preimage.push(LP_ESCROW_EVENT_AUTHORITY_BUMP);
        preimage.extend_from_slice(&ID);
        preimage.extend_from_slice(b"ProgramDerivedAddress");

        let derived = sha256(&preimage);
        assert_eq!(derived, LP_ESCROW_EVENT_AUTHORITY_PDA);
        assert_eq!(LP_ESCROW_EVENT_AUTHORITY_BUMP, 251);
    }

    #[test]
    fn dispatch_rejects_unknown_opcodes_and_spoofed_self_cpi() {
        assert_eq!(
            dispatch_instruction(&[], &[]),
            Err(ProgramError::Custom(
                ProtocolError::InvalidInstructionDiscriminant.code()
            ))
        );
        assert_eq!(
            dispatch_instruction(&[], &[0x00]),
            Err(ProgramError::Custom(
                ProtocolError::InvalidInstructionDiscriminant.code()
            ))
        );
        assert_eq!(
            dispatch_instruction(&[], &[0x0B]),
            Err(ProgramError::Custom(
                ProtocolError::InvalidInstructionDiscriminant.code()
            ))
        );

        let mut spoofed_event = [0u8; 24];
        spoofed_event[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        spoofed_event[8..16].copy_from_slice(&LP_LOCK_EVENT_DISCRIMINATOR);
        assert_eq!(
            dispatch_instruction(&[], &spoofed_event),
            Err(ProgramError::Custom(
                ProtocolError::UnauthorizedEventEmission.code()
            ))
        );
    }

    #[test]
    fn lock_lp_decoder_rejects_lock_mode_ge_2_with_6072() {
        let mut payload = [0u8; 64];
        payload[0] = IX_LOCK_LP;
        payload[1] = 2; // invalid M1 stub lock mode
        payload[8..16].copy_from_slice(&1_000u64.to_le_bytes());
        assert_eq!(
            instructions::lock_lp::decode_lock_lp_ix(&payload),
            Err(ProgramError::Custom(
                ProtocolError::InvalidVestingSchedule.code()
            ))
        );
    }
}
