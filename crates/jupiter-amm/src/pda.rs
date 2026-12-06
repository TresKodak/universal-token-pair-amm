//! Pure-Rust deterministic Solana PDA derivation matching `solana_address::Address::find_program_address`.

use amm_abi::{EVENT_AUTHORITY_SEED, EXTRA_ACCOUNT_METAS_SEED, POOL_AUTHORITY_SEED};
use curve25519_dalek::edwards::CompressedEdwardsY;
use sha2::{Digest, Sha256};

use crate::types::{RawKey, UNIVERSAL_AMM_PROGRAM_ID};

const PDA_MARKER: &[u8; 21] = b"ProgramDerivedAddress";

/// Precomputed `[b"__event_authority"]` PDA for `UNIVERSAL_AMM_PROGRAM_ID` (`bump = 253`).
pub const PRECOMPUTED_EVENT_AUTHORITY_PDA: RawKey = [
    214, 242, 192, 222, 142, 129, 196, 252, 116, 61, 200, 83, 131, 133, 67, 105, 17, 40, 234, 121,
    28, 134, 82, 29, 34, 213, 129, 3, 255, 218, 158, 167,
];
pub const PRECOMPUTED_EVENT_AUTHORITY_BUMP: u8 = 253;

/// Derives a program address if the SHA-256 digest does not lie on the Ed25519 curve.
pub fn create_program_address(seeds: &[&[u8]], program_id: &RawKey) -> Option<RawKey> {
    if seeds.len() > 16 {
        return None;
    }
    let mut hasher = Sha256::new();
    for seed in seeds {
        if seed.len() > 32 {
            return None;
        }
        hasher.update(seed);
    }
    hasher.update(program_id);
    hasher.update(PDA_MARKER);
    let hash: [u8; 32] = hasher.finalize().into();

    // A valid PDA must NOT decompress onto the Ed25519 curve.
    if CompressedEdwardsY::from_slice(&hash)
        .ok()
        .and_then(|pt| pt.decompress())
        .is_some()
    {
        return None;
    }
    Some(hash)
}

/// Finds the canonical off-curve PDA and highest valid bump (`255..=0`).
pub fn find_program_address(seeds: &[&[u8]], program_id: &RawKey) -> (RawKey, u8) {
    for bump in (0u8..=u8::MAX).rev() {
        let bump_slice = [bump];
        let mut seed_buf: Vec<&[u8]> = Vec::with_capacity(seeds.len() + 1);
        seed_buf.extend_from_slice(seeds);
        seed_buf.push(&bump_slice);
        if let Some(addr) = create_program_address(&seed_buf, program_id) {
            return (addr, bump);
        }
    }
    panic!("unable to find a viable program address bump seed");
}

/// Derives `pool_authority` PDA (`[b"pool_authority", pool_state]`).
#[inline]
pub fn derive_pool_authority(pool_state: &RawKey, program_id: &RawKey) -> (RawKey, u8) {
    find_program_address(&[POOL_AUTHORITY_SEED, pool_state], program_id)
}

/// Derives `event_authority` PDA (`[b"__event_authority"]`).
#[inline]
pub fn derive_event_authority(program_id: &RawKey) -> (RawKey, u8) {
    if program_id == &UNIVERSAL_AMM_PROGRAM_ID {
        return (
            PRECOMPUTED_EVENT_AUTHORITY_PDA,
            PRECOMPUTED_EVENT_AUTHORITY_BUMP,
        );
    }
    find_program_address(&[EVENT_AUTHORITY_SEED], program_id)
}

/// Derives SPL TransferHook `ExtraAccountMetaList` PDA (`[b"extra-account-metas", mint]`).
#[inline]
pub fn derive_extra_account_metas_pda(mint: &RawKey, hook_program_id: &RawKey) -> (RawKey, u8) {
    find_program_address(&[EXTRA_ACCOUNT_METAS_SEED, mint], hook_program_id)
}
