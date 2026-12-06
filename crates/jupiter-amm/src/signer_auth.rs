//! Cryptographic Ed25519 verification for Jupiter's optional frontend signer
//! (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`, Blueprint §5.2).
//!
//! Verifies an actual Ed25519 signature over transaction message bytes (and enforces that
//! the Jupiter frontend pubkey occupies a required signer index `0..num_required_signatures`),
//! rejecting naive account-key presence, forged signatures, and non-signer placements.

use ed25519_dalek::{Signature, VerifyingKey};
use std::sync::OnceLock;

use crate::types::{RawKey, UniversalAmmError, JUPITER_FRONTEND_SIGNER_STR};

static JUPITER_SIGNER_ONCE: OnceLock<RawKey> = OnceLock::new();

/// Decodes and returns the canonical 32-byte Jupiter frontend signer public key
/// (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`).
pub fn jupiter_frontend_signer_pubkey() -> RawKey {
    *JUPITER_SIGNER_ONCE.get_or_init(|| {
        let decoded = bs58::decode(JUPITER_FRONTEND_SIGNER_STR)
            .into_vec()
            .expect("canonical Jupiter frontend signer Base58 must decode");
        let arr: RawKey = decoded
            .try_into()
            .expect("canonical Jupiter frontend signer must be 32 bytes");
        arr
    })
}

/// Cryptographically verifies an Ed25519 signature over `message_bytes` for an arbitrary 32-byte pubkey.
pub fn verify_ed25519_signature(
    pubkey: &RawKey,
    message_bytes: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), UniversalAmmError> {
    let verifying_key = VerifyingKey::from_bytes(pubkey)
        .map_err(|_| UniversalAmmError::InvalidSignature("malformed Ed25519 public key"))?;
    let signature = Signature::from_bytes(signature_bytes);
    verifying_key
        .verify_strict(message_bytes, &signature)
        .map_err(|_| UniversalAmmError::InvalidSignature("Ed25519 signature verification failed"))
}

/// Cryptographically verifies Jupiter's frontend signer (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`)
/// over serialized message bytes.
#[inline]
pub fn verify_jupiter_frontend_signature(
    message_bytes: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), UniversalAmmError> {
    let signer_key = jupiter_frontend_signer_pubkey();
    verify_ed25519_signature(&signer_key, message_bytes, signature_bytes)
}

/// Parses a serialized Solana legacy or v0 `Transaction` wire payload and cryptographically
/// verifies that `expected_signer` is a required signer (`0..num_required_signatures`) AND
/// has a valid strict Ed25519 signature over the exact serialized `message_bytes`.
pub fn verify_signer_in_serialized_tx(
    tx_bytes: &[u8],
    expected_signer: &RawKey,
) -> Result<(), UniversalAmmError> {
    let (sig_count, mut cursor) = read_compact_u16(tx_bytes, 0)?;
    if sig_count == 0 {
        return Err(UniversalAmmError::InvalidSignature(
            "transaction has zero signatures",
        ));
    }
    let sig_bytes_len = sig_count
        .checked_mul(64)
        .ok_or(UniversalAmmError::InvalidSignature(
            "signature count overflow",
        ))?;
    let sig_end = cursor
        .checked_add(sig_bytes_len)
        .ok_or(UniversalAmmError::InvalidSignature(
            "signature slice overflow",
        ))?;
    if sig_end >= tx_bytes.len() {
        return Err(UniversalAmmError::InvalidSignature(
            "truncated serialized transaction signatures",
        ));
    }
    let signatures_slice = &tx_bytes[cursor..sig_end];
    let msg_bytes = &tx_bytes[sig_end..];

    // Parse legacy (`msg_bytes[0] < 0x80`) or versioned v0 (`msg_bytes[0] == 0x80`) message header.
    let header_offset = if (msg_bytes[0] & 0x80) == 0 {
        0usize
    } else if msg_bytes[0] == 0x80 {
        1usize
    } else {
        return Err(UniversalAmmError::InvalidSignature(
            "unsupported Solana transaction message version",
        ));
    };

    if msg_bytes.len() < header_offset + 3 {
        return Err(UniversalAmmError::InvalidSignature(
            "truncated Solana message header",
        ));
    }
    let num_required_signatures = usize::from(msg_bytes[header_offset]);
    if num_required_signatures != sig_count {
        return Err(UniversalAmmError::InvalidSignature(
            "signature array length does not match message num_required_signatures",
        ));
    }

    cursor = header_offset + 3;
    let (keys_count, keys_start) = read_compact_u16(msg_bytes, cursor)?;
    if keys_count < sig_count {
        return Err(UniversalAmmError::InvalidSignature(
            "account_keys shorter than num_required_signatures",
        ));
    }
    let keys_byte_len = keys_count
        .checked_mul(32)
        .ok_or(UniversalAmmError::InvalidSignature("account_keys overflow"))?;
    let keys_end =
        keys_start
            .checked_add(keys_byte_len)
            .ok_or(UniversalAmmError::InvalidSignature(
                "account_keys end overflow",
            ))?;
    if keys_end > msg_bytes.len() {
        return Err(UniversalAmmError::InvalidSignature(
            "truncated account_keys in serialized message",
        ));
    }

    // Search strictly inside `0..sig_count` (required signer slice), NEVER non-signer keys.
    let mut signer_index: Option<usize> = None;
    for idx in 0..sig_count {
        let key_off = keys_start + idx * 32;
        if &msg_bytes[key_off..key_off + 32] == expected_signer {
            signer_index = Some(idx);
            break;
        }
    }
    let idx = signer_index.ok_or(UniversalAmmError::InvalidSignature(
        "expected signer is absent from required transaction signers",
    ))?;

    let sig_off = idx * 64;
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&signatures_slice[sig_off..sig_off + 64]);

    verify_ed25519_signature(expected_signer, msg_bytes, &sig_arr)
}

/// Convenience wrapper verifying Jupiter's canonical frontend signer
/// (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`) inside a serialized Solana transaction.
#[inline]
pub fn verify_jupiter_frontend_signer_in_tx(tx_bytes: &[u8]) -> Result<(), UniversalAmmError> {
    let signer_key = jupiter_frontend_signer_pubkey();
    verify_signer_in_serialized_tx(tx_bytes, &signer_key)
}

fn read_compact_u16(data: &[u8], start: usize) -> Result<(usize, usize), UniversalAmmError> {
    let b0 = *data
        .get(start)
        .ok_or(UniversalAmmError::InvalidSignature("truncated compact-u16"))?;
    if (b0 & 0x80) == 0 {
        return Ok((usize::from(b0), start + 1));
    }
    let b1 = *data
        .get(start + 1)
        .ok_or(UniversalAmmError::InvalidSignature("truncated compact-u16"))?;
    if b1 == 0 {
        return Err(UniversalAmmError::InvalidSignature(
            "non-canonical compact-u16",
        ));
    }
    if (b1 & 0x80) == 0 {
        let val = usize::from(b0 & 0x7F) | (usize::from(b1) << 7);
        return Ok((val, start + 2));
    }
    let b2 = *data
        .get(start + 2)
        .ok_or(UniversalAmmError::InvalidSignature("truncated compact-u16"))?;
    if b2 == 0 || b2 > 0x03 {
        return Err(UniversalAmmError::InvalidSignature(
            "invalid 3-byte compact-u16",
        ));
    }
    let val = usize::from(b0 & 0x7F) | (usize::from(b1 & 0x7F) << 7) | (usize::from(b2) << 14);
    Ok((val, start + 3))
}
