use solana_address::{address, Address};
use std::str::FromStr;

pub use crate::generated::programs::{LP_ESCROW_ID, UNIVERSAL_AMM_ID};

pub const SPL_TOKEN_PROGRAM_ID: Address = address!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const SPL_TOKEN_2022_PROGRAM_ID: Address =
    address!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const ASSOCIATED_TOKEN_PROGRAM_ID: Address =
    address!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
pub const SYSTEM_PROGRAM_ID: Address = address!("11111111111111111111111111111111");
pub const SPL_MEMO_PROGRAM_ID: Address = address!("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
pub const COMPUTE_BUDGET_PROGRAM_ID: Address =
    address!("ComputeBudget111111111111111111111111111111");

/// Strict ASCII Base58 character validation (CVE-2025-27611 homograph defense).
pub fn is_valid_ascii_base58_address(value: &str) -> bool {
    if value.is_empty() || value.len() > 44 {
        return false;
    }
    if !value.bytes().all(|b| {
        matches!(
            b,
            b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
        )
    }) {
        return false;
    }
    Address::from_str(value).is_ok()
}

/// Parses and validates a strict ASCII Base58 Solana address, rejecting Unicode lookalikes.
pub fn parse_strict_ascii_base58_address(value: &str) -> Result<Address, String> {
    if !is_valid_ascii_base58_address(value) {
        return Err(format!(
            "Invalid strict ASCII Base58 address (CVE-2025-27611 guard): \"{value}\""
        ));
    }
    Address::from_str(value).map_err(|e| format!("Invalid Base58 address \"{value}\": {e}"))
}

pub fn is_canonical_mint_order(token0_mint: &Address, token1_mint: &Address) -> bool {
    token0_mint.to_bytes() < token1_mint.to_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalMintOrder {
    pub token0_mint: Address,
    pub token1_mint: Address,
    pub swapped: bool,
}

/// Deterministically sorts an arbitrary `(mint_a, mint_b)` pair into canonical byte-order
/// (`token0_mint < token1_mint`).
pub fn sort_mint_addresses_canonical(
    mint_a: Address,
    mint_b: Address,
) -> Result<CanonicalMintOrder, String> {
    let a = mint_a.to_bytes();
    let b = mint_b.to_bytes();
    if a == b {
        return Err("Identical mints cannot form a token pair".to_string());
    }
    if a < b {
        Ok(CanonicalMintOrder {
            token0_mint: mint_a,
            token1_mint: mint_b,
            swapped: false,
        })
    } else {
        Ok(CanonicalMintOrder {
            token0_mint: mint_b,
            token1_mint: mint_a,
            swapped: true,
        })
    }
}

pub fn derive_amm_config_pda(index: u16, program_id: &Address) -> (Address, u8) {
    let idx_le = index.to_le_bytes();
    Address::find_program_address(&[amm_abi::AMM_CONFIG_SEED, &idx_le], program_id)
}

pub fn derive_canonical_pool_pda(
    curve_type: u8,
    amm_config: &Address,
    token0_mint: &Address,
    token1_mint: &Address,
    pool_nonce: u16,
    program_id: &Address,
) -> Result<(Address, u8), String> {
    if !is_canonical_mint_order(token0_mint, token1_mint) {
        return Err(
            "token0_mint must precede token1_mint in raw 32-byte canonical order".to_string(),
        );
    }
    let curve = [curve_type];
    let nonce_le = pool_nonce.to_le_bytes();
    Ok(Address::find_program_address(
        &[
            amm_abi::POOL_SEED,
            &curve,
            amm_config.as_ref(),
            token0_mint.as_ref(),
            token1_mint.as_ref(),
            &nonce_le,
        ],
        program_id,
    ))
}

pub fn derive_pool_authority_pda(pool_state: &Address, program_id: &Address) -> (Address, u8) {
    Address::find_program_address(
        &[amm_abi::POOL_AUTHORITY_SEED, pool_state.as_ref()],
        program_id,
    )
}

pub fn derive_lp_mint_pda(pool_state: &Address, program_id: &Address) -> (Address, u8) {
    Address::find_program_address(
        &[amm_abi::POOL_LP_MINT_SEED, pool_state.as_ref()],
        program_id,
    )
}

pub fn derive_pool_vault_pda(
    pool_state: &Address,
    token_mint: &Address,
    program_id: &Address,
) -> (Address, u8) {
    Address::find_program_address(
        &[
            amm_abi::POOL_VAULT_SEED,
            pool_state.as_ref(),
            token_mint.as_ref(),
        ],
        program_id,
    )
}

pub fn derive_lp_escrow_pda(
    pool_state: &Address,
    fee_key_mint: &Address,
    escrow_program_id: &Address,
) -> (Address, u8) {
    Address::find_program_address(
        &[
            amm_abi::LP_ESCROW_SEED,
            pool_state.as_ref(),
            fee_key_mint.as_ref(),
        ],
        escrow_program_id,
    )
}

pub fn derive_escrow_lp_vault_pda(
    lp_escrow: &Address,
    escrow_program_id: &Address,
) -> (Address, u8) {
    Address::find_program_address(
        &[amm_abi::LP_ESCROW_VAULT_SEED, lp_escrow.as_ref()],
        escrow_program_id,
    )
}

pub fn derive_event_authority_pda(program_id: &Address) -> (Address, u8) {
    Address::find_program_address(&[amm_abi::EVENT_AUTHORITY_SEED], program_id)
}

pub fn derive_support_mint_badge_pda(mint: &Address, program_id: &Address) -> (Address, u8) {
    Address::find_program_address(&[amm_abi::SUPPORT_MINT_SEED, mint.as_ref()], program_id)
}

pub fn derive_verified_hook_registry_pda(
    hook_program: &Address,
    program_id: &Address,
) -> (Address, u8) {
    Address::find_program_address(
        &[amm_abi::VERIFIED_HOOK_SEED, hook_program.as_ref()],
        program_id,
    )
}

pub fn derive_extra_account_metas_pda(mint: &Address, hook_program: &Address) -> (Address, u8) {
    Address::find_program_address(
        &[amm_abi::EXTRA_ACCOUNT_METAS_SEED, mint.as_ref()],
        hook_program,
    )
}

pub fn derive_associated_token_address(
    owner: &Address,
    mint: &Address,
    token_program: &Address,
) -> (Address, u8) {
    Address::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
}
