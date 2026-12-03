//! SPL & Token-2022 compatibility firewall (`TOKEN_2022_MATRIX.md`).
//!
//! Exports the Three-Tier Token-2022 admission & vault guard interface:
//! - [`MintInspection`]
//! - [`inspect_mint`]
//! - [`verify_vault_guards`]
//! - [`extract_active_transfer_fee`]

pub mod tlv;
pub mod vault;

pub use tlv::{
    account_requires_incoming_memo, extract_active_transfer_fee, inspect_mint, MintInspection,
};
pub use vault::verify_vault_guards;

#[cfg(test)]
mod tests {
    use super::tlv::{extract_active_transfer_fee_from_bytes, inspect_mint_data};
    use super::vault::verify_vault_data;
    use amm_abi::{token_2022_extension, ProtocolError};
    use amm_math::TransferFeeConfig;
    use std::{vec, vec::Vec};

    fn make_base_t22_mint(
        decimals: u8,
        freeze_auth: Option<[u8; 32]>,
        tlvs: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 166];
        buf[44] = decimals;
        buf[45] = 1; // initialized
        if let Some(fa) = freeze_auth {
            buf[46..50].copy_from_slice(&1u32.to_le_bytes());
            buf[50..82].copy_from_slice(&fa);
        }
        buf[165] = 1; // AccountType::Mint
        for (tag, val) in tlvs {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
            buf.extend_from_slice(val);
        }
        buf
    }

    fn make_t22_vault(
        mint: [u8; 32],
        owner: [u8; 32],
        state: u8,
        tlvs: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 166];
        buf[0..32].copy_from_slice(&mint);
        buf[32..64].copy_from_slice(&owner);
        buf[108] = state;
        buf[165] = 2; // AccountType::Account
        for (tag, val) in tlvs {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
            buf.extend_from_slice(val);
        }
        buf
    }

    #[test]
    fn tlv_parser_enforces_tier1_tier2b_tier3_and_transfer_hook_rules() {
        // Bare SPL Token must be exact 82B.
        let mut spl = vec![0u8; 82];
        spl[44] = 6;
        spl[45] = 1;
        let insp = inspect_mint_data(&spl, false).unwrap();
        assert_eq!(insp.required_vault_space, 165);

        // Truncated or oversized SPL mint fails.
        assert_eq!(
            inspect_mint_data(&spl[..81], false),
            Err(ProtocolError::InvalidAccountDiscriminator)
        );
        let mut oversized_spl = spl.clone();
        oversized_spl.push(0);
        assert_eq!(
            inspect_mint_data(&oversized_spl, false),
            Err(ProtocolError::InvalidAccountDiscriminator)
        );

        // Token-2022 >82B without valid AccountType::Mint (166B) fails 6049.
        let bad_t22 = vec![0u8; 100];
        let mut bad_t22_init = bad_t22;
        bad_t22_init[45] = 1;
        assert_eq!(
            inspect_mint_data(&bad_t22_init, true),
            Err(ProtocolError::UnsupportedMintExtension)
        );

        // Revoked TransferHook still adds +5B TransferHookAccount to vault space.
        let revoked_hook = make_base_t22_mint(
            6,
            None,
            &[(token_2022_extension::TRANSFER_HOOK, &[0u8; 64])],
        );
        let hook_insp = inspect_mint_data(&revoked_hook, true).unwrap();
        assert_eq!(hook_insp.required_vault_space, 175);
        assert_eq!(hook_insp.required_badge_mask, 0);

        // Reactivatable or active TransferHook rejects 6043.
        let mut reactivatable = [0u8; 64];
        reactivatable[0] = 1;
        let react_mint = make_base_t22_mint(
            6,
            None,
            &[(token_2022_extension::TRANSFER_HOOK, &reactivatable)],
        );
        assert_eq!(
            inspect_mint_data(&react_mint, true),
            Err(ProtocolError::UnapprovedTransferHook)
        );

        // PausableConfig reads paused byte at offset 32 (not 0).
        let mut pausable_unpaused = [0u8; 33];
        pausable_unpaused[0..32].copy_from_slice(&[9u8; 32]); // non-zero authority
        pausable_unpaused[32] = 0; // unpaused
        let pausable_ok = make_base_t22_mint(
            6,
            None,
            &[(token_2022_extension::PAUSABLE, &pausable_unpaused)],
        );
        let p_insp = inspect_mint_data(&pausable_ok, true).unwrap();
        assert_eq!(p_insp.required_vault_space, 174);

        let mut pausable_paused = pausable_unpaused;
        pausable_paused[32] = 1;
        let pausable_err = make_base_t22_mint(
            6,
            None,
            &[(token_2022_extension::PAUSABLE, &pausable_paused)],
        );
        assert_eq!(
            inspect_mint_data(&pausable_err, true),
            Err(ProtocolError::MintCurrentlyPaused)
        );

        // Conflicting InterestBearingConfig + ScaledUiAmount -> 6048.
        let conflict = make_base_t22_mint(
            6,
            None,
            &[
                (token_2022_extension::INTEREST_BEARING_CONFIG, &[0u8; 52]),
                (token_2022_extension::SCALED_UI_AMOUNT, &[0u8; 56]),
            ],
        );
        assert_eq!(
            inspect_mint_data(&conflict, true),
            Err(ProtocolError::ConflictingUiMultiplierExtensions)
        );

        // Unknown TLV -> 6049.
        let unknown = make_base_t22_mint(6, None, &[(999, &[1, 2, 3, 4])]);
        assert_eq!(
            inspect_mint_data(&unknown, true),
            Err(ProtocolError::UnsupportedMintExtension)
        );
    }

    #[test]
    fn vault_guards_enforce_immutable_owner_and_disabled_cpi_guard() {
        let mint = [1u8; 32];
        let auth = [2u8; 32];

        let ok_vault = make_t22_vault(
            mint,
            auth,
            1,
            &[(token_2022_extension::IMMUTABLE_OWNER, &[])],
        );
        assert!(verify_vault_data(&ok_vault, &mint, &auth, true).is_ok());

        let cpi_off = make_t22_vault(
            mint,
            auth,
            1,
            &[
                (token_2022_extension::IMMUTABLE_OWNER, &[]),
                (token_2022_extension::CPI_GUARD, &[0]),
            ],
        );
        assert!(verify_vault_data(&cpi_off, &mint, &auth, true).is_ok());

        let cpi_on = make_t22_vault(
            mint,
            auth,
            1,
            &[
                (token_2022_extension::IMMUTABLE_OWNER, &[]),
                (token_2022_extension::CPI_GUARD, &[1]),
            ],
        );
        assert_eq!(
            verify_vault_data(&cpi_on, &mint, &auth, true),
            Err(ProtocolError::UnsupportedMintExtension)
        );

        let no_imm = make_t22_vault(
            mint,
            auth,
            1,
            &[(token_2022_extension::TRANSFER_FEE_AMOUNT, &[0u8; 8])],
        );
        assert_eq!(
            verify_vault_data(&no_imm, &mint, &auth, true),
            Err(ProtocolError::VaultImmutableOwnerMissing)
        );

        let frozen = make_t22_vault(
            mint,
            auth,
            2,
            &[(token_2022_extension::IMMUTABLE_OWNER, &[])],
        );
        assert_eq!(
            verify_vault_data(&frozen, &mint, &auth, true),
            Err(ProtocolError::VaultFrozenOrUnthawed)
        );
    }

    #[test]
    fn extract_active_transfer_fee_handles_epoch_transition() {
        let mut cfg = [0u8; 108];
        // older: epoch 0, max_fee 1000, bps 100
        cfg[72..80].copy_from_slice(&0u64.to_le_bytes());
        cfg[80..88].copy_from_slice(&1_000u64.to_le_bytes());
        cfg[88..90].copy_from_slice(&100u16.to_le_bytes());
        // newer: epoch 5, max_fee 5000, bps 250
        cfg[90..98].copy_from_slice(&5u64.to_le_bytes());
        cfg[98..106].copy_from_slice(&5_000u64.to_le_bytes());
        cfg[106..108].copy_from_slice(&250u16.to_le_bytes());

        let mint = make_base_t22_mint(
            6,
            None,
            &[(token_2022_extension::TRANSFER_FEE_CONFIG, &cfg)],
        );
        assert_eq!(
            extract_active_transfer_fee_from_bytes(&mint, 4).unwrap(),
            TransferFeeConfig::new(100, 1_000).unwrap()
        );
        assert_eq!(
            extract_active_transfer_fee_from_bytes(&mint, 5).unwrap(),
            TransferFeeConfig::new(250, 5_000).unwrap()
        );
    }
}
