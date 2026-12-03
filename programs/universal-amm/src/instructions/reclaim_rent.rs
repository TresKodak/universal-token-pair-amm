//! `0x0A` `CollectExcessLamports` across all 3 Solana account shapes (`SPEC.md` §§5.11 & 6, `AR-M1-007`).

use amm_abi::{
    instructions::ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS,
    seeds::{
        SPL_IX_SYNC_NATIVE, SPL_IX_UNWRAP_LAMPORTS, SPL_IX_WITHDRAW_EXCESS_LAMPORTS,
        SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID,
    },
    AmmConfig, CollectExcessLamportsIx, ExcessLamportsAccountShape, ExcessLamportsSweptEvent,
    PoolState, PoolStatus, ProtocolError, NATIVE_MINT_ID, POOL_AUTHORITY_SEED, ZERO_PUBKEY,
};
use pinocchio::{
    account_info::AccountInfo,
    cpi::{invoke, invoke_signed},
    instruction::{AccountMeta, Instruction, Seed, Signer},
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    ProgramResult,
};

use crate::{
    cpi::{token_close_account, token_transfer_checked},
    error::AmmResult,
    events::{emit_cpi_wire, verify_event_accounts},
    state::{
        pool_effective_reserves, read_token_account_fields, read_token_amount, read_u64_le,
        verify_pool_authority,
    },
};

/// Canonical Token-2022 Wrapped SOL (`wSOL`) native mint (`9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP`).
pub const NATIVE_MINT_2022_ID: Pubkey = [
    0x83, 0x0d, 0xfc, 0x9f, 0xde, 0x5f, 0xe6, 0xb8, 0xaa, 0x7c, 0x04, 0xa4, 0x76, 0xe9, 0x1e, 0x8a,
    0xc6, 0xbb, 0x26, 0x4a, 0xad, 0x90, 0xfa, 0x19, 0xc9, 0xdf, 0x49, 0xd8, 0x5c, 0x3e, 0x5b, 0x5e,
];

/// Resolves the canonical wrapped-SOL native mint for `token_program` (`SPEC.md` §6).
#[inline]
pub fn expected_native_mint(token_program: &Pubkey) -> AmmResult<Pubkey> {
    if token_program == &SPL_TOKEN_PROGRAM_ID {
        Ok(NATIVE_MINT_ID)
    } else if token_program == &SPL_TOKEN_2022_PROGRAM_ID {
        Ok(NATIVE_MINT_2022_ID)
    } else {
        Err(ProtocolError::InvalidTokenProgram.into())
    }
}

/// `0x0A` `CollectExcessLamports` (`SPEC.md` §§5.11 & 6).
#[inline(never)]
pub fn process(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    collect_excess_lamports_inner(accounts, data).map_err(Into::into)
}

fn collect_excess_lamports_inner(accounts: &[AccountInfo], data: &[u8]) -> AmmResult {
    if accounts.len() < ACCOUNTS_LEN_COLLECT_EXCESS_LAMPORTS {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }
    let ix = CollectExcessLamportsIx::decode(data)?;
    let shape = ExcessLamportsAccountShape::from_u8(ix.account_shape)
        .ok_or(ProtocolError::InvalidInstructionDiscriminant)?;

    let ops_authority = &accounts[0];
    let amm_config = &accounts[1];
    let recipient = &accounts[2];
    let pool_state = &accounts[3];
    let pool_authority = &accounts[4];
    let target_account = &accounts[5];
    let token_program = &accounts[6];
    let event_authority = &accounts[7];
    let universal_amm_program = &accounts[8];

    if !ops_authority.is_signer() {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }
    verify_event_accounts(event_authority, universal_amm_program)?;

    if !recipient.is_writable() || !target_account.is_writable() {
        return Err(ProgramError::InvalidArgument.into());
    }
    if target_account.key() == recipient.key() {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }

    if !amm_config.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let (cfg_ops_authority, cfg_fund_recipient, legacy_spl_ptoken_enabled) = {
        let cfg_data = amm_config.try_borrow_data()?;
        let cfg = AmmConfig::from_bytes(&cfg_data)?;
        (
            cfg.ops_authority,
            cfg.fund_fee_recipient,
            cfg.has_legacy_spl_ptoken_withdraw_excess(),
        )
    };

    if ops_authority.key() != &cfg_ops_authority || recipient.key() != &cfg_fund_recipient {
        return Err(ProtocolError::UnauthorizedAuthority.into());
    }

    match shape {
        ExcessLamportsAccountShape::ProgramState => process_shape_0(
            amm_config,
            recipient,
            pool_state,
            target_account,
            event_authority,
        ),
        ExcessLamportsAccountShape::TokenVaultWithdrawExcess => process_shape_1(
            amm_config,
            recipient,
            pool_state,
            pool_authority,
            target_account,
            token_program,
            event_authority,
            legacy_spl_ptoken_enabled,
        ),
        ExcessLamportsAccountShape::WsolSyncUnwrap => process_shape_2(
            accounts,
            amm_config,
            recipient,
            pool_state,
            pool_authority,
            target_account,
            token_program,
            event_authority,
        ),
    }
}

/// Shape `0`: Direct sweep on program-owned `PoolState` (`512` / `1,152` B) or `AmmConfig` (`256` B).
fn process_shape_0(
    amm_config: &AccountInfo,
    recipient: &AccountInfo,
    pool_state: &AccountInfo,
    target_account: &AccountInfo,
    event_authority: &AccountInfo,
) -> AmmResult {
    if !target_account.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }

    let event_pool_state = {
        let target_data = target_account.try_borrow_data()?;
        if target_data.len() == AmmConfig::LEN {
            let _ = AmmConfig::from_bytes(&target_data)?;
            if target_account.key() != amm_config.key() {
                return Err(ProtocolError::InvalidPdaDerivation.into());
            }
            ZERO_PUBKEY
        } else {
            let pool = PoolState::from_bytes(&target_data)?;
            if pool.reentrancy_lock != 0 {
                return Err(ProtocolError::ReentrancyDetected.into());
            }
            if &pool.amm_config != amm_config.key() || target_account.key() != pool_state.key() {
                return Err(ProtocolError::InvalidPdaDerivation.into());
            }
            PoolStatus::from_raw(pool.status)?.check_collect_excess_lamports()?;
            *target_account.key()
        }
    };

    let min_rent = Rent::get()?.minimum_balance(target_account.data_len());
    let current_lamports = target_account.lamports();
    let excess = current_lamports
        .checked_sub(min_rent)
        .ok_or(ProtocolError::PostSweepRentInvariantFailed)?;

    if excess == 0 {
        return Ok(());
    }

    {
        let mut target_lamports = target_account.try_borrow_mut_lamports()?;
        *target_lamports = current_lamports
            .checked_sub(excess)
            .ok_or(ProtocolError::PostSweepRentInvariantFailed)?;
    }
    {
        let mut recipient_lamports = recipient.try_borrow_mut_lamports()?;
        *recipient_lamports = recipient_lamports
            .checked_add(excess)
            .ok_or(ProtocolError::MathOverflow)?;
    }

    if target_account.lamports() != min_rent {
        return Err(ProtocolError::PostSweepRentInvariantFailed.into());
    }

    let clock = Clock::get()?;
    let ev = ExcessLamportsSweptEvent {
        target_account: *target_account.key(),
        pool_state: event_pool_state,
        recipient: *recipient.key(),
        lamports_swept: excess,
        post_rent_minimum: min_rent,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        account_shape: ExcessLamportsAccountShape::ProgramState as u8,
        reserved: [0; 7],
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())
}

/// Shape `1`: Non-native SPL / Token-2022 vault sweep via `WithdrawExcessLamports` (`38`).
#[allow(clippy::too_many_arguments)]
fn process_shape_1(
    amm_config: &AccountInfo,
    recipient: &AccountInfo,
    pool_state: &AccountInfo,
    pool_authority: &AccountInfo,
    target_account: &AccountInfo,
    token_program: &AccountInfo,
    event_authority: &AccountInfo,
    legacy_spl_ptoken_enabled: bool,
) -> AmmResult {
    let expected_native = expected_native_mint(token_program.key())?;
    let (vault_side, authority_bump, pre_vault_tracked, _, _) = validate_pool_and_vault_binding(
        amm_config,
        pool_state,
        pool_authority,
        target_account,
        token_program,
    )?;

    let (vault_mint, _vault_owner, pre_token_amount) =
        read_token_account_fields(target_account, token_program.key())?;
    if vault_mint == expected_native {
        return Err(ProtocolError::NativeVaultRequiresSyncUnwrap.into());
    }
    if token_program.key() == &SPL_TOKEN_PROGRAM_ID && !legacy_spl_ptoken_enabled {
        return Ok(());
    }

    let pre_lamports = target_account.lamports();
    let bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    token_withdraw_excess_lamports(
        token_program,
        target_account,
        recipient,
        pool_authority,
        &[auth_signer],
    )?;

    let post_token_amount = read_token_amount(target_account)?;
    if post_token_amount != pre_token_amount {
        return Err(ProtocolError::VaultSolvencyViolation.into());
    }

    let min_rent = Rent::get()?.minimum_balance(target_account.data_len());
    let post_lamports = target_account.lamports();
    if post_lamports < min_rent {
        return Err(ProtocolError::PostSweepRentInvariantFailed.into());
    }

    {
        let pool_data = pool_state.try_borrow_data()?;
        let pool = PoolState::from_bytes(&pool_data)?;
        let post_vault_tracked = if vault_side == 0 {
            pool.vault_0_amount
        } else {
            pool.vault_1_amount
        };
        if post_vault_tracked != pre_vault_tracked {
            return Err(ProtocolError::InvariantViolation.into());
        }
    }

    let swept = pre_lamports
        .checked_sub(post_lamports)
        .ok_or(ProtocolError::PostSweepRentInvariantFailed)?;

    let clock = Clock::get()?;
    let ev = ExcessLamportsSweptEvent {
        target_account: *target_account.key(),
        pool_state: *pool_state.key(),
        recipient: *recipient.key(),
        lamports_swept: swept,
        post_rent_minimum: min_rent,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        account_shape: ExcessLamportsAccountShape::TokenVaultWithdrawExcess as u8,
        reserved: [0; 7],
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())
}

/// Shape `2`: Native `wSOL` vault sweep (`SyncNative` `17` + `UnwrapLamports` `45` or 11-account scratch fallback).
#[allow(clippy::too_many_arguments)]
fn process_shape_2(
    accounts: &[AccountInfo],
    amm_config: &AccountInfo,
    recipient: &AccountInfo,
    pool_state: &AccountInfo,
    pool_authority: &AccountInfo,
    target_account: &AccountInfo,
    token_program: &AccountInfo,
    event_authority: &AccountInfo,
) -> AmmResult {
    if accounts.len() == 10 {
        return Err(ProtocolError::InvalidInstructionDiscriminant.into());
    }

    let expected_native = expected_native_mint(token_program.key())?;
    let (vault_side, authority_bump, tracked_obligations, pre_reserve_0, pre_reserve_1) =
        validate_pool_and_vault_binding(
            amm_config,
            pool_state,
            pool_authority,
            target_account,
            token_program,
        )?;

    let (vault_mint, _vault_owner, pre_token_amount) =
        read_token_account_fields(target_account, token_program.key())?;
    if vault_mint != expected_native {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    if read_is_native(target_account)?.is_none() {
        return Err(ProtocolError::InvalidAccountDiscriminator.into());
    }
    if pre_token_amount < tracked_obligations {
        return Err(ProtocolError::VaultSolvencyViolation.into());
    }

    // Step 1: Invoke `SyncNative` (disc 17) on `target_account`.
    token_sync_native(token_program, target_account)?;

    // Step 2: Measure exact reclaimable `excess_delta`.
    let synced_token_amount = read_token_amount(target_account)?;
    let excess_delta = synced_token_amount
        .checked_sub(pre_token_amount)
        .ok_or(ProtocolError::VaultSolvencyViolation)?;
    let post_unwrap_expected = synced_token_amount
        .checked_sub(excess_delta)
        .ok_or(ProtocolError::VaultSolvencyViolation)?;
    if post_unwrap_expected < tracked_obligations {
        return Err(ProtocolError::VaultSolvencyViolation.into());
    }
    if excess_delta == 0 {
        return Ok(());
    }

    let bump_seed = [authority_bump];
    let auth_seeds = [
        Seed::from(POOL_AUTHORITY_SEED),
        Seed::from(pool_state.key()),
        Seed::from(&bump_seed),
    ];
    let auth_signer = Signer::from(&auth_seeds);

    // Step 3: Dual version-gated unwrap path (Path 2B scratch-wSOL fallback vs Path 2A UnwrapLamports 45).
    if accounts.len() >= 11 {
        let scratch_wsol = &accounts[9];
        let native_mint = &accounts[10];

        if !scratch_wsol.is_writable() {
            return Err(ProgramError::InvalidArgument.into());
        }
        if scratch_wsol.key() == target_account.key() || scratch_wsol.key() == recipient.key() {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        if native_mint.key() != &expected_native {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        let (scratch_mint, scratch_owner, scratch_amount) =
            read_token_account_fields(scratch_wsol, token_program.key())?;
        if scratch_mint != expected_native || &scratch_owner != pool_authority.key() {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        }
        if scratch_amount != 0 || read_is_native(scratch_wsol)?.is_none() {
            return Err(ProtocolError::InvalidAccountDiscriminator.into());
        }

        token_transfer_checked(
            token_program,
            target_account,
            native_mint,
            scratch_wsol,
            pool_authority,
            excess_delta,
            9,
            core::slice::from_ref(&auth_signer),
            &[],
        )?;
        token_close_account(
            token_program,
            scratch_wsol,
            recipient,
            pool_authority,
            &[auth_signer],
        )?;
    } else {
        token_unwrap_lamports(
            token_program,
            target_account,
            recipient,
            pool_authority,
            excess_delta,
            &[auth_signer],
        )?;
    }

    // Step 4: Enforce all 4 hard post-unwrap invariant assertions (`SPEC.md` §6 Step 4).
    let post_token_amount = read_token_amount(target_account)?;
    if post_token_amount != pre_token_amount {
        return Err(ProtocolError::PostSweepRentInvariantFailed.into());
    }

    let post_vault_tracked = {
        let pool_data = pool_state.try_borrow_data()?;
        let pool = PoolState::from_bytes(&pool_data)?;
        let (post_r0, post_r1) = pool_effective_reserves(pool)?;
        if post_r0 != pre_reserve_0 || post_r1 != pre_reserve_1 {
            return Err(ProtocolError::InvariantViolation.into());
        }
        if vault_side == 0 {
            pool.vault_0_amount
        } else {
            pool.vault_1_amount
        }
    };

    if post_token_amount < post_vault_tracked {
        return Err(ProtocolError::VaultSolvencyViolation.into());
    }

    let post_is_native =
        read_is_native(target_account)?.ok_or(ProtocolError::PostSweepRentInvariantFailed)?;
    let min_rent = Rent::get()?.minimum_balance(target_account.data_len());
    let required_lamports = post_is_native
        .max(min_rent)
        .checked_add(post_vault_tracked)
        .ok_or(ProtocolError::MathOverflow)?;
    if target_account.lamports() < required_lamports {
        return Err(ProtocolError::PostSweepRentInvariantFailed.into());
    }

    let clock = Clock::get()?;
    let ev = ExcessLamportsSweptEvent {
        target_account: *target_account.key(),
        pool_state: *pool_state.key(),
        recipient: *recipient.key(),
        lamports_swept: excess_delta,
        post_rent_minimum: min_rent,
        timestamp: clock.unix_timestamp,
        slot: clock.slot,
        account_shape: ExcessLamportsAccountShape::WsolSyncUnwrap as u8,
        reserved: [0; 7],
    };
    emit_cpi_wire(event_authority, &ev.encode_wire())
}

/// Validates `pool_state`, `pool_authority`, `token_program`, and returns
/// `(vault_side, authority_bump, tracked_vault_amount, reserve_0, reserve_1)`.
fn validate_pool_and_vault_binding(
    amm_config: &AccountInfo,
    pool_state: &AccountInfo,
    pool_authority: &AccountInfo,
    target_account: &AccountInfo,
    token_program: &AccountInfo,
) -> AmmResult<(u8, u8, u64, u64, u64)> {
    if !pool_state.is_owned_by(&crate::ID) {
        return Err(ProtocolError::InvalidAccountOwner.into());
    }
    let pool_data = pool_state.try_borrow_data()?;
    let pool = PoolState::from_bytes(&pool_data)?;
    if pool.reentrancy_lock != 0 {
        return Err(ProtocolError::ReentrancyDetected.into());
    }
    PoolStatus::from_raw(pool.status)?.check_collect_excess_lamports()?;
    if &pool.amm_config != amm_config.key() {
        return Err(ProtocolError::InvalidPdaDerivation.into());
    }
    verify_pool_authority(pool_authority, pool_state.key(), pool.authority_bump)?;

    let (vault_side, expected_program, tracked_amount) =
        if target_account.key() == &pool.token_0_vault {
            (0u8, pool.token_0_program, pool.vault_0_amount)
        } else if target_account.key() == &pool.token_1_vault {
            (1u8, pool.token_1_program, pool.vault_1_amount)
        } else {
            return Err(ProtocolError::InvalidPdaDerivation.into());
        };

    if token_program.key() != &expected_program {
        return Err(ProtocolError::InvalidTokenProgram.into());
    }

    let (r0, r1) = pool_effective_reserves(pool)?;
    Ok((vault_side, pool.authority_bump, tracked_amount, r0, r1))
}

/// Reads `is_native: COption<u64>` (`bytes 109..121`) from an SPL Token / Token-2022 account.
#[inline]
fn read_is_native(account: &AccountInfo) -> AmmResult<Option<u64>> {
    let data = account.try_borrow_data()?;
    if data.len() < 121 {
        return Err(ProtocolError::InvalidAccountDiscriminator.into());
    }
    let tag_bytes = [data[109], data[110], data[111], data[112]];
    match u32::from_le_bytes(tag_bytes) {
        0 => Ok(None),
        1 => Ok(Some(read_u64_le(&data[113..121]))),
        _ => Err(ProtocolError::InvalidAccountDiscriminator.into()),
    }
}

/// Invokes SPL Token / Token-2022 `SyncNative` (discriminant `17`).
#[inline(never)]
fn token_sync_native(token_program: &AccountInfo, native_account: &AccountInfo) -> AmmResult {
    let data = [SPL_IX_SYNC_NATIVE];
    let metas = [AccountMeta::writable(native_account.key())];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke(&ix, &[native_account])?;
    Ok(())
}

/// Invokes `WithdrawExcessLamports` (discriminant `38`) signed by `pool_authority`.
#[inline(never)]
fn token_withdraw_excess_lamports(
    token_program: &AccountInfo,
    source: &AccountInfo,
    destination: &AccountInfo,
    authority: &AccountInfo,
    signers: &[Signer],
) -> AmmResult {
    let data = [SPL_IX_WITHDRAW_EXCESS_LAMPORTS];
    let metas = [
        AccountMeta::writable(source.key()),
        AccountMeta::writable(destination.key()),
        AccountMeta::readonly_signer(authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[source, destination, authority], signers)?;
    Ok(())
}

/// Invokes `UnwrapLamports` (discriminant `45`) signed by `pool_authority`.
#[inline(never)]
fn token_unwrap_lamports(
    token_program: &AccountInfo,
    source: &AccountInfo,
    destination: &AccountInfo,
    authority: &AccountInfo,
    amount: u64,
    signers: &[Signer],
) -> AmmResult {
    let mut data = [0u8; 10];
    data[0] = SPL_IX_UNWRAP_LAMPORTS;
    data[1] = 1; // COption::Some
    data[2..10].copy_from_slice(&amount.to_le_bytes());
    let metas = [
        AccountMeta::writable(source.key()),
        AccountMeta::writable(destination.key()),
        AccountMeta::readonly_signer(authority.key()),
    ];
    let ix = Instruction {
        program_id: token_program.key(),
        accounts: &metas,
        data: &data,
    };
    invoke_signed(&ix, &[source, destination, authority], signers)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE58_ALPHABET: &[u8; 58] =
        b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    fn decode_base58_32(input: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for &b in input.as_bytes() {
            let digit = BASE58_ALPHABET
                .iter()
                .position(|&c| c == b)
                .expect("valid base58 char") as u32;
            let mut carry = digit;
            for slot in out.iter_mut().rev() {
                let acc = (*slot as u32) * 58 + carry;
                *slot = (acc & 0xff) as u8;
                carry = acc >> 8;
            }
            assert_eq!(carry, 0, "base58 overflow");
        }
        out
    }

    #[test]
    fn native_mint_2022_id_matches_base58_exact() {
        let decoded = decode_base58_32("9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP");
        assert_eq!(NATIVE_MINT_2022_ID, decoded);
        assert_eq!(
            expected_native_mint(&SPL_TOKEN_PROGRAM_ID).unwrap(),
            NATIVE_MINT_ID
        );
        assert_eq!(
            expected_native_mint(&SPL_TOKEN_2022_PROGRAM_ID).unwrap(),
            NATIVE_MINT_2022_ID
        );
        assert_eq!(
            expected_native_mint(&ZERO_PUBKEY),
            Err(ProtocolError::InvalidTokenProgram.into())
        );
    }

    #[test]
    fn collect_excess_lamports_requires_9_accounts() {
        let data = CollectExcessLamportsIx::new(0).encode();
        assert_eq!(
            process(&[], &data),
            Err(ProgramError::Custom(
                ProtocolError::InvalidInstructionDiscriminant.code()
            ))
        );
    }
}
