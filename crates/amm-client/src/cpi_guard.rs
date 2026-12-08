use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::firewall::parse_token_account_extensions;
use crate::memo::TokenAccountStateInput;

pub const SPL_IX_APPROVE_CHECKED: u8 = 13;
pub const SPL_IX_REVOKE: u8 = 5;

pub fn create_approve_checked_instruction(
    token_program: Address,
    source_account: Address,
    mint: Address,
    delegate: Address,
    owner: Address,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(SPL_IX_APPROVE_CHECKED);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: token_program,
        accounts: vec![
            AccountMeta::new(source_account, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(delegate, false),
            AccountMeta::new_readonly(owner, true),
        ],
        data,
    }
}

pub fn create_revoke_instruction(
    token_program: Address,
    source_account: Address,
    owner: Address,
) -> Instruction {
    Instruction {
        program_id: token_program,
        accounts: vec![
            AccountMeta::new(source_account, false),
            AccountMeta::new_readonly(owner, true),
        ],
        data: vec![SPL_IX_REVOKE],
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CpiGuardLeg<'a> {
    pub source_account: Address,
    pub source_account_state: TokenAccountStateInput<'a>,
    pub mint: Address,
    pub decimals: u8,
    pub amount: u64,
    pub owner: Address,
}

pub fn source_requires_cpi_guard_delegate(
    account: TokenAccountStateInput<'_>,
) -> Result<bool, String> {
    Ok(parse_token_account_extensions(account.data, account.owner_program)?.cpi_guard_enabled)
}

/// Wraps an AMM instruction with `ApproveChecked -> AMM CPI -> Revoke` whenever ANY user source
/// Token-2022 ATA has `CpiGuard` enabled (`REQ-FW-005`).
///
/// Whenever at least one leg has `CpiGuard` enabled, `ApproveChecked` and `Revoke` are emitted for
/// ALL `legs` (guarded and unguarded alike) so the single delegate signer can authorize every
/// source transfer inside the AMM CPI. When zero legs are guarded, returns `[build_amm_instruction(None)]`.
pub fn wrap_with_cpi_guard_if_required<F>(
    legs: &[CpiGuardLeg<'_>],
    delegate: Address,
    build_amm_instruction: F,
) -> Result<Vec<Instruction>, String>
where
    F: FnOnce(Option<Address>) -> Result<Instruction, String>,
{
    let mut any_guarded = false;
    for leg in legs {
        if source_requires_cpi_guard_delegate(leg.source_account_state)? {
            any_guarded = true;
        }
    }
    if !any_guarded {
        return Ok(vec![build_amm_instruction(None)?]);
    }

    let mut out = Vec::with_capacity(legs.len() * 2 + 1);
    for leg in legs {
        out.push(create_approve_checked_instruction(
            *leg.source_account_state.owner_program,
            leg.source_account,
            leg.mint,
            delegate,
            leg.owner,
            leg.amount,
            leg.decimals,
        ));
    }
    out.push(build_amm_instruction(Some(delegate))?);
    for leg in legs {
        out.push(create_revoke_instruction(
            *leg.source_account_state.owner_program,
            leg.source_account,
            leg.owner,
        ));
    }
    Ok(out)
}
