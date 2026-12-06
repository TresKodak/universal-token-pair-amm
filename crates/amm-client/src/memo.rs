use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::firewall::parse_token_account_extensions;
use crate::pda::SPL_MEMO_PROGRAM_ID;

#[derive(Clone, Copy, Debug)]
pub struct TokenAccountStateInput<'a> {
    pub data: &'a [u8],
    pub owner_program: &'a Address,
}

pub fn destination_requires_incoming_memo(
    account: TokenAccountStateInput<'_>,
) -> Result<bool, String> {
    Ok(
        parse_token_account_extensions(account.data, account.owner_program)?
            .requires_incoming_transfer_memos,
    )
}

pub fn any_destination_requires_memo(
    destinations: &[Option<TokenAccountStateInput<'_>>],
) -> Result<bool, String> {
    for dest in destinations.iter().flatten() {
        if destination_requires_incoming_memo(*dest)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Mandatory `MemoTransfer` resolution (`TOKEN_2022_MATRIX.md` §4.4 & Dec 3 `TRE-29` handoff):
///
/// Never prepend a standalone top-level `spl_memo` instruction or route via an intermediate ATA.
/// Instead, whenever any destination Token-2022 account requires incoming memos (`ext = 8`,
/// `require_incoming_transfer_memos == true`), append `SPL_MEMO_PROGRAM_ID`
/// (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) as a trailing read-only account AFTER fixed +
/// optional referral + optional `TransferHook` accounts.
pub fn append_memo_program_if_required(
    ix: &mut Instruction,
    destinations: &[Option<TokenAccountStateInput<'_>>],
) -> Result<(), String> {
    if !any_destination_requires_memo(destinations)? {
        return Ok(());
    }
    if !ix.accounts.iter().any(|m| m.pubkey == SPL_MEMO_PROGRAM_ID) {
        ix.accounts
            .push(AccountMeta::new_readonly(SPL_MEMO_PROGRAM_ID, false));
    }
    Ok(())
}
