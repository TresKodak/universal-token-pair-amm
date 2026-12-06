import {
  AccountRole,
  type AccountMeta,
  type Address,
  type Instruction,
} from "@solana/kit";
import { SPL_MEMO_PROGRAM_ID } from "./address.js";
import { parseTokenAccountExtensions } from "./firewall.js";

export interface TokenAccountStateInput {
  readonly data: Uint8Array;
  readonly ownerProgram: Address | string;
}

/**
 * Returns `true` if the inspected Token-2022 account has `ExtensionType::MemoTransfer`
 * (`ext = 8`) with `require_incoming_transfer_memos == true`.
 */
export function destinationRequiresIncomingMemo(
  account: TokenAccountStateInput,
): boolean {
  return parseTokenAccountExtensions(account.data, account.ownerProgram)
    .requiresIncomingTransferMemos;
}

/**
 * Returns `true` if ANY inspected destination account requires an incoming transfer memo.
 */
export function anyDestinationRequiresMemo(
  destinations: readonly (TokenAccountStateInput | null | undefined)[],
): boolean {
  for (const dest of destinations) {
    if (dest && destinationRequiresIncomingMemo(dest)) {
      return true;
    }
  }
  return false;
}

/**
 * Mandatory `MemoTransfer` contract (`TOKEN_2022_MATRIX.md` §4.4 & Dec 3 `TRE-29` handoff):
 *
 * Never prepend a standalone top-level `spl_memo` instruction or route via an intermediate ATA.
 * Instead, whenever any destination Token-2022 account requires incoming memos, append
 * `SPL_MEMO_PROGRAM_ID` (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) as a trailing
 * read-only, non-signer account (`AccountRole.READONLY`) AFTER fixed + optional referral +
 * optional `TransferHook` accounts.
 */
export function appendMemoProgramIfRequired<TInstruction extends Instruction>(
  instruction: TInstruction,
  destinations: readonly (TokenAccountStateInput | null | undefined)[],
): TInstruction {
  if (!anyDestinationRequiresMemo(destinations)) {
    return instruction;
  }
  const existingAccounts: readonly AccountMeta[] = instruction.accounts ?? [];
  const alreadyPresent = existingAccounts.some(
    (meta) => String(meta.address) === String(SPL_MEMO_PROGRAM_ID),
  );
  if (alreadyPresent) {
    return instruction;
  }
  return Object.freeze({
    ...instruction,
    accounts: [
      ...existingAccounts,
      {
        address: SPL_MEMO_PROGRAM_ID,
        role: AccountRole.READONLY,
      } satisfies AccountMeta,
    ],
  }) as TInstruction;
}
