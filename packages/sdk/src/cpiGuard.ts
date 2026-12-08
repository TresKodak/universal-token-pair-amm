import {
  AccountRole,
  type Address,
  type Instruction,
  type TransactionSigner,
} from "@solana/kit";
import { parseTokenAccountExtensions } from "./firewall.js";
import type { TokenAccountStateInput } from "./memo.js";

/** SPL Token / Token-2022 `ApproveChecked` instruction discriminant (`13`). */
export const SPL_IX_APPROVE_CHECKED = 13;
/** SPL Token / Token-2022 `Revoke` instruction discriminant (`5`). */
export const SPL_IX_REVOKE = 5;

export interface ApproveCheckedParams {
  readonly tokenProgram: Address;
  readonly sourceAccount: Address;
  readonly mint: Address;
  readonly delegate: Address;
  readonly owner: TransactionSigner | Address;
  readonly amount: bigint;
  readonly decimals: number;
}

export interface RevokeParams {
  readonly tokenProgram: Address;
  readonly sourceAccount: Address;
  readonly owner: TransactionSigner | Address;
}

function isSignerObject(
  input: TransactionSigner | Address,
): input is TransactionSigner {
  return typeof input === "object" && input !== null && "address" in input;
}

function resolveSignerMeta(input: TransactionSigner | Address) {
  if (isSignerObject(input)) {
    return {
      address: input.address,
      role: AccountRole.READONLY_SIGNER,
      signer: input,
    };
  }
  return {
    address: input,
    role: AccountRole.READONLY_SIGNER,
  };
}

/**
 * Builds an SPL Token / Token-2022 `ApproveChecked` instruction (`disc = 13`, 10 bytes LE).
 */
export function createApproveCheckedInstruction(
  params: ApproveCheckedParams,
): Instruction {
  const data = new Uint8Array(10);
  data[0] = SPL_IX_APPROVE_CHECKED;
  new DataView(data.buffer).setBigUint64(1, params.amount, true);
  data[9] = params.decimals & 0xff;

  return Object.freeze({
    programAddress: params.tokenProgram,
    accounts: [
      { address: params.sourceAccount, role: AccountRole.WRITABLE },
      { address: params.mint, role: AccountRole.READONLY },
      { address: params.delegate, role: AccountRole.READONLY },
      resolveSignerMeta(params.owner),
    ],
    data,
  });
}

/**
 * Builds an SPL Token / Token-2022 `Revoke` instruction (`disc = 5`, 1 byte).
 */
export function createRevokeInstruction(params: RevokeParams): Instruction {
  return Object.freeze({
    programAddress: params.tokenProgram,
    accounts: [
      { address: params.sourceAccount, role: AccountRole.WRITABLE },
      resolveSignerMeta(params.owner),
    ],
    data: new Uint8Array([SPL_IX_REVOKE]),
  });
}

export interface CpiGuardLeg {
  readonly sourceAccount: Address;
  readonly sourceAccountState: TokenAccountStateInput;
  readonly mint: Address;
  readonly decimals: number;
  readonly amount: bigint;
  readonly owner: TransactionSigner | Address;
}

/**
 * Returns `true` if the inspected Token-2022 account has `ExtensionType::CpiGuard`
 * (`ext = 11`, `lock_cpi == true`).
 */
export function sourceRequiresCpiGuardDelegate(
  account: TokenAccountStateInput,
): boolean {
  return parseTokenAccountExtensions(account.data, account.ownerProgram)
    .cpiGuardEnabled;
}

/**
 * Wraps an AMM instruction with `ApproveChecked -> AMM CPI -> Revoke` whenever any
 * user source Token-2022 ATA has `CpiGuard` enabled (`REQ-FW-005`).
 *
 * When `CpiGuard` is disabled on all source accounts, returns `[buildAmmInstruction(null)]`
 * directly with zero extra instructions.
 */
export function wrapWithCpiGuardIfRequired<TInstruction extends Instruction>(
  legs: readonly CpiGuardLeg[],
  delegate: TransactionSigner | Address,
  buildAmmInstruction: (
    delegateAuthority: TransactionSigner | Address | null,
  ) => TInstruction,
): readonly Instruction[] {
  let anyGuarded = false;
  for (const leg of legs) {
    if (sourceRequiresCpiGuardDelegate(leg.sourceAccountState)) {
      anyGuarded = true;
    }
  }
  if (!anyGuarded) {
    return [buildAmmInstruction(null)];
  }

  const delegateAddress = isSignerObject(delegate)
    ? delegate.address
    : delegate;

  const approvals = legs.map((leg) =>
    createApproveCheckedInstruction({
      tokenProgram: leg.sourceAccountState.ownerProgram as Address,
      sourceAccount: leg.sourceAccount,
      mint: leg.mint,
      delegate: delegateAddress,
      owner: leg.owner,
      amount: leg.amount,
      decimals: leg.decimals,
    }),
  );

  const ammIx = buildAmmInstruction(delegate);

  const revokes = legs.map((leg) =>
    createRevokeInstruction({
      tokenProgram: leg.sourceAccountState.ownerProgram as Address,
      sourceAccount: leg.sourceAccount,
      owner: leg.owner,
    }),
  );

  return [...approvals, ammIx, ...revokes];
}
