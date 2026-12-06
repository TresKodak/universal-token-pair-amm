import {
  appendTransactionMessageInstructions,
  createTransactionMessage,
  getTransactionMessageSize,
  getTransactionMessageSizeLimit,
  pipe,
  setTransactionMessageComputeUnitLimit,
  setTransactionMessageComputeUnitPrice,
  setTransactionMessageFeePayer,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  setTransactionMessageLoadedAccountsDataSizeLimit,
  setTransactionMessagePriorityFeeLamports,
  type Address,
  type Blockhash,
  type Instruction,
  type TransactionSigner,
} from "@solana/kit";
import { COMPUTE_BUDGET_PROGRAM_ID } from "./address.js";

/** Solana v0 legacy/ALT-free MTU ceiling (bytes). */
export const SOLANA_TX_V0_MAX_BYTES = 1_232;
/** Solana Transaction v1 payload ceiling (`SPEC.md` §1.3, `REQ-ECO-010`). */
export const SOLANA_TX_V1_MAX_BYTES = 4_096;
/** Solana v0 base account key cap (without ALTs). */
export const SOLANA_TX_V0_MAX_ACCOUNTS = 64;
/** Solana Transaction v1 / SIMD-0596 account cap (`SPEC.md` §1.3). */
export const SOLANA_TX_V1_MAX_ACCOUNTS = 96;
/** Default runtime account storage overhead per account in bytes. */
export const SOLANA_ACCOUNT_OVERHEAD_BYTES = 128;

export type TransactionVersionTarget = 0 | 1;

export interface BlockhashLifetimeInput {
  readonly blockhash: Blockhash;
  readonly lastValidBlockHeight: bigint;
}

export interface LoadedAccountFootprint {
  readonly address: Address | string;
  readonly dataBytes: number;
}

/**
 * Computes `ceil(simulatedCu * 1.10)` with a minimum floor of `1` CU (`SPEC.md` §1.3).
 */
export function computeCuLimitWithBuffer(simulatedCu: number): number {
  if (!Number.isFinite(simulatedCu) || simulatedCu <= 0) {
    throw new Error(`simulatedCu must be positive, got ${simulatedCu}`);
  }
  // Compute ceil(simulatedCu * 1.10) with integer math to avoid IEEE-754 1.1 drift (e.g. 100_000 * 1.1 = 110_000.00000000001).
  const buffered = Number((BigInt(Math.ceil(simulatedCu)) * 110n + 99n) / 100n);
  return Math.min(1_400_000, Math.max(1, buffered));
}

/**
 * Estimates exact loaded accounts byte size to pass to `SetLoadedAccountsDataSizeLimit`,
 * eliminating Solana's default 64 MiB (`16,000` CU phantom) loaded-data penalty.
 */
export function estimateLoadedAccountsDataSizeLimit(
  accounts: readonly LoadedAccountFootprint[],
  extraBytes = 0,
): number {
  const seen = new Map<string, number>();
  for (const acc of accounts) {
    const key = String(acc.address);
    const size = Math.max(0, Math.trunc(acc.dataBytes));
    const prev = seen.get(key) ?? 0;
    if (size > prev) {
      seen.set(key, size);
    }
  }
  let total = Math.max(0, Math.trunc(extraBytes));
  for (const size of seen.values()) {
    total += size + SOLANA_ACCOUNT_OVERHEAD_BYTES;
  }
  return Math.max(1_024, Math.min(64 * 1024 * 1024, total));
}

/**
 * Builds a raw `ComputeBudgetInstruction::SetComputeUnitLimit` (`disc = 2`).
 */
export function createSetComputeUnitLimitInstruction(
  units: number,
): Instruction {
  const data = new Uint8Array(5);
  data[0] = 2;
  new DataView(data.buffer).setUint32(1, units >>> 0, true);
  return Object.freeze({
    programAddress: COMPUTE_BUDGET_PROGRAM_ID,
    accounts: [],
    data,
  });
}

/**
 * Builds a raw `ComputeBudgetInstruction::SetComputeUnitPrice` (`disc = 3`).
 */
export function createSetComputeUnitPriceInstruction(
  microLamports: bigint,
): Instruction {
  const data = new Uint8Array(9);
  data[0] = 3;
  new DataView(data.buffer).setBigUint64(1, microLamports, true);
  return Object.freeze({
    programAddress: COMPUTE_BUDGET_PROGRAM_ID,
    accounts: [],
    data,
  });
}

/**
 * Builds a raw `ComputeBudgetInstruction::SetLoadedAccountsDataSizeLimit` (`disc = 4`).
 */
export function createSetLoadedAccountsDataSizeLimitInstruction(
  loadedBytes: number,
): Instruction {
  const data = new Uint8Array(5);
  data[0] = 4;
  new DataView(data.buffer).setUint32(1, loadedBytes >>> 0, true);
  return Object.freeze({
    programAddress: COMPUTE_BUDGET_PROGRAM_ID,
    accounts: [],
    data,
  });
}

/**
 * Counts unique account keys referenced across instructions (including program addresses and fee payer).
 */
export function countUniqueTransactionAccounts(
  feePayer: Address,
  instructions: readonly Instruction[],
): number {
  const keys = new Set<string>([String(feePayer)]);
  for (const ix of instructions) {
    keys.add(String(ix.programAddress));
    for (const acc of ix.accounts ?? []) {
      keys.add(String(acc.address));
    }
  }
  return keys.size;
}

export interface BuildComputeTransactionOptions {
  readonly version?: TransactionVersionTarget;
  readonly feePayer: Address | TransactionSigner;
  readonly lifetime: BlockhashLifetimeInput;
  readonly instructions: readonly Instruction[];
  readonly simulatedCu: number;
  readonly loadedAccountsDataSizeBytes: number;
  readonly microLamportsPerCu?: bigint;
  /** Optional total priority fee in lamports for v1 transactions (falls back to `ceil(cuLimit * microLamportsPerCu / 1_000_000)` if omitted). */
  readonly priorityFeeLamports?: bigint;
}

function isSigner(input: Address | TransactionSigner): input is TransactionSigner {
  return typeof input === "object" && input !== null && "address" in input;
}

function resolveV1PriorityFeeLamports(
  opts: BuildComputeTransactionOptions,
  cuLimit: number,
): bigint | undefined {
  if (opts.priorityFeeLamports !== undefined) {
    return opts.priorityFeeLamports;
  }
  if (opts.microLamportsPerCu !== undefined) {
    return (BigInt(cuLimit) * opts.microLamportsPerCu + 999_999n) / 1_000_000n;
  }
  return undefined;
}

/**
 * Builds an `@solana/kit` v0 or v1 transaction message attaching:
 * - `SetComputeUnitLimit` (`ceil(simulatedCu * 1.10)`)
 * - `SetLoadedAccountsDataSizeLimit` (eliminating 64 MiB / 16,000 CU phantom overhead)
 * - optional `SetComputeUnitPrice` (v0) or `priorityFeeLamports` (v1)
 *
 * For `version: 0`, `@solana/kit` prepends `ComputeBudget` instructions (`<= 1,232 B`, `<= 64` accounts).
 * For `version: 1`, `@solana/kit` encodes native v1 header compute config fields (`<= 4,096 B`, `<= 96` accounts).
 */
export function buildComputeBudgetTransactionMessage(
  opts: BuildComputeTransactionOptions,
) {
  const version: TransactionVersionTarget = opts.version ?? 0;
  const cuLimit = computeCuLimitWithBuffer(opts.simulatedCu);
  const loadedBytes = Math.max(1, Math.trunc(opts.loadedAccountsDataSizeBytes));
  const feePayerAddr = isSigner(opts.feePayer)
    ? opts.feePayer.address
    : opts.feePayer;

  const assembleV0 = () => {
    const base = setTransactionMessageFeePayer(
      feePayerAddr,
      createTransactionMessage({ version: 0 }),
    );
    const withSigner = isSigner(opts.feePayer)
      ? setTransactionMessageFeePayerSigner(opts.feePayer, base)
      : base;
    return pipe(
      withSigner,
      (m) => setTransactionMessageLifetimeUsingBlockhash(opts.lifetime, m),
      (m) => setTransactionMessageComputeUnitLimit(cuLimit, m),
      (m) => setTransactionMessageLoadedAccountsDataSizeLimit(loadedBytes, m),
      (m) =>
        opts.microLamportsPerCu !== undefined
          ? setTransactionMessageComputeUnitPrice(opts.microLamportsPerCu, m)
          : m,
      (m) => appendTransactionMessageInstructions(opts.instructions, m),
    );
  };

  const assembleV1 = () => {
    const base = setTransactionMessageFeePayer(
      feePayerAddr,
      createTransactionMessage({ version: 1 }),
    );
    const withSigner = isSigner(opts.feePayer)
      ? setTransactionMessageFeePayerSigner(opts.feePayer, base)
      : base;
    const priorityLamports = resolveV1PriorityFeeLamports(opts, cuLimit);
    return pipe(
      withSigner,
      (m) => setTransactionMessageLifetimeUsingBlockhash(opts.lifetime, m),
      (m) => setTransactionMessageComputeUnitLimit(cuLimit, m),
      (m) => setTransactionMessageLoadedAccountsDataSizeLimit(loadedBytes, m),
      (m) =>
        priorityLamports !== undefined
          ? setTransactionMessagePriorityFeeLamports(priorityLamports, m)
          : m,
      (m) => appendTransactionMessageInstructions(opts.instructions, m),
    );
  };

  const msg = version === 1 ? assembleV1() : assembleV0();

  const uniqueAccounts = countUniqueTransactionAccounts(
    feePayerAddr,
    msg.instructions,
  );
  const maxAccounts =
    version === 1 ? SOLANA_TX_V1_MAX_ACCOUNTS : SOLANA_TX_V0_MAX_ACCOUNTS;
  if (uniqueAccounts > maxAccounts) {
    throw new Error(
      `Transaction v${version} account count ${uniqueAccounts} exceeds limit ${maxAccounts}`,
    );
  }

  const sizeLimit =
    version === 1
      ? getTransactionMessageSizeLimit(msg as ReturnType<typeof assembleV1>)
      : getTransactionMessageSizeLimit(msg as ReturnType<typeof assembleV0>);
  const estimatedSize =
    version === 1
      ? getTransactionMessageSize(msg as ReturnType<typeof assembleV1>)
      : getTransactionMessageSize(msg as ReturnType<typeof assembleV0>);
  if (estimatedSize > sizeLimit) {
    throw new Error(
      `Transaction v${version} byte size ${estimatedSize} exceeds limit ${sizeLimit}`,
    );
  }

  return {
    message: msg,
    version,
    computeUnitLimit: cuLimit,
    loadedAccountsDataSizeLimit: loadedBytes,
    uniqueAccountCount: uniqueAccounts,
    maxAccounts,
    serializedByteSize: estimatedSize,
    maxByteSize: sizeLimit,
  };
}
