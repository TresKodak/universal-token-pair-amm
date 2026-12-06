import type { Address } from "@solana/kit";
import {
  SPL_TOKEN_2022_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  bytesToAddress,
} from "./address.js";
import type { TransferFeeConfig } from "./math.js";

export enum TokenCompatibilityTier {
  Tier1PermissionlessNative = "TIER_1_PERMISSIONLESS_NATIVE",
  Tier2SandboxedOrBadge = "TIER_2_SANDBOXED_OR_BADGE",
  Tier3HardBlocked = "TIER_3_HARD_BLOCKED",
}

/** Exact `spl_token_2022::extension::ExtensionType` `u16` TLV tags (`TOKEN_2022_MATRIX.md`). */
export const ExtensionType = {
  Uninitialized: 0,
  TransferFeeConfig: 1,
  TransferFeeAmount: 2,
  MintCloseAuthority: 3,
  ConfidentialTransferMint: 4,
  ConfidentialTransferAccount: 5,
  DefaultAccountState: 6,
  ImmutableOwner: 7,
  MemoTransfer: 8,
  NonTransferable: 9,
  InterestBearingConfig: 10,
  CpiGuard: 11,
  PermanentDelegate: 12,
  NonTransferableAccount: 13,
  TransferHook: 14,
  TransferHookAccount: 15,
  ConfidentialTransferFeeConfig: 16,
  ConfidentialTransferFeeAmount: 17,
  MetadataPointer: 18,
  TokenMetadata: 19,
  GroupPointer: 20,
  TokenGroup: 21,
  GroupMemberPointer: 22,
  TokenGroupMember: 23,
  ConfidentialMintBurn: 24,
  ScaledUiAmount: 25,
  Pausable: 26,
  PausableAccount: 27,
} as const;

export const SupportMintBadgeExtMask = {
  PermanentDelegate: 1 << 0,
  DefaultFrozen: 1 << 1,
  Pausable: 1 << 2,
  MintClose: 1 << 3,
  GroupMember: 1 << 4,
} as const;

export const BASE_MINT_LEN = 82;
export const BASE_SPL_ACCOUNT_LEN = 165;
export const TOKEN_2022_TLV_START_OFFSET = 166;
export const BASE_T22_IMMUTABLE_VAULT_LEN = 170;

const ACCOUNT_TYPE_MINT = 1;
const ACCOUNT_TYPE_ACCOUNT = 2;
const ACCOUNT_STATE_INITIALIZED = 1;
const ACCOUNT_STATE_FROZEN = 2;

export interface TlvEntry {
  readonly extensionType: number;
  readonly value: Uint8Array;
}

export interface InterestBearingInfo {
  readonly rateAuthority: Address;
  readonly initializationTimestamp: bigint;
  readonly preUpdateAverageRateBps: number;
  readonly lastUpdateTimestamp: bigint;
  readonly currentRateBps: number;
}

export interface ScaledUiAmountInfo {
  readonly authority: Address;
  readonly multiplier: number;
  readonly newMultiplierEffectiveTimestamp: bigint;
  readonly newMultiplier: number;
}

export interface MintClassification {
  readonly tier: TokenCompatibilityTier;
  readonly isToken2022: boolean;
  readonly decimals: number;
  readonly extensions: readonly number[];
  readonly hasTransferFee: boolean;
  readonly transferFeeConfig: TransferFeeConfig;
  readonly hasActiveOrUpdatableHook: boolean;
  readonly hasRevokedTransferHook: boolean;
  readonly hookProgramId: Address | null;
  readonly hookAuthority: Address | null;
  readonly requiredBadgeMask: number;
  readonly requiredVaultSpace: number;
  readonly interestBearingConfig: InterestBearingInfo | null;
  readonly scaledUiAmountConfig: ScaledUiAmountInfo | null;
  readonly uiDisplayBadge: string;
  readonly blockReasonCode: number | null;
  readonly blockReason: string | null;
}

export interface TokenAccountInspection {
  readonly isToken2022: boolean;
  readonly mint: Address;
  readonly owner: Address;
  readonly amount: bigint;
  readonly state: number;
  readonly hasImmutableOwner: boolean;
  readonly requiresIncomingTransferMemos: boolean;
  readonly cpiGuardEnabled: boolean;
  readonly extensions: readonly number[];
}

function isAllZero(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function readU16Le(buf: Uint8Array, offset: number): number {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint16(
    offset,
    true,
  );
}

function readI16Le(buf: Uint8Array, offset: number): number {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getInt16(
    offset,
    true,
  );
}

function readU32Le(buf: Uint8Array, offset: number): number {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(
    offset,
    true,
  );
}

function readU64Le(buf: Uint8Array, offset: number): bigint {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getBigUint64(
    offset,
    true,
  );
}

function readI64Le(buf: Uint8Array, offset: number): bigint {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getBigInt64(
    offset,
    true,
  );
}

function readF64Le(buf: Uint8Array, offset: number): number {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getFloat64(
    offset,
    true,
  );
}

/**
 * Parses Token-2022 TLV extensions past byte `166` for either Mint (`expectedAccountType = 1`)
 * or Token Account (`expectedAccountType = 2`).
 */
export function parseToken2022Tlvs(
  data: Uint8Array,
  expectedAccountType: number,
): TlvEntry[] {
  if (data.length < TOKEN_2022_TLV_START_OFFSET) {
    throw new Error("Token-2022 extended account shorter than 166 bytes");
  }
  if (data[165] !== expectedAccountType) {
    throw new Error(
      `Unexpected Token-2022 AccountType byte ${data[165]} (expected ${expectedAccountType})`,
    );
  }
  const entries: TlvEntry[] = [];
  let cursor = TOKEN_2022_TLV_START_OFFSET;
  while (cursor + 4 <= data.length) {
    const extensionType = readU16Le(data, cursor);
    const length = readU16Le(data, cursor + 2);
    if (extensionType === ExtensionType.Uninitialized) {
      break;
    }
    const valStart = cursor + 4;
    const valEnd = valStart + length;
    if (valEnd > data.length) {
      throw new Error(
        `Truncated Token-2022 TLV entry ${extensionType}: end ${valEnd} > ${data.length}`,
      );
    }
    entries.push({
      extensionType,
      value: data.subarray(valStart, valEnd),
    });
    cursor = valEnd;
  }
  return entries;
}

/**
 * Extracts active epoch `TransferFeeConfig` from a `TransferFeeConfig` TLV payload (`108` bytes).
 */
export function decodeTransferFeeConfigTlv(
  val: Uint8Array,
  currentEpoch: bigint,
): TransferFeeConfig {
  if (val.length < 108) {
    throw new Error(`Invalid TransferFeeConfig TLV length ${val.length}`);
  }
  const olderEpoch = readU64Le(val, 72);
  const olderMaxFee = readU64Le(val, 80);
  const olderBps = readU16Le(val, 88);
  const newerEpoch = readU64Le(val, 90);
  const newerMaxFee = readU64Le(val, 98);
  const newerBps = readU16Le(val, 106);

  if (currentEpoch >= newerEpoch) {
    return { transferFeeBasisPoints: newerBps, maximumFee: newerMaxFee };
  }
  void olderEpoch;
  return { transferFeeBasisPoints: olderBps, maximumFee: olderMaxFee };
}

/**
 * Classifies an SPL Token or Token-2022 mint account per `TOKEN_2022_MATRIX.md`
 * (Three-Tier Firewall + `InterestBearingConfig`/`ScaledUiAmount` mutual exclusion).
 */
export function classifyMintData(
  data: Uint8Array,
  ownerProgram: Address | string,
  currentEpoch = 0n,
): MintClassification {
  const ownerStr = String(ownerProgram);
  if (
    ownerStr !== SPL_TOKEN_PROGRAM_ID &&
    ownerStr !== SPL_TOKEN_2022_PROGRAM_ID
  ) {
    return {
      tier: TokenCompatibilityTier.Tier3HardBlocked,
      isToken2022: false,
      decimals: 0,
      extensions: [],
      hasTransferFee: false,
      transferFeeConfig: { transferFeeBasisPoints: 0, maximumFee: 0n },
      hasActiveOrUpdatableHook: false,
      hasRevokedTransferHook: false,
      hookProgramId: null,
      hookAuthority: null,
      requiredBadgeMask: 0,
      requiredVaultSpace: 0,
      interestBearingConfig: null,
      scaledUiAmountConfig: null,
      uiDisplayBadge: "Blocked: Invalid Token Program",
      blockReasonCode: 6042,
      blockReason: "InvalidTokenProgram",
    };
  }

  const isToken2022 = ownerStr === SPL_TOKEN_2022_PROGRAM_ID;
  if (data.length < BASE_MINT_LEN || data[45] !== ACCOUNT_STATE_INITIALIZED) {
    return {
      tier: TokenCompatibilityTier.Tier3HardBlocked,
      isToken2022,
      decimals: 0,
      extensions: [],
      hasTransferFee: false,
      transferFeeConfig: { transferFeeBasisPoints: 0, maximumFee: 0n },
      hasActiveOrUpdatableHook: false,
      hasRevokedTransferHook: false,
      hookProgramId: null,
      hookAuthority: null,
      requiredBadgeMask: 0,
      requiredVaultSpace: 0,
      interestBearingConfig: null,
      scaledUiAmountConfig: null,
      uiDisplayBadge: "Blocked: Uninitialized or truncated Mint",
      blockReasonCode: 6001,
      blockReason: "InvalidAccountDiscriminator",
    };
  }

  const decimals = data[44]!;
  if (!isToken2022) {
    if (data.length !== BASE_MINT_LEN) {
      return {
        tier: TokenCompatibilityTier.Tier3HardBlocked,
        isToken2022: false,
        decimals,
        extensions: [],
        hasTransferFee: false,
        transferFeeConfig: { transferFeeBasisPoints: 0, maximumFee: 0n },
        hasActiveOrUpdatableHook: false,
        hasRevokedTransferHook: false,
        hookProgramId: null,
        hookAuthority: null,
        requiredBadgeMask: 0,
        requiredVaultSpace: 0,
        interestBearingConfig: null,
        scaledUiAmountConfig: null,
        uiDisplayBadge: "Blocked: Oversized SPL Mint",
        blockReasonCode: 6001,
        blockReason: "InvalidAccountDiscriminator",
      };
    }
    return {
      tier: TokenCompatibilityTier.Tier1PermissionlessNative,
      isToken2022: false,
      decimals,
      extensions: [],
      hasTransferFee: false,
      transferFeeConfig: { transferFeeBasisPoints: 0, maximumFee: 0n },
      hasActiveOrUpdatableHook: false,
      hasRevokedTransferHook: false,
      hookProgramId: null,
      hookAuthority: null,
      requiredBadgeMask: 0,
      requiredVaultSpace: BASE_SPL_ACCOUNT_LEN,
      interestBearingConfig: null,
      scaledUiAmountConfig: null,
      uiDisplayBadge: "Native Compatible (SPL Token)",
      blockReasonCode: null,
      blockReason: null,
    };
  }

  if (data.length === BASE_MINT_LEN) {
    return {
      tier: TokenCompatibilityTier.Tier1PermissionlessNative,
      isToken2022: true,
      decimals,
      extensions: [],
      hasTransferFee: false,
      transferFeeConfig: { transferFeeBasisPoints: 0, maximumFee: 0n },
      hasActiveOrUpdatableHook: false,
      hasRevokedTransferHook: false,
      hookProgramId: null,
      hookAuthority: null,
      requiredBadgeMask: 0,
      requiredVaultSpace: BASE_T22_IMMUTABLE_VAULT_LEN,
      interestBearingConfig: null,
      scaledUiAmountConfig: null,
      uiDisplayBadge: "Native Compatible (Bare Token-2022)",
      blockReasonCode: null,
      blockReason: null,
    };
  }

  let tlvs: TlvEntry[];
  try {
    tlvs = parseToken2022Tlvs(data, ACCOUNT_TYPE_MINT);
  } catch (err) {
    return {
      tier: TokenCompatibilityTier.Tier3HardBlocked,
      isToken2022: true,
      decimals,
      extensions: [],
      hasTransferFee: false,
      transferFeeConfig: { transferFeeBasisPoints: 0, maximumFee: 0n },
      hasActiveOrUpdatableHook: false,
      hasRevokedTransferHook: false,
      hookProgramId: null,
      hookAuthority: null,
      requiredBadgeMask: 0,
      requiredVaultSpace: 0,
      interestBearingConfig: null,
      scaledUiAmountConfig: null,
      uiDisplayBadge: "Blocked: Malformed Token-2022 TLV",
      blockReasonCode: 6049,
      blockReason: (err as Error).message,
    };
  }

  const extensions: number[] = [];
  let hasTransferFee = false;
  let transferFeeConfig: TransferFeeConfig = {
    transferFeeBasisPoints: 0,
    maximumFee: 0n,
  };
  let hasTransferHookExt = false;
  let hasActiveOrUpdatableHook = false;
  let hasRevokedTransferHook = false;
  let hookProgramId: Address | null = null;
  let hookAuthority: Address | null = null;
  let hasPausable = false;
  let requiredBadgeMask = 0;
  let interestBearingConfig: InterestBearingInfo | null = null;
  let scaledUiAmountConfig: ScaledUiAmountInfo | null = null;
  let hardBlockCode: number | null = null;
  let hardBlockReason: string | null = null;

  const setHardBlock = (code: number, reason: string) => {
    if (hardBlockCode === null) {
      hardBlockCode = code;
      hardBlockReason = reason;
    }
  };

  for (const entry of tlvs) {
    extensions.push(entry.extensionType);
    const val = entry.value;

    switch (entry.extensionType) {
      case ExtensionType.TransferFeeConfig: {
        if (val.length < 108) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        hasTransferFee = true;
        transferFeeConfig = decodeTransferFeeConfigTlv(val, currentEpoch);
        break;
      }
      case ExtensionType.MintCloseAuthority: {
        if (val.length < 32) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        if (!isAllZero(val.subarray(0, 32))) {
          requiredBadgeMask |= SupportMintBadgeExtMask.MintClose;
        }
        break;
      }
      case ExtensionType.ConfidentialTransferMint:
      case ExtensionType.ConfidentialTransferFeeConfig:
      case ExtensionType.ConfidentialMintBurn: {
        setHardBlock(6041, "MintConfidentialUnsupported");
        break;
      }
      case ExtensionType.DefaultAccountState: {
        if (val.length !== 1) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        if (val[0] === ACCOUNT_STATE_FROZEN) {
          if (readU32Le(data, 46) === 0) {
            setHardBlock(6046, "VaultFrozenOrUnthawed");
          }
          requiredBadgeMask |= SupportMintBadgeExtMask.DefaultFrozen;
        } else if (val[0] !== ACCOUNT_STATE_INITIALIZED) {
          setHardBlock(6049, "UnsupportedMintExtension");
        }
        break;
      }
      case ExtensionType.NonTransferable: {
        setHardBlock(6040, "MintNonTransferable");
        break;
      }
      case ExtensionType.InterestBearingConfig: {
        if (val.length < 52) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        interestBearingConfig = {
          rateAuthority: bytesToAddress(val.subarray(0, 32)),
          initializationTimestamp: readI64Le(val, 32),
          preUpdateAverageRateBps: readI16Le(val, 40),
          lastUpdateTimestamp: readI64Le(val, 42),
          currentRateBps: readI16Le(val, 50),
        };
        break;
      }
      case ExtensionType.PermanentDelegate: {
        if (val.length < 32) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        if (!isAllZero(val.subarray(0, 32))) {
          requiredBadgeMask |= SupportMintBadgeExtMask.PermanentDelegate;
        }
        break;
      }
      case ExtensionType.TransferHook: {
        if (val.length < 64) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        hasTransferHookExt = true;
        const authBytes = val.subarray(0, 32);
        const progBytes = val.subarray(32, 64);
        if (isAllZero(authBytes) && isAllZero(progBytes)) {
          hasRevokedTransferHook = true;
        } else {
          hasActiveOrUpdatableHook = true;
          hookAuthority = isAllZero(authBytes) ? null : bytesToAddress(authBytes);
          hookProgramId = isAllZero(progBytes) ? null : bytesToAddress(progBytes);
        }
        break;
      }
      case ExtensionType.MetadataPointer: {
        if (val.length < 64) {
          setHardBlock(6049, "UnsupportedMintExtension");
        }
        break;
      }
      case ExtensionType.TokenMetadata: {
        break;
      }
      case ExtensionType.GroupPointer:
      case ExtensionType.TokenGroup:
      case ExtensionType.GroupMemberPointer:
      case ExtensionType.TokenGroupMember: {
        requiredBadgeMask |= SupportMintBadgeExtMask.GroupMember;
        break;
      }
      case ExtensionType.ScaledUiAmount: {
        if (val.length < 56) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        scaledUiAmountConfig = {
          authority: bytesToAddress(val.subarray(0, 32)),
          multiplier: readF64Le(val, 32),
          newMultiplierEffectiveTimestamp: readI64Le(val, 40),
          newMultiplier: readF64Le(val, 48),
        };
        break;
      }
      case ExtensionType.Pausable: {
        if (val.length < 33) {
          setHardBlock(6049, "UnsupportedMintExtension");
          break;
        }
        if (val[32] !== 0) {
          setHardBlock(6047, "MintCurrentlyPaused");
        }
        hasPausable = true;
        requiredBadgeMask |= SupportMintBadgeExtMask.Pausable;
        break;
      }
      default: {
        setHardBlock(6049, "UnsupportedMintExtension");
        break;
      }
    }
  }

  if (interestBearingConfig !== null && scaledUiAmountConfig !== null) {
    setHardBlock(6048, "ConflictingUiMultiplierExtensions");
  }

  let requiredVaultSpace = BASE_T22_IMMUTABLE_VAULT_LEN;
  if (hasTransferFee) requiredVaultSpace += 12;
  if (hasTransferHookExt) requiredVaultSpace += 5;
  if (hasPausable) requiredVaultSpace += 4;

  if (hardBlockCode !== null) {
    return {
      tier: TokenCompatibilityTier.Tier3HardBlocked,
      isToken2022: true,
      decimals,
      extensions,
      hasTransferFee,
      transferFeeConfig,
      hasActiveOrUpdatableHook,
      hasRevokedTransferHook,
      hookProgramId,
      hookAuthority,
      requiredBadgeMask,
      requiredVaultSpace,
      interestBearingConfig,
      scaledUiAmountConfig,
      uiDisplayBadge: `Blocked (${hardBlockReason})`,
      blockReasonCode: hardBlockCode,
      blockReason: hardBlockReason,
    };
  }

  if (hasActiveOrUpdatableHook || requiredBadgeMask !== 0) {
    return {
      tier: TokenCompatibilityTier.Tier2SandboxedOrBadge,
      isToken2022: true,
      decimals,
      extensions,
      hasTransferFee,
      transferFeeConfig,
      hasActiveOrUpdatableHook,
      hasRevokedTransferHook,
      hookProgramId,
      hookAuthority,
      requiredBadgeMask,
      requiredVaultSpace,
      interestBearingConfig,
      scaledUiAmountConfig,
      uiDisplayBadge: hasActiveOrUpdatableHook
        ? "Tier-2A Sandboxed/Verified TransferHook Required"
        : "Tier-2B SupportMintBadge Required",
      blockReasonCode: null,
      blockReason: null,
    };
  }

  const badge =
    interestBearingConfig !== null
      ? "Accruing Interest-Bearing Mint (Raw Principal Pool)"
      : scaledUiAmountConfig !== null
        ? "Scaled UI Amount Mint (Raw Principal Pool)"
        : hasRevokedTransferHook
          ? "TransferHook Permanently Revoked"
          : "Native Compatible";

  return {
    tier: TokenCompatibilityTier.Tier1PermissionlessNative,
    isToken2022: true,
    decimals,
    extensions,
    hasTransferFee,
    transferFeeConfig,
    hasActiveOrUpdatableHook: false,
    hasRevokedTransferHook,
    hookProgramId: null,
    hookAuthority: null,
    requiredBadgeMask: 0,
    requiredVaultSpace,
    interestBearingConfig,
    scaledUiAmountConfig,
    uiDisplayBadge: badge,
    blockReasonCode: null,
    blockReason: null,
  };
}

/**
 * UI-only display conversion for Token-2022 `InterestBearingConfig`.
 * Curve math MUST always execute on raw principal `bigint` balances (`REQ-FW-003`).
 */
export function interestBearingRawToUiAmount(
  rawPrincipalAmount: bigint,
  decimals: number,
  info: InterestBearingInfo,
  currentTimestamp: bigint,
): number {
  const secondsPerYear = 31_557_600; // 365.25 * 86400
  const elapsedPre = Math.max(
    0,
    Number(info.lastUpdateTimestamp - info.initializationTimestamp),
  );
  const elapsedCurr = Math.max(
    0,
    Number(currentTimestamp - info.lastUpdateTimestamp),
  );
  const ratePre = info.preUpdateAverageRateBps / 10_000;
  const rateCurr = info.currentRateBps / 10_000;
  const growth =
    Math.exp((ratePre * elapsedPre) / secondsPerYear) *
    Math.exp((rateCurr * elapsedCurr) / secondsPerYear);
  const rawFloat = Number(rawPrincipalAmount) / 10 ** decimals;
  return rawFloat * growth;
}

/**
 * UI-only display conversion for Token-2022 `ScaledUiAmount`.
 * Curve math MUST always execute on raw principal `bigint` balances (`REQ-FW-003`).
 */
export function scaledUiRawToUiAmount(
  rawPrincipalAmount: bigint,
  decimals: number,
  info: ScaledUiAmountInfo,
  currentTimestamp: bigint,
): number {
  const activeMultiplier =
    currentTimestamp >= info.newMultiplierEffectiveTimestamp
      ? info.newMultiplier
      : info.multiplier;
  return (Number(rawPrincipalAmount) / 10 ** decimals) * activeMultiplier;
}

/**
 * Inspects an SPL Token or Token-2022 token account for `ImmutableOwner`,
 * `MemoTransfer`, and `CpiGuard`.
 */
export function parseTokenAccountExtensions(
  data: Uint8Array,
  ownerProgram: Address | string,
): TokenAccountInspection {
  const ownerStr = String(ownerProgram);
  if (
    ownerStr !== SPL_TOKEN_PROGRAM_ID &&
    ownerStr !== SPL_TOKEN_2022_PROGRAM_ID
  ) {
    throw new Error(`Invalid token program owner "${ownerStr}"`);
  }
  if (data.length < BASE_SPL_ACCOUNT_LEN) {
    throw new Error(`Token account shorter than 165 bytes (${data.length})`);
  }

  const isToken2022 = ownerStr === SPL_TOKEN_2022_PROGRAM_ID;
  const mint = bytesToAddress(data.subarray(0, 32));
  const owner = bytesToAddress(data.subarray(32, 64));
  const amount = readU64Le(data, 64);
  const state = data[108]!;

  if (!isToken2022 || data.length === BASE_SPL_ACCOUNT_LEN) {
    return {
      isToken2022,
      mint,
      owner,
      amount,
      state,
      hasImmutableOwner: false,
      requiresIncomingTransferMemos: false,
      cpiGuardEnabled: false,
      extensions: [],
    };
  }

  const tlvs = parseToken2022Tlvs(data, ACCOUNT_TYPE_ACCOUNT);
  const extensions: number[] = [];
  let hasImmutableOwner = false;
  let requiresIncomingTransferMemos = false;
  let cpiGuardEnabled = false;

  for (const entry of tlvs) {
    extensions.push(entry.extensionType);
    if (entry.extensionType === ExtensionType.ImmutableOwner) {
      hasImmutableOwner = true;
    } else if (
      entry.extensionType === ExtensionType.MemoTransfer &&
      entry.value.length >= 1
    ) {
      requiresIncomingTransferMemos = entry.value[0] === 1;
    } else if (
      entry.extensionType === ExtensionType.CpiGuard &&
      entry.value.length >= 1
    ) {
      cpiGuardEnabled = entry.value[0] === 1;
    }
  }

  return {
    isToken2022: true,
    mint,
    owner,
    amount,
    state,
    hasImmutableOwner,
    requiresIncomingTransferMemos,
    cpiGuardEnabled,
    extensions,
  };
}
