const BASE58_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export enum TokenCompatibilityTier {
  Tier1PermissionlessNative = "TIER_1_PERMISSIONLESS_NATIVE",
  Tier2SandboxedOrBadge = "TIER_2_SANDBOXED_OR_BADGE",
  Tier3HardBlocked = "TIER_3_HARD_BLOCKED",
}

/**
 * Validates strict ASCII Base58 Solana mint/account addresses.
 * Defends against CVE-2025-27611 Unicode homograph lookalike attacks (Blueprint Section 4.1).
 */
export function isValidAsciiBase58Address(address: string): boolean {
  for (let i = 0; i < address.length; i += 1) {
    if (address.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return BASE58_REGEX.test(address);
}

/**
 * Deterministically orders raw 32-byte mint keys so `token0 < token1` lexicographically.
 */
export function sortMintBytesCanonical(
  mintA: Uint8Array,
  mintB: Uint8Array,
): readonly [Uint8Array, Uint8Array] {
  if (mintA.length !== 32 || mintB.length !== 32) {
    throw new Error("Solana mint public keys must be exactly 32 bytes");
  }
  for (let i = 0; i < 32; i += 1) {
    const a = mintA[i]!;
    const b = mintB[i]!;
    if (a < b) {
      return [mintA, mintB] as const;
    }
    if (a > b) {
      return [mintB, mintA] as const;
    }
  }
  throw new Error("Identical mints cannot form a token pair");
}
