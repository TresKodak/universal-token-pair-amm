import {
  address,
  getAddressDecoder,
  getAddressEncoder,
  getProgramDerivedAddress,
  type Address,
} from "@solana/kit";
import {
  LP_ESCROW_PROGRAM_ADDRESS,
  UNIVERSAL_AMM_PROGRAM_ADDRESS,
} from "./generated/index.js";

export { LP_ESCROW_PROGRAM_ADDRESS, UNIVERSAL_AMM_PROGRAM_ADDRESS };

export const SYSTEM_PROGRAM_ID = address(
  "11111111111111111111111111111111",
);
export const SPL_TOKEN_PROGRAM_ID = address(
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
);
export const SPL_TOKEN_2022_PROGRAM_ID = address(
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
);
export const ASSOCIATED_TOKEN_PROGRAM_ID = address(
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
);
export const NATIVE_MINT_ID = address(
  "So11111111111111111111111111111111111111112",
);
export const TOKEN_2022_NATIVE_MINT_ID = address(
  "9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP",
);
export const SPL_MEMO_PROGRAM_ID = address(
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
);
export const COMPUTE_BUDGET_PROGRAM_ID = address(
  "ComputeBudget111111111111111111111111111111",
);
export const BPF_LOADER_UPGRADEABLE_ID = address(
  "BPFLoaderUpgradeab1e11111111111111111111111",
);

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const BASE58_LOOKUP = new Map<string, number>(
  [...BASE58_ALPHABET].map((ch, idx) => [ch, idx]),
);

/**
 * Decodes a strict ASCII Base58 string into raw bytes, rejecting non-ASCII Unicode
 * homograph characters (CVE-2025-27611).
 */
export function decodeBase58(input: string): Uint8Array {
  for (let i = 0; i < input.length; i += 1) {
    if (input.charCodeAt(i) > 0x7f) {
      throw new Error(
        "Non-ASCII character rejected (CVE-2025-27611 homograph guard)",
      );
    }
  }
  if (!BASE58_REGEX.test(input)) {
    throw new Error("Invalid Base58 address format or length");
  }
  let value = 0n;
  for (let i = 0; i < input.length; i += 1) {
    const digit = BASE58_LOOKUP.get(input[i]!);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character "${input[i]}"`);
    }
    value = value * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  bytes.reverse();
  let leadingOnes = 0;
  while (leadingOnes < input.length && input[leadingOnes] === "1") {
    leadingOnes += 1;
  }
  const out = new Uint8Array(leadingOnes + bytes.length);
  out.set(bytes, leadingOnes);
  return out;
}

/**
 * Encodes a 32-byte public key into canonical ASCII Base58.
 */
export function encodeBase58(bytes: Uint8Array): string {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }
  let value = 0n;
  for (let i = leadingZeros; i < bytes.length; i += 1) {
    value = (value << 8n) | BigInt(bytes[i]!);
  }
  let encoded = "";
  while (value > 0n) {
    const rem = Number(value % 58n);
    encoded = BASE58_ALPHABET[rem]! + encoded;
    value /= 58n;
  }
  return "1".repeat(leadingZeros) + encoded;
}

/**
 * Validates strict ASCII Base58 Solana mint/account addresses (exact 32-byte decoded key).
 * Defends against CVE-2025-27611 Unicode homograph lookalike attacks (Blueprint Section 4.1).
 */
export function isValidAsciiBase58Address(value: string): boolean {
  try {
    return decodeBase58(value).length === 32;
  } catch {
    return false;
  }
}

/**
 * Asserts a strict ASCII Base58 32-byte Solana address and returns a typed `@solana/kit` `Address`.
 */
export function assertValidAsciiBase58Address(
  value: string,
  label = "address",
): Address {
  if (!isValidAsciiBase58Address(value)) {
    throw new Error(
      `Invalid strict ASCII Base58 ${label} (CVE-2025-27611 guard): "${value}"`,
    );
  }
  return address(value);
}

/**
 * Converts a `@solana/kit` `Address` to its raw 32-byte array.
 */
export function addressToBytes(addr: Address | string): Uint8Array {
  const checked = assertValidAsciiBase58Address(String(addr));
  return new Uint8Array(getAddressEncoder().encode(checked));
}

/**
 * Converts raw 32-byte key material to a `@solana/kit` `Address`.
 */
export function bytesToAddress(bytes: Uint8Array): Address {
  if (bytes.length !== 32) {
    throw new Error(`Expected 32-byte Solana address, got ${bytes.length}`);
  }
  return getAddressDecoder().decode(bytes);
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

/**
 * Returns `true` iff `token0Mint < token1Mint` in canonical raw 32-byte order (`SPEC.md` §4.1).
 */
export function isCanonicalMintOrder(
  token0Mint: Address | string,
  token1Mint: Address | string,
): boolean {
  const a = addressToBytes(token0Mint);
  const b = addressToBytes(token1Mint);
  for (let i = 0; i < 32; i += 1) {
    if (a[i]! < b[i]!) return true;
    if (a[i]! > b[i]!) return false;
  }
  return false;
}

/**
 * Deterministically sorts an arbitrary `(mintA, mintB)` pair into canonical
 * `(token0Mint, token1Mint, swapped)` order (`token0 < token1`).
 */
export function sortMintAddressesCanonical(
  mintA: Address | string,
  mintB: Address | string,
): {
  readonly token0Mint: Address;
  readonly token1Mint: Address;
  readonly swapped: boolean;
} {
  const aAddr = assertValidAsciiBase58Address(String(mintA), "mintA");
  const bAddr = assertValidAsciiBase58Address(String(mintB), "mintB");
  const aBytes = addressToBytes(aAddr);
  const bBytes = addressToBytes(bAddr);
  for (let i = 0; i < 32; i += 1) {
    if (aBytes[i]! < bBytes[i]!) {
      return { token0Mint: aAddr, token1Mint: bAddr, swapped: false };
    }
    if (aBytes[i]! > bBytes[i]!) {
      return { token0Mint: bAddr, token1Mint: aAddr, swapped: true };
    }
  }
  throw new Error("Identical mints cannot form a token pair");
}

function u16LeBytes(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new Error(`Expected u16 integer, got ${value}`);
  }
  const buf = new Uint8Array(2);
  new DataView(buf.buffer).setUint16(0, value, true);
  return buf;
}

const utf8 = new TextEncoder();

export async function deriveAmmConfigPda(
  index: number,
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  return getProgramDerivedAddress({
    programAddress,
    seeds: [utf8.encode("amm_config"), u16LeBytes(index)],
  });
}

export async function deriveCanonicalPoolPda(
  curveType: number,
  ammConfig: Address,
  token0Mint: Address,
  token1Mint: Address,
  poolNonce = 0,
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  if (!isCanonicalMintOrder(token0Mint, token1Mint)) {
    throw new Error(
      "token0Mint must precede token1Mint in raw 32-byte canonical order",
    );
  }
  const enc = getAddressEncoder();
  return getProgramDerivedAddress({
    programAddress,
    seeds: [
      utf8.encode("pool"),
      new Uint8Array([curveType & 0xff]),
      enc.encode(ammConfig),
      enc.encode(token0Mint),
      enc.encode(token1Mint),
      u16LeBytes(poolNonce),
    ],
  });
}

export async function derivePoolAuthorityPda(
  poolState: Address,
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  return getProgramDerivedAddress({
    programAddress,
    seeds: [utf8.encode("pool_authority"), getAddressEncoder().encode(poolState)],
  });
}

export async function deriveLpMintPda(
  poolState: Address,
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  return getProgramDerivedAddress({
    programAddress,
    seeds: [utf8.encode("pool_lp_mint"), getAddressEncoder().encode(poolState)],
  });
}

export async function derivePoolVaultPda(
  poolState: Address,
  mint: Address,
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  const enc = getAddressEncoder();
  return getProgramDerivedAddress({
    programAddress,
    seeds: [utf8.encode("pool_vault"), enc.encode(poolState), enc.encode(mint)],
  });
}

export async function deriveLpEscrowPda(
  poolState: Address,
  feeKeyMint: Address,
  programAddress: Address = LP_ESCROW_PROGRAM_ADDRESS,
) {
  const enc = getAddressEncoder();
  return getProgramDerivedAddress({
    programAddress,
    seeds: [
      utf8.encode("lp_escrow"),
      enc.encode(poolState),
      enc.encode(feeKeyMint),
    ],
  });
}

export async function deriveEscrowLpVaultPda(
  lpEscrow: Address,
  programAddress: Address = LP_ESCROW_PROGRAM_ADDRESS,
) {
  return getProgramDerivedAddress({
    programAddress,
    seeds: [utf8.encode("lp_escrow_vault"), getAddressEncoder().encode(lpEscrow)],
  });
}

export async function deriveEventAuthorityPda(
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  return getProgramDerivedAddress({
    programAddress,
    seeds: [utf8.encode("__event_authority")],
  });
}

export async function deriveSupportMintBadgePda(
  mint: Address,
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  return getProgramDerivedAddress({
    programAddress,
    seeds: [utf8.encode("support_mint"), getAddressEncoder().encode(mint)],
  });
}

export async function deriveVerifiedHookRegistryPda(
  hookProgramId: Address,
  programAddress: Address = UNIVERSAL_AMM_PROGRAM_ADDRESS,
) {
  return getProgramDerivedAddress({
    programAddress,
    seeds: [
      utf8.encode("verified_hook"),
      getAddressEncoder().encode(hookProgramId),
    ],
  });
}

export async function deriveExtraAccountMetasPda(
  mint: Address,
  hookProgramId: Address,
) {
  return getProgramDerivedAddress({
    programAddress: hookProgramId,
    seeds: [utf8.encode("extra-account-metas"), getAddressEncoder().encode(mint)],
  });
}

export async function deriveAssociatedTokenAddress(
  owner: Address,
  mint: Address,
  tokenProgram: Address = SPL_TOKEN_PROGRAM_ID,
): Promise<Address> {
  const enc = getAddressEncoder();
  const [ata] = await getProgramDerivedAddress({
    programAddress: ASSOCIATED_TOKEN_PROGRAM_ID,
    seeds: [enc.encode(owner), enc.encode(tokenProgram), enc.encode(mint)],
  });
  return ata;
}
