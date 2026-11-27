import assert from "node:assert/strict";
import test from "node:test";
import {
  TokenCompatibilityTier,
  isValidAsciiBase58Address,
  sortMintBytesCanonical,
} from "./index.js";

test("isValidAsciiBase58Address accepts canonical Base58 and rejects Unicode homographs", () => {
  assert.equal(
    isValidAsciiBase58Address("So11111111111111111111111111111111111111112"),
    true,
  );
  // Reject non-Base58 '0', 'O', 'I', 'l'
  assert.equal(
    isValidAsciiBase58Address("0011111111111111111111111111111111111111112"),
    false,
  );
  // Reject Cyrillic homograph 'а' (\u0430)
  assert.equal(
    isValidAsciiBase58Address("So1111111111111111111111111111111111111111\u0430"),
    false,
  );
});

test("sortMintBytesCanonical enforces byte-order ordering and rejects duplicate mints", () => {
  const high = new Uint8Array(32).fill(9);
  const low = new Uint8Array(32).fill(2);
  const [token0, token1] = sortMintBytesCanonical(high, low);
  assert.deepEqual(token0, low);
  assert.deepEqual(token1, high);
  assert.equal(
    TokenCompatibilityTier.Tier1PermissionlessNative,
    "TIER_1_PERMISSIONLESS_NATIVE",
  );
  assert.throws(() => sortMintBytesCanonical(low, low), /Identical mints/);
});
