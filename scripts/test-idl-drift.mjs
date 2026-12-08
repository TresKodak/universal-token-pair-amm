#!/usr/bin/env node
/**
 * TRE-29 IDL & ABI Drift Detection Gate (`npm run test:idl-drift`).
 *
 * Verifies:
 *   1. `idl/universal_amm.json` and `idl/lp_escrow.json` have zero drift against
 *      `crates/amm-abi/src/{instructions,state,error,seeds}.rs` and
 *      `programs/<program>/src/idl.rs`.
 *   2. Instruction discriminants, payload lengths, field widths/offsets, account roles,
 *      account discriminators/sizes/offsets, program IDs, and all 53 ProtocolError variants match.
 *   3. Deliberate-mutation negative tests (payload length, field offset, discriminant,
 *      account role, program ID) fail closed on every drift class.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function readUtf8(relPath) {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), "utf8");
}

function encodeBase58(bytes) {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }
  let value = 0n;
  for (let i = leadingZeros; i < bytes.length; i += 1) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  let out = "";
  while (value > 0n) {
    out = BASE58_ALPHABET[Number(value % 58n)] + out;
    value /= 58n;
  }
  return "1".repeat(leadingZeros) + out;
}

function stripBalancedBlock(src, startIdx, openChar, closeChar) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = startIdx; i < src.length; i += 1) {
    const ch = src[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return src.slice(startIdx, i + 1);
    }
  }
  throw new Error(`Unbalanced ${openChar}${closeChar} at ${startIdx}`);
}

function splitTopLevelItems(body, openChar = "{", closeChar = "}") {
  const items = [];
  let depth = 0;
  let inString = false;
  let escaped = false;
  let start = -1;
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === openChar) {
      if (depth === 0) start = i;
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0 && start !== -1) {
        items.push(body.slice(start, i + 1));
        start = -1;
      }
    }
  }
  return items;
}

function parseConstMap(src) {
  const map = new Map();
  const re = /pub\s+const\s+([A-Z0-9_]+)\s*:\s*(?:u8|usize|u32|u64)\s*=\s*(0x[0-9a-fA-F_]+|[0-9_]+)\s*;/g;
  for (const m of src.matchAll(re)) {
    const raw = m[2].replace(/_/g, "");
    map.set(m[1], raw.startsWith("0x") ? Number.parseInt(raw.slice(2), 16) : Number.parseInt(raw, 10));
  }
  return map;
}

function parseByteArrayConsts(src, expectedLen) {
  const map = new Map();
  const re = new RegExp(`pub\\s+const\\s+([A-Z0-9_]+)\\s*:\\s*(?:PubkeyBytes|\\[u8;\\s*${expectedLen}\\])\\s*=\\s*\\[([^\\]]+)\\]\\s*;`, "g");
  for (const m of src.matchAll(re)) {
    const bytes = m[2]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => (s.startsWith("0x") ? Number.parseInt(s.slice(2), 16) : Number.parseInt(s, 10)));
    if (bytes.length === expectedLen) {
      map.set(m[1], bytes);
    }
  }
  return map;
}

function rustTypeSize(ty, customSizes = new Map()) {
  const clean = ty.trim();
  if (clean === "PubkeyBytes" || clean === "pubkey" || clean === "publicKey") return 32;
  if (clean === "u8" || clean === "i8" || clean === "bool") return 1;
  if (clean === "u16" || clean === "i16") return 2;
  if (clean === "u32" || clean === "i32") return 4;
  if (clean === "u64" || clean === "i64") return 8;
  if (clean === "u128" || clean === "i128" || clean === "U128Le" || clean === "I128Le") return 16;
  const arr = clean.match(/^\[([A-Za-z0-9_]+)\s*;\s*(\d+)\]$/);
  if (arr) return rustTypeSize(arr[1], customSizes) * Number.parseInt(arr[2], 10);
  if (customSizes.has(clean)) return customSizes.get(clean);
  throw new Error(`Unknown Rust ABI type "${ty}"`);
}

function shankTypeSize(ty, customSizes = new Map()) {
  if (typeof ty === "string") {
    return rustTypeSize(ty, customSizes);
  }
  if (ty && Array.isArray(ty.array) && ty.array.length === 2) {
    return shankTypeSize(ty.array[0], customSizes) * ty.array[1];
  }
  if (ty && typeof ty.defined === "string") {
    if (!customSizes.has(ty.defined)) {
      throw new Error(`Unknown defined Shank type "${ty.defined}"`);
    }
    return customSizes.get(ty.defined);
  }
  throw new Error(`Unsupported Shank type ${JSON.stringify(ty)}`);
}

function parseRustStructs(src, suffixFilter, customSizes = new Map()) {
  const structs = new Map();
  const re = /pub\s+struct\s+([A-Za-z0-9_]+)\s*\{/g;
  for (const m of src.matchAll(re)) {
    const name = m[1];
    if (suffixFilter && !name.endsWith(suffixFilter)) continue;
    const block = stripBalancedBlock(src, src.indexOf("{", m.index), "{", "}");
    const body = block.slice(1, -1);
    const fields = [];
    let offset = 0;
    for (const rawLine of body.split(/\r?\n/)) {
      const line = rawLine.replace(/\/\/.*$/, "").trim();
      if (!line) continue;
      const fm = line.match(/^pub\s+([a-z0-9_]+)\s*:\s*([^,]+),$/);
      if (!fm) continue;
      const size = rustTypeSize(fm[2], customSizes);
      fields.push({ name: fm[1], ty: fm[2].trim(), size, offset });
      offset += size;
    }
    structs.set(name, { name, totalSize: offset, fields });
  }
  return structs;
}

function parseProtocolErrors(errorRsSrc) {
  const start = errorRsSrc.indexOf("pub enum ProtocolError {");
  const block = stripBalancedBlock(errorRsSrc, errorRsSrc.indexOf("{", start), "{", "}");
  const errors = [];
  for (const line of block.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z][A-Za-z0-9]+)\s*=\s*(\d+)\s*,/);
    if (m) errors.push({ name: m[1], code: Number.parseInt(m[2], 10) });
  }
  return errors;
}

function parseIdlRsSpecs(idlSrc, constMap) {
  const address = idlSrc.match(/pub\s+const\s+PROGRAM_ADDRESS\s*:\s*&str\s*=\s*"([^"]+)"/)?.[1];
  const ixIdx = idlSrc.indexOf("pub const INSTRUCTION_SPECS:");
  const ixBody = stripBalancedBlock(idlSrc, idlSrc.indexOf("= &[", ixIdx) + 3, "[", "]");
  const instructions = splitTopLevelItems(ixBody.slice(1, -1)).map((item) => {
    const name = item.match(/name\s*:\s*"([^"]+)"/)[1];
    const discName = item.match(/discriminant\s*:\s*([A-Z0-9_]+)/)[1];
    const payloadStruct = item.match(/payload_len\s*:\s*(?:amm_abi::)?([A-Za-z0-9_]+)::LEN/)[1];
    const accIdx = item.indexOf("accounts:");
    const accSlice = stripBalancedBlock(item, item.indexOf("[", accIdx), "[", "]");
    const accounts = splitTopLevelItems(accSlice.slice(1, -1)).map((acc) => ({
      name: acc.match(/name\s*:\s*"([^"]+)"/)[1],
      isMut: acc.match(/is_mut\s*:\s*(true|false)/)[1] === "true",
      isSigner: acc.match(/is_signer\s*:\s*(true|false)/)[1] === "true",
      isOptionalSigner: acc.match(/is_optional_signer\s*:\s*(true|false)/)[1] === "true",
      isOptional: acc.match(/is_optional\s*:\s*(true|false)/)[1] === "true",
    }));
    return { name, discriminant: constMap.get(discName), payloadStruct, accounts };
  });
  return { address, instructions };
}

function validateIdlBundle({
  universalJson,
  escrowJson,
  abiInstructionsSrc,
  abiStateSrc,
  abiErrorSrc,
  abiSeedsSrc,
  universalIdlSrc,
  escrowIdlSrc,
}) {
  const constMap = parseConstMap(abiInstructionsSrc);
  const ixStructs = parseRustStructs(abiInstructionsSrc, "Ix");
  const stateConsts = parseConstMap(abiStateSrc);
  const discMapRaw = parseByteArrayConsts(abiStateSrc, 8);
  const pubkeyConsts = parseByteArrayConsts(abiSeedsSrc, 32);
  const expectedErrors = parseProtocolErrors(abiErrorSrc);

  const customSizes = new Map([
    ["TwapObservation", stateConsts.get("TWAP_OBSERVATION_SIZE")],
    ["TwapExtension", stateConsts.get("TWAP_EXTENSION_SIZE")],
    ["PoolState", stateConsts.get("POOL_STATE_SIZE")],
    ["AmmConfig", stateConsts.get("AMM_CONFIG_SIZE")],
    ["LpEscrowState", stateConsts.get("LP_ESCROW_STATE_SIZE")],
    ["SupportMintBadge", stateConsts.get("SUPPORT_MINT_BADGE_SIZE")],
    ["VerifiedHookRegistryEntry", stateConsts.get("VERIFIED_HOOK_REGISTRY_SIZE")],
  ]);
  const stateStructs = parseRustStructs(abiStateSrc, null, customSizes);

  const universalSpec = parseIdlRsSpecs(universalIdlSrc, constMap);
  const escrowSpec = parseIdlRsSpecs(escrowIdlSrc, constMap);

  const expectedUniversalId = encodeBase58(pubkeyConsts.get("UNIVERSAL_AMM_PROGRAM_ID"));
  const expectedEscrowId = encodeBase58(pubkeyConsts.get("LP_ESCROW_PROGRAM_ID"));

  if (universalJson.metadata?.address !== expectedUniversalId || universalJson.metadata?.address !== universalSpec.address) {
    throw new Error(`universal_amm program ID drift: ${universalJson.metadata?.address} vs ${expectedUniversalId}`);
  }
  if (escrowJson.metadata?.address !== expectedEscrowId || escrowJson.metadata?.address !== escrowSpec.address) {
    throw new Error(`lp_escrow program ID drift: ${escrowJson.metadata?.address} vs ${expectedEscrowId}`);
  }

  for (const [label, json, spec] of [
    ["universal_amm", universalJson, universalSpec],
    ["lp_escrow", escrowJson, escrowSpec],
  ]) {
    if (json.instructions.length !== spec.instructions.length) {
      throw new Error(`${label}: instruction count mismatch (${json.instructions.length} vs ${spec.instructions.length})`);
    }
    for (let i = 0; i < spec.instructions.length; i += 1) {
      const s = spec.instructions[i];
      const j = json.instructions[i];
      const rustStruct = ixStructs.get(s.payloadStruct);
      if (!rustStruct) throw new Error(`Missing Rust struct ${s.payloadStruct}`);
      if (j.name !== s.name) throw new Error(`${label} ix[${i}] name mismatch: ${j.name} vs ${s.name}`);
      if (j.discriminant?.value !== s.discriminant) {
        throw new Error(`${label}.${j.name} discriminant drift: ${j.discriminant?.value} vs ${s.discriminant}`);
      }
      // Verify payload length and every field offset/size against Rust #[repr(C)] struct (skipping discriminant at 0..1)
      let offset = 1;
      const rustNonDiscFields = rustStruct.fields.slice(1);
      if (j.args.length !== rustNonDiscFields.length) {
        throw new Error(`${label}.${j.name} arg count drift: ${j.args.length} vs ${rustNonDiscFields.length}`);
      }
      for (let fIdx = 0; fIdx < j.args.length; fIdx += 1) {
        const argSize = shankTypeSize(j.args[fIdx].type, customSizes);
        const rustField = rustNonDiscFields[fIdx];
        if (offset !== rustField.offset || argSize !== rustField.size) {
          throw new Error(
            `${label}.${j.name}.args[${fIdx}] (${j.args[fIdx].name}) layout drift: offset=${offset}/size=${argSize} vs ${rustField.name} offset=${rustField.offset}/size=${rustField.size}`,
          );
        }
        offset += argSize;
      }
      if (offset !== rustStruct.totalSize) {
        throw new Error(`${label}.${j.name} total payload length drift: ${offset}B vs ${rustStruct.totalSize}B`);
      }

      if (j.accounts.length !== s.accounts.length) {
        throw new Error(`${label}.${j.name} account count drift: ${j.accounts.length} vs ${s.accounts.length}`);
      }
      for (let aIdx = 0; aIdx < s.accounts.length; aIdx += 1) {
        const sa = s.accounts[aIdx];
        const ja = j.accounts[aIdx];
        if (
          ja.name !== sa.name ||
          Boolean(ja.isMut) !== sa.isMut ||
          Boolean(ja.isSigner) !== sa.isSigner ||
          Boolean(ja.isOptionalSigner) !== sa.isOptionalSigner ||
          Boolean(ja.isOptional) !== sa.isOptional
        ) {
          throw new Error(`${label}.${j.name}.accounts[${aIdx}] role/name drift`);
        }
      }
    }

    const discLookup = {
      PoolState: "POOL_STATE_DISCRIMINATOR",
      AmmConfig: "AMM_CONFIG_DISCRIMINATOR",
      LpEscrowState: "LP_ESCROW_STATE_DISCRIMINATOR",
      SupportMintBadge: "SUPPORT_MINT_BADGE_DISCRIMINATOR",
      VerifiedHookRegistryEntry: "VERIFIED_HOOK_REGISTRY_DISCRIMINATOR",
    };

    for (const acc of json.accounts) {
      const rustStruct = stateStructs.get(acc.name);
      if (!rustStruct) throw new Error(`Missing Rust state struct ${acc.name}`);
      const expectedDisc = discMapRaw.get(discLookup[acc.name]);
      if (JSON.stringify(acc.discriminator) !== JSON.stringify(expectedDisc)) {
        throw new Error(`${label}.${acc.name} discriminator drift`);
      }
      if (acc.size !== rustStruct.totalSize) {
        throw new Error(`${label}.${acc.name} size drift: ${acc.size} vs ${rustStruct.totalSize}`);
      }
      let off = 0;
      const fields = acc.type.fields;
      if (fields.length !== rustStruct.fields.length) {
        throw new Error(`${label}.${acc.name} field count drift`);
      }
      for (let fIdx = 0; fIdx < fields.length; fIdx += 1) {
        const fSize = shankTypeSize(fields[fIdx].type, customSizes);
        const rf = rustStruct.fields[fIdx];
        if (off !== rf.offset || fSize !== rf.size) {
          throw new Error(`${label}.${acc.name}.${fields[fIdx].name} offset/size drift`);
        }
        off += fSize;
      }
    }

    for (const ty of json.types) {
      const rustStruct = stateStructs.get(ty.name);
      if (!rustStruct) throw new Error(`Missing Rust type struct ${ty.name}`);
      let off = 0;
      const fields = ty.type.fields;
      if (fields.length !== rustStruct.fields.length) {
        throw new Error(`${label}.types.${ty.name} field count drift`);
      }
      for (let fIdx = 0; fIdx < fields.length; fIdx += 1) {
        const fSize = shankTypeSize(fields[fIdx].type, customSizes);
        const rf = rustStruct.fields[fIdx];
        if (off !== rf.offset || fSize !== rf.size) {
          throw new Error(`${label}.types.${ty.name}.${fields[fIdx].name} offset/size drift`);
        }
        off += fSize;
      }
      if (off !== rustStruct.totalSize) {
        throw new Error(`${label}.types.${ty.name} size drift: ${off} vs ${rustStruct.totalSize}`);
      }
    }

    if (json.errors.length !== 53 || expectedErrors.length !== 53) {
      throw new Error(`${label}: expected 53 errors, found ${json.errors.length}`);
    }
    for (let eIdx = 0; eIdx < expectedErrors.length; eIdx += 1) {
      if (
        json.errors[eIdx].code !== expectedErrors[eIdx].code ||
        json.errors[eIdx].name !== expectedErrors[eIdx].name
      ) {
        throw new Error(`${label}: error[${eIdx}] drift`);
      }
    }
  }
}

function main() {
  const inputs = {
    universalJson: JSON.parse(readUtf8("idl/universal_amm.json")),
    escrowJson: JSON.parse(readUtf8("idl/lp_escrow.json")),
    abiInstructionsSrc: readUtf8("crates/amm-abi/src/instructions.rs"),
    abiStateSrc: readUtf8("crates/amm-abi/src/state.rs"),
    abiErrorSrc: readUtf8("crates/amm-abi/src/error.rs"),
    abiSeedsSrc: readUtf8("crates/amm-abi/src/seeds.rs"),
    universalIdlSrc: readUtf8("programs/universal-amm/src/idl.rs"),
    escrowIdlSrc: readUtf8("programs/lp-escrow/src/idl.rs"),
  };

  // 1. Positive verification on committed IDLs
  validateIdlBundle(inputs);

  // 2. Deliberate-mutation negative checks (each must fail closed)
  const clone = () => ({
    ...inputs,
    universalJson: structuredClone(inputs.universalJson),
    escrowJson: structuredClone(inputs.escrowJson),
  });

  // Mutation A: payload length drift
  const mutLen = clone();
  mutLen.universalJson.instructions.find((x) => x.name === "deposit").args.push({ name: "extra", type: "u8" });
  assert.throws(() => validateIdlBundle(mutLen), /drift/i);

  // Mutation B: field offset drift (swap u16 and u32 in initialize)
  const mutOffset = clone();
  const initArgs = mutOffset.universalJson.instructions.find((x) => x.name === "initialize").args;
  const tmp = initArgs[7];
  initArgs[7] = initArgs[9];
  initArgs[9] = tmp;
  assert.throws(() => validateIdlBundle(mutOffset), /offset\/size|layout drift/i);

  // Mutation C: discriminant drift
  const mutDisc = clone();
  mutDisc.universalJson.instructions.find((x) => x.name === "deposit").discriminant.value = 99;
  assert.throws(() => validateIdlBundle(mutDisc), /discriminant drift/i);

  // Mutation D: account role drift
  const mutRole = clone();
  mutRole.universalJson.instructions.find((x) => x.name === "deposit").accounts[0].isSigner = false;
  assert.throws(() => validateIdlBundle(mutRole), /role\/name drift/i);

  // Mutation E: program ID drift
  const mutProg = clone();
  mutProg.escrowJson.metadata.address = "11111111111111111111111111111111";
  assert.throws(() => validateIdlBundle(mutProg), /program ID drift/i);

  console.log("[OK] IDL/ABI drift check passed + all 5 deliberate-mutation negative checks failed closed.");
}

main();
