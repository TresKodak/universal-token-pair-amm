#!/usr/bin/env node
/**
 * TRE-29 Deterministic Shank-Compatible IDL & Codama (@solana/kit + Rust) SDK Generator.
 *
 * Reads explicit `idl-build` specification tables (`INSTRUCTION_SPECS`, `ACCOUNT_SPECS`,
 * `TYPE_SPECS`) in:
 *   - `programs/universal-amm/src/idl.rs`
 *   - `programs/lp-escrow/src/idl.rs`
 * Note: This is NOT `shank-cli` proc-macro extraction; it is a deterministic spec-table
 * Shank-compatible IDL & Codama generator cross-checked against `crates/amm-abi/src/*`
 * (preserving `#![no_std]` and MSRV `1.79` with zero proc-macro dependencies, and
 * further verified against compiled Rust types by `crates/amm-client/tests/idl_abi_parity.rs`).
 *
 * Emits canonical Shank-format IDL JSON under `idl/`, and renders Codama bindings into:
 *   - `packages/sdk/src/generated/` (`@solana/kit` TypeScript)
 *   - `crates/amm-client/src/generated/` (Rust)
 *
 * Deterministic: `npm run generate:sdk && git diff --exit-code` MUST pass with zero drift.
 */

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import * as n from "@codama/nodes";
import { renderVisitor as renderJs } from "@codama/renderers-js";
import { getRenderMapVisitor as getRustRenderMapVisitor } from "@codama/renderers-rust";
import { visit } from "@codama/visitors-core";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

function readUtf8(relPath) {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), "utf8");
}

function writeUtf8(relPath, content) {
  const fullPath = path.join(REPO_ROOT, relPath);
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  const normalized = content.replace(/\r\n/g, "\n");
  fs.writeFileSync(fullPath, normalized, "utf8");
}

function stripBalancedBlock(src, startIdx, openChar, closeChar) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = startIdx; i < src.length; i += 1) {
    const ch = src[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === openChar) {
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return src.slice(startIdx, i + 1);
      }
    }
  }
  throw new Error(`Unbalanced ${openChar}${closeChar} block starting at index ${startIdx}`);
}

function splitTopLevelItems(arrayBody, openChar = "{", closeChar = "}") {
  const items = [];
  let depth = 0;
  let inString = false;
  let escaped = false;
  let itemStart = -1;
  for (let i = 0; i < arrayBody.length; i += 1) {
    const ch = arrayBody[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === openChar) {
      if (depth === 0) {
        itemStart = i;
      }
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0 && itemStart !== -1) {
        items.push(arrayBody.slice(itemStart, i + 1));
        itemStart = -1;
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
    const val = raw.startsWith("0x") ? Number.parseInt(raw.slice(2), 16) : Number.parseInt(raw, 10);
    map.set(m[1], val);
  }
  return map;
}

function parseByteArrayConsts(src) {
  const map = new Map();
  const re = /pub\s+const\s+([A-Z0-9_]+)\s*:\s*\[u8;\s*8\]\s*=\s*\[([^\]]+)\]\s*;/g;
  for (const m of src.matchAll(re)) {
    const bytes = m[2]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => (s.startsWith("0x") ? Number.parseInt(s.slice(2), 16) : Number.parseInt(s, 10)));
    if (bytes.length === 8) {
      map.set(m[1], bytes);
    }
  }
  return map;
}

function parseProtocolErrors(errorRsSrc) {
  const enumStart = errorRsSrc.indexOf("pub enum ProtocolError {");
  if (enumStart === -1) {
    throw new Error("Could not locate `pub enum ProtocolError` in crates/amm-abi/src/error.rs");
  }
  const enumBlock = stripBalancedBlock(errorRsSrc, errorRsSrc.indexOf("{", enumStart), "{", "}");
  const lines = enumBlock.split(/\r?\n/);
  const errors = [];
  let pendingDocs = [];
  for (const line of lines) {
    const docMatch = line.match(/^\s*\/\/\/\s*(.+)$/);
    if (docMatch) {
      pendingDocs.push(docMatch[1].trim());
      continue;
    }
    const varMatch = line.match(/^\s*([A-Z][A-Za-z0-9]+)\s*=\s*(\d+)\s*,/);
    if (varMatch) {
      const name = varMatch[1];
      const code = Number.parseInt(varMatch[2], 10);
      const rawDoc = pendingDocs.join(" ");
      const msg =
        rawDoc
          .replace(/^`\d+`\s*\(`0x[0-9a-fA-F]+`\):\s*/, "")
          .trim()
          .replace(/"/g, "'")
          .replace(/\{0,1\}/g, "0_or_1") || name;
      errors.push({ code, name, msg });
      pendingDocs = [];
      continue;
    }
    if (!line.trim().startsWith("//")) {
      pendingDocs = [];
    }
  }
  if (errors.length !== 53) {
    throw new Error(`Expected 53 ProtocolError variants, found ${errors.length}`);
  }
  return errors;
}

function extractConstSliceBody(idlSrc, constName) {
  const marker = `pub const ${constName}:`;
  const idx = idlSrc.indexOf(marker);
  if (idx === -1) {
    return null;
  }
  const eqIdx = idlSrc.indexOf("= &[", idx);
  if (eqIdx === -1) {
    throw new Error(`Missing = &[ initializer for ${constName}`);
  }
  return stripBalancedBlock(idlSrc, eqIdx + 3, "[", "]");
}

function parseStringField(block, fieldName) {
  const m = block.match(new RegExp(`${fieldName}\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`));
  if (!m) {
    throw new Error(`Missing string field ${fieldName} in block:\n${block.slice(0, 180)}`);
  }
  return m[1].replace(/\\"/g, '"');
}

function parseBoolField(block, fieldName) {
  const m = block.match(new RegExp(`${fieldName}\\s*:\\s*(true|false)`));
  if (!m) {
    throw new Error(`Missing bool field ${fieldName} in block:\n${block.slice(0, 180)}`);
  }
  return m[1] === "true";
}

function parseNumberOrConstField(block, fieldName, constMap) {
  const m = block.match(new RegExp(`${fieldName}\\s*:\\s*([^,}\\n]+)`));
  if (!m) {
    throw new Error(`Missing field ${fieldName} in block:\n${block.slice(0, 180)}`);
  }
  const expr = m[1].trim();
  if (/^\d+$/.test(expr)) {
    return Number.parseInt(expr, 10);
  }
  if (constMap.has(expr)) {
    return constMap.get(expr);
  }
  throw new Error(`Unresolved expression "${expr}" for ${fieldName}`);
}

function parseFieldSpecs(sliceBlock) {
  const inner = sliceBlock.slice(1, -1);
  return splitTopLevelItems(inner, "{", "}").map((item) => ({
    name: parseStringField(item, "name"),
    ty: parseStringField(item, "ty"),
    defaultZeroBytes: parseNumberOrConstField(item, "default_zero_bytes", new Map()),
    docs: parseStringField(item, "docs"),
  }));
}

function parseInstructionSpecs(idlSrc, constMap, ixLenMap) {
  const body = extractConstSliceBody(idlSrc, "INSTRUCTION_SPECS");
  if (!body) {
    throw new Error("Missing INSTRUCTION_SPECS");
  }
  const items = splitTopLevelItems(body.slice(1, -1), "{", "}");
  return items.map((item) => {
    const name = parseStringField(item, "name");
    const discExpr = item.match(/discriminant\s*:\s*([A-Z0-9_]+)/)?.[1];
    if (!discExpr || !constMap.has(discExpr)) {
      throw new Error(`Unresolved discriminant in instruction ${name}`);
    }
    const discriminant = constMap.get(discExpr);

    const lenExpr = item.match(/payload_len\s*:\s*([A-Za-z0-9_:]+)/)?.[1];
    const lenKey = lenExpr?.replace("::LEN", "");
    if (!lenKey || !ixLenMap.has(lenKey)) {
      throw new Error(`Unresolved payload_len "${lenExpr}" for instruction ${name}`);
    }
    const payloadLen = ixLenMap.get(lenKey);

    const accountsIdx = item.indexOf("accounts:");
    const accountsSlice = stripBalancedBlock(item, item.indexOf("[", accountsIdx), "[", "]");
    const accounts = splitTopLevelItems(accountsSlice.slice(1, -1), "{", "}").map((acc) => ({
      index: parseNumberOrConstField(acc, "index", constMap),
      name: parseStringField(acc, "name"),
      isMut: parseBoolField(acc, "is_mut"),
      isSigner: parseBoolField(acc, "is_signer"),
      isOptionalSigner: parseBoolField(acc, "is_optional_signer"),
      isOptional: parseBoolField(acc, "is_optional"),
      desc: parseStringField(acc, "desc"),
    }));

    const argsIdx = item.indexOf("args:");
    const argsSlice = stripBalancedBlock(item, item.indexOf("[", argsIdx), "[", "]");
    const args = parseFieldSpecs(argsSlice);
    const docs = parseStringField(item, "docs");

    return { name, discriminant, payloadLen, accounts, args, docs };
  });
}

function parseAccountSpecs(idlSrc, discMap, sizeMap) {
  const body = extractConstSliceBody(idlSrc, "ACCOUNT_SPECS");
  if (!body) {
    return [];
  }
  const items = splitTopLevelItems(body.slice(1, -1), "{", "}");
  return items.map((item) => {
    const name = parseStringField(item, "name");
    const discExpr = item.match(/discriminator\s*:\s*([A-Za-z0-9_:]+)/)?.[1];
    const discKey = discExpr?.replace("::DISCRIMINATOR", "");
    const discriminator = discMap.get(discKey);
    if (!discriminator) {
      throw new Error(`Unresolved discriminator for account ${name}`);
    }
    const sizeExpr = item.match(/size\s*:\s*([A-Za-z0-9_:]+)/)?.[1];
    const sizeKey = sizeExpr?.replace("::LEN", "");
    const size = sizeMap.get(sizeKey);
    if (!size) {
      throw new Error(`Unresolved size for account ${name}`);
    }
    const fieldsIdx = item.indexOf("fields:");
    const fieldsSlice = stripBalancedBlock(item, item.indexOf("[", fieldsIdx), "[", "]");
    const fields = parseFieldSpecs(fieldsSlice);
    const docs = parseStringField(item, "docs");
    return { name, discriminator, size, fields, docs };
  });
}

function parseTypeSpecs(idlSrc, sizeMap) {
  const body = extractConstSliceBody(idlSrc, "TYPE_SPECS");
  if (!body) {
    return [];
  }
  const items = splitTopLevelItems(body.slice(1, -1), "{", "}");
  return items.map((item) => {
    const name = parseStringField(item, "name");
    const size = sizeMap.get(name);
    if (!size) {
      throw new Error(`Unresolved size for type ${name}`);
    }
    const fieldsIdx = item.indexOf("fields:");
    const fieldsSlice = stripBalancedBlock(item, item.indexOf("[", fieldsIdx), "[", "]");
    const fields = parseFieldSpecs(fieldsSlice);
    const docs = parseStringField(item, "docs");
    return { name, size, fields, docs };
  });
}

function shankTypeForField(ty) {
  if (ty === "pubkey") {
    return "publicKey";
  }
  const arrMatch = ty.match(/^\[([A-Za-z0-9_]+);\s*(\d+)\]$/);
  if (arrMatch) {
    return { array: [shankTypeForField(arrMatch[1]), Number.parseInt(arrMatch[2], 10)] };
  }
  if (["u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128", "bool"].includes(ty)) {
    return ty;
  }
  return { defined: ty };
}

function codamaTypeForField(ty) {
  if (ty === "pubkey") {
    return n.publicKeyTypeNode();
  }
  const arrMatch = ty.match(/^\[([A-Za-z0-9_]+);\s*(\d+)\]$/);
  if (arrMatch) {
    return n.arrayTypeNode(
      codamaTypeForField(arrMatch[1]),
      n.fixedCountNode(Number.parseInt(arrMatch[2], 10)),
    );
  }
  if (["u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128"].includes(ty)) {
    return n.numberTypeNode(ty);
  }
  return n.definedTypeLinkNode(camelCase(ty));
}

function camelCase(str) {
  return str.charAt(0).toLowerCase() + str.slice(1);
}

function fieldByteSize(ty, typeSizes) {
  if (ty === "pubkey") return 32;
  if (ty === "u8" || ty === "i8" || ty === "bool") return 1;
  if (ty === "u16" || ty === "i16") return 2;
  if (ty === "u32" || ty === "i32") return 4;
  if (ty === "u64" || ty === "i64") return 8;
  if (ty === "u128" || ty === "i128") return 16;
  const arrMatch = ty.match(/^\[([A-Za-z0-9_]+);\s*(\d+)\]$/);
  if (arrMatch) {
    return fieldByteSize(arrMatch[1], typeSizes) * Number.parseInt(arrMatch[2], 10);
  }
  if (typeSizes.has(ty)) {
    return typeSizes.get(ty);
  }
  throw new Error(`Unknown type size for "${ty}"`);
}

function buildShankIdlJson(programName, address, spec, errors) {
  return {
    version: "0.1.0",
    name: programName,
    instructions: spec.instructions.map((ix) => ({
      name: ix.name,
      accounts: ix.accounts.map((acc) => ({
        name: acc.name,
        isMut: acc.isMut,
        isSigner: acc.isSigner,
        ...(acc.isOptionalSigner ? { isOptionalSigner: true } : {}),
        ...(acc.isOptional ? { isOptional: true } : {}),
        desc: acc.desc,
      })),
      args: ix.args.map((arg) => ({
        name: arg.name,
        type: shankTypeForField(arg.ty),
      })),
      discriminant: {
        type: "u8",
        value: ix.discriminant,
      },
      docs: [ix.docs],
    })),
    accounts: spec.accounts.map((acc) => ({
      name: acc.name,
      discriminator: acc.discriminator,
      size: acc.size,
      type: {
        kind: "struct",
        fields: acc.fields.map((f) => ({
          name: f.name,
          type: shankTypeForField(f.ty),
        })),
      },
      docs: [acc.docs],
    })),
    types: spec.types.map((t) => ({
      name: t.name,
      type: {
        kind: "struct",
        fields: t.fields.map((f) => ({
          name: f.name,
          type: shankTypeForField(f.ty),
        })),
      },
      docs: [t.docs],
    })),
    errors: errors.map((e) => ({
      code: e.code,
      name: e.name,
      msg: e.msg,
    })),
    metadata: {
      origin: "shank",
      address,
      binaryVersion: "0.1.0",
    },
  };
}

function buildCodamaProgramNode(programName, address, spec, errors, ixRenameMap = new Map()) {
  const instructionNodes = spec.instructions.map((ix) => {
    const mappedName = ixRenameMap.get(ix.name) ?? ix.name;
    return n.instructionNode({
      name: mappedName,
      docs: [ix.docs],
      discriminators: [n.fieldDiscriminatorNode("discriminant", 0)],
      accounts: ix.accounts.map((acc) =>
        n.instructionAccountNode({
          name: acc.name,
          isWritable: acc.isMut,
          isSigner: acc.isOptionalSigner ? "either" : acc.isSigner,
          isOptional: acc.isOptional,
          docs: [acc.desc],
        }),
      ),
      arguments: [
        n.instructionArgumentNode({
          name: "discriminant",
          type: n.numberTypeNode("u8"),
          defaultValue: n.numberValueNode(ix.discriminant),
          defaultValueStrategy: "omitted",
          docs: [`Instruction opcode 0x${ix.discriminant.toString(16).padStart(2, "0").toUpperCase()}`],
        }),
        ...ix.args.map((arg) => {
          const argType = codamaTypeForField(arg.ty);
          if (arg.defaultZeroBytes > 0) {
            return n.instructionArgumentNode({
              name: arg.name,
              type: argType,
              defaultValue: n.arrayValueNode(
                Array.from({ length: arg.defaultZeroBytes }, () => n.numberValueNode(0)),
              ),
              defaultValueStrategy: "optional",
              docs: [arg.docs],
            });
          }
          return n.instructionArgumentNode({
            name: arg.name,
            type: argType,
            docs: [arg.docs],
          });
        }),
      ],
    });
  });

  const accountNodes = spec.accounts.map((acc) =>
    n.accountNode({
      name: camelCase(acc.name),
      size: acc.size,
      docs: [acc.docs],
      discriminators: [n.fieldDiscriminatorNode("discriminator", 0)],
      data: n.structTypeNode(
        acc.fields.map((f) => {
          const fType = codamaTypeForField(f.ty);
          if (f.name === "discriminator") {
            return n.structFieldTypeNode({
              name: f.name,
              type: fType,
              defaultValue: n.arrayValueNode(
                acc.discriminator.map((b) => n.numberValueNode(b)),
              ),
              defaultValueStrategy: "omitted",
              docs: [f.docs],
            });
          }
          return n.structFieldTypeNode({
            name: f.name,
            type: fType,
            docs: [f.docs],
          });
        }),
      ),
    }),
  );

  const definedTypeNodes = spec.types.map((t) =>
    n.definedTypeNode({
      name: camelCase(t.name),
      docs: [t.docs],
      type: n.structTypeNode(
        t.fields.map((f) =>
          n.structFieldTypeNode({
            name: f.name,
            type: codamaTypeForField(f.ty),
            docs: [f.docs],
          }),
        ),
      ),
    }),
  );

  const errorNodes = errors.map((e) =>
    n.errorNode({
      name: e.name,
      code: e.code,
      message: e.msg,
    }),
  );

  return n.programNode({
    name: programName,
    publicKey: address,
    version: "0.1.0",
    instructions: instructionNodes,
    accounts: accountNodes,
    definedTypes: definedTypeNodes,
    errors: errorNodes,
  });
}

function verifySizes(spec, typeSizes) {
  for (const ix of spec.instructions) {
    const argBytes = ix.args.reduce((sum, a) => sum + fieldByteSize(a.ty, typeSizes), 0);
    const total = 1 + argBytes;
    if (total !== ix.payloadLen) {
      throw new Error(
        `Wire size mismatch for instruction ${ix.name}: fields sum to ${total}B, expected ${ix.payloadLen}B`,
      );
    }
  }
  for (const t of spec.types) {
    const sum = t.fields.reduce((acc, f) => acc + fieldByteSize(f.ty, typeSizes), 0);
    if (sum !== t.size) {
      throw new Error(`Type size mismatch for ${t.name}: fields sum to ${sum}B, expected ${t.size}B`);
    }
  }
  for (const a of spec.accounts) {
    const sum = a.fields.reduce((acc, f) => acc + fieldByteSize(f.ty, typeSizes), 0);
    if (sum !== a.size) {
      throw new Error(`Account size mismatch for ${a.name}: fields sum to ${sum}B, expected ${a.size}B`);
    }
  }
}

function listFilesRecursive(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFilesRecursive(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

function rustAbiFieldSize(ty) {
  const clean = ty.trim();
  if (clean === "PubkeyBytes" || clean === "pubkey") return 32;
  if (clean === "u8" || clean === "i8" || clean === "bool") return 1;
  if (clean === "u16" || clean === "i16") return 2;
  if (clean === "u32" || clean === "i32") return 4;
  if (clean === "u64" || clean === "i64") return 8;
  if (clean === "u128" || clean === "i128" || clean === "U128Le" || clean === "I128Le") return 16;
  const arr = clean.match(/^\[([A-Za-z0-9_]+)\s*;\s*(\d+)\]$/);
  if (arr) {
    return rustAbiFieldSize(arr[1]) * Number.parseInt(arr[2], 10);
  }
  throw new Error(`Unsupported Rust ABI field type in crates/amm-abi/src/instructions.rs: "${ty}"`);
}

function parseInstructionLenMap(abiInstructionsSrc) {
  const structSizes = new Map();
  const structRe = /pub\s+struct\s+([A-Za-z0-9_]+Ix)\s*\{/g;
  for (const m of abiInstructionsSrc.matchAll(structRe)) {
    const name = m[1];
    const openBrace = abiInstructionsSrc.indexOf("{", m.index);
    const block = stripBalancedBlock(abiInstructionsSrc, openBrace, "{", "}");
    const body = block.slice(1, -1);
    let total = 0;
    for (const rawLine of body.split(/\r?\n/)) {
      const line = rawLine.replace(/\/\/.*$/, "").trim();
      if (!line) continue;
      const fieldMatch = line.match(/^pub\s+[a-z0-9_]+\s*:\s*([^,]+),$/);
      if (!fieldMatch) {
        throw new Error(`Unrecognized field in ${name}: "${line}"`);
      }
      total += rustAbiFieldSize(fieldMatch[1]);
    }
    structSizes.set(name, total);
  }

  const lenMap = new Map();
  const implRe = /impl\s+([A-Za-z0-9_]+Ix)\s*\{/g;
  for (const m of abiInstructionsSrc.matchAll(implRe)) {
    const name = m[1];
    const openBrace = abiInstructionsSrc.indexOf("{", m.index);
    const block = stripBalancedBlock(abiInstructionsSrc, openBrace, "{", "}");
    const lenMatch = block.match(/pub\s+const\s+LEN\s*:\s*usize\s*=\s*(\d+)\s*;/);
    if (!lenMatch) continue;
    const declaredLen = Number.parseInt(lenMatch[1], 10);
    const computedLen = structSizes.get(name);
    if (computedLen === undefined) {
      throw new Error(`Missing struct definition for ${name} in crates/amm-abi/src/instructions.rs`);
    }
    if (computedLen !== declaredLen) {
      throw new Error(
        `Struct field size mismatch for ${name}: fields sum to ${computedLen}B, LEN=${declaredLen}B`,
      );
    }
    lenMap.set(name, declaredLen);
    lenMap.set(`amm_abi::${name}`, declaredLen);
  }

  if (lenMap.size === 0) {
    throw new Error("Failed to derive any instruction lengths from crates/amm-abi/src/instructions.rs");
  }
  return lenMap;
}

async function main() {
  const abiInstructionsSrc = readUtf8("crates/amm-abi/src/instructions.rs");
  const abiStateSrc = readUtf8("crates/amm-abi/src/state.rs");
  const abiErrorSrc = readUtf8("crates/amm-abi/src/error.rs");

  const constMap = parseConstMap(abiInstructionsSrc);
  const discMapRaw = parseByteArrayConsts(abiStateSrc);
  const discMap = new Map([
    ["PoolState", discMapRaw.get("POOL_STATE_DISCRIMINATOR")],
    ["AmmConfig", discMapRaw.get("AMM_CONFIG_DISCRIMINATOR")],
    ["LpEscrowState", discMapRaw.get("LP_ESCROW_STATE_DISCRIMINATOR")],
    ["SupportMintBadge", discMapRaw.get("SUPPORT_MINT_BADGE_DISCRIMINATOR")],
    ["VerifiedHookRegistryEntry", discMapRaw.get("VERIFIED_HOOK_REGISTRY_DISCRIMINATOR")],
  ]);

  const stateConsts = parseConstMap(abiStateSrc);
  const sizeMap = new Map([
    ["PoolState", stateConsts.get("POOL_STATE_SIZE")],
    ["AmmConfig", stateConsts.get("AMM_CONFIG_SIZE")],
    ["LpEscrowState", stateConsts.get("LP_ESCROW_STATE_SIZE")],
    ["SupportMintBadge", stateConsts.get("SUPPORT_MINT_BADGE_SIZE")],
    ["VerifiedHookRegistryEntry", stateConsts.get("VERIFIED_HOOK_REGISTRY_SIZE")],
    ["TwapObservation", stateConsts.get("TWAP_OBSERVATION_SIZE")],
    ["TwapExtension", stateConsts.get("TWAP_EXTENSION_SIZE")],
  ]);

  const ixLenMap = parseInstructionLenMap(abiInstructionsSrc);

  const errors = parseProtocolErrors(abiErrorSrc);

  const universalAmmIdlSrc = readUtf8("programs/universal-amm/src/idl.rs");
  const lpEscrowIdlSrc = readUtf8("programs/lp-escrow/src/idl.rs");

  const universalAddress = universalAmmIdlSrc.match(
    /pub\s+const\s+PROGRAM_ADDRESS\s*:\s*&str\s*=\s*"([^"]+)"/,
  )?.[1];
  const escrowAddress = lpEscrowIdlSrc.match(
    /pub\s+const\s+PROGRAM_ADDRESS\s*:\s*&str\s*=\s*"([^"]+)"/,
  )?.[1];
  if (!universalAddress || !escrowAddress) {
    throw new Error("Missing PROGRAM_ADDRESS in idl.rs");
  }

  const universalSpec = {
    instructions: parseInstructionSpecs(universalAmmIdlSrc, constMap, ixLenMap),
    accounts: parseAccountSpecs(universalAmmIdlSrc, discMap, sizeMap),
    types: parseTypeSpecs(universalAmmIdlSrc, sizeMap),
  };
  verifySizes(universalSpec, sizeMap);

  const escrowSpec = {
    instructions: parseInstructionSpecs(lpEscrowIdlSrc, constMap, ixLenMap),
    accounts: parseAccountSpecs(lpEscrowIdlSrc, discMap, sizeMap),
    types: parseTypeSpecs(lpEscrowIdlSrc, sizeMap),
  };
  verifySizes(escrowSpec, sizeMap);

  const universalShankJson = buildShankIdlJson("universal_amm", universalAddress, universalSpec, errors);
  const escrowShankJson = buildShankIdlJson("lp_escrow", escrowAddress, escrowSpec, errors);

  writeUtf8("idl/universal_amm.json", `${JSON.stringify(universalShankJson, null, 2)}\n`);
  writeUtf8("idl/lp_escrow.json", `${JSON.stringify(escrowShankJson, null, 2)}\n`);

  const universalCodama = buildCodamaProgramNode(
    "universalAmm",
    universalAddress,
    universalSpec,
    errors,
    new Map([["claimLockedFee", "claimLockedFeePool"]]),
  );
  const escrowCodama = buildCodamaProgramNode(
    "lpEscrow",
    escrowAddress,
    escrowSpec,
    errors,
    new Map([["collectExcessLamports", "collectEscrowExcessLamports"]]),
  );

  const root = n.rootNode(universalCodama, [escrowCodama]);

  const tsSdkRoot = path.join(REPO_ROOT, "packages", "sdk");
  await visit(
    root,
    renderJs(tsSdkRoot, {
      generatedFolder: "src/generated",
      deleteFolderBeforeRendering: true,
      formatCode: true,
      importExtension: "js",
      kitImportStrategy: "rootOnly",
      syncPackageJson: false,
    }),
  );

  const rustCrateRoot = path.join(REPO_ROOT, "crates", "amm-client");
  const rustGeneratedDir = path.join(rustCrateRoot, "src", "generated");
  fs.rmSync(rustGeneratedDir, { recursive: true, force: true });
  const rustRenderMap = visit(
    root,
    getRustRenderMapVisitor({
      anchorTraits: false,
    }),
  );
  for (const [relFile, fragment] of rustRenderMap) {
    const targetPath = path.join(rustGeneratedDir, relFile);
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, fragment.content.replace(/\r\n/g, "\n"), "utf8");
  }

  // Format generated Rust deterministically via rustfmt when installed, and normalize LF.
  const rustFiles = listFilesRecursive(rustGeneratedDir).filter((f) => f.endsWith(".rs")).sort();
  if (rustFiles.length > 0) {
    const fmt = spawnSync("rustfmt", ["--edition", "2021", ...rustFiles], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    if (fmt.error && fmt.error.code !== "ENOENT") {
      throw fmt.error;
    }
    if (fmt.status && fmt.status !== 0) {
      throw new Error(`rustfmt failed: ${fmt.stderr}`);
    }
    for (const file of rustFiles) {
      const text = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
      fs.writeFileSync(file, text, "utf8");
    }
  }

  // Normalize LF on generated TS files too for cross-OS determinism.
  const tsGeneratedDir = path.join(tsSdkRoot, "src", "generated");
  for (const file of listFilesRecursive(tsGeneratedDir)) {
    if (file.endsWith(".ts")) {
      const text = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
      fs.writeFileSync(file, text, "utf8");
    }
  }

  console.log(
    `[OK] Generated idl/universal_amm.json (${universalSpec.instructions.length} ixs), ` +
      `idl/lp_escrow.json (${escrowSpec.instructions.length} ixs), ` +
      `packages/sdk/src/generated (${listFilesRecursive(tsGeneratedDir).length} files), ` +
      `crates/amm-client/src/generated (${rustFiles.length} files).`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
