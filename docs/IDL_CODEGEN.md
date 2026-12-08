# IDL & SDK Codegen Architecture

## Overview

The Universal Token-Pairing Protocol (`universal-amm` and `lp-escrow`) uses a **deterministic, zero-proc-macro Shank-compatible IDL and Codama SDK pipeline** (`scripts/generate-sdk.mjs`).

> [!IMPORTANT]
> `scripts/generate-sdk.mjs` is **not** `shank-cli` proc-macro extraction. It is a deterministic specification-table Shank-compatible IDL and Codama generator cross-checked against `crates/amm-abi`, paired with compiled Rust ABI parity tests (`crates/amm-client/tests/idl_abi_parity.rs`).

## Why Spec-Table + Compiled ABI Verification Instead of `shank-cli`

Both on-chain programs (`programs/universal-amm` and `programs/lp-escrow`) are pure `#![no_std]` Pinocchio SBF crates with `no_allocator!`, `rust-version = "1.79"`, and zero external dependencies beyond `pinocchio`, `amm-abi`, and `amm-math`. Avoiding `shank` / `borsh` proc-macro dependencies inside the program crates preserves:

1. **Zero proc-macro / allocator surface in SBF builds** (`cargo-build-sbf` never compiles `idl.rs`, which is gated behind `#[cfg(feature = "idl-build")]`).
2. **MSRV `1.79` compatibility** across the core protocol crates.
3. **Byte-for-byte deterministic generation** across Linux, macOS, and Windows (LF-normalized outputs; `npm run generate:sdk && git diff --exit-code`).

## Source of Truth & Generation Pipeline

1. **Wire & State ABI (`crates/amm-abi`)**:
   - Instruction opcodes, `#[repr(C)]` payload structs, `LEN` constants, and `ACCOUNTS_LEN_*` constants live in `crates/amm-abi/src/instructions.rs`.
   - Zero-copy `#[repr(C)]` account layouts, 8-byte discriminators, and sizes live in `crates/amm-abi/src/state.rs`.
   - All 53 `ProtocolError` variants (`6000..=6077`) live in `crates/amm-abi/src/error.rs`.
2. **Program IDL Specification Tables (`programs/*/src/idl.rs`)**:
   - `programs/universal-amm/src/idl.rs` and `programs/lp-escrow/src/idl.rs` define `PROGRAM_ADDRESS`, `INSTRUCTION_SPECS`, `ACCOUNT_SPECS`, and `TYPE_SPECS` locked with compile-time assertions against `amm_abi`.
3. **Generator (`scripts/generate-sdk.mjs`)**:
   - Derives instruction payload lengths directly from `crates/amm-abi/src/instructions.rs` (struct field sums cross-checked against `impl ...Ix { pub const LEN }`), never from hardcoded length tables.
   - Emits canonical Shank-format JSON IDLs (`idl/universal_amm.json`, `idl/lp_escrow.json`).
   - Renders Codama `@solana/kit` TypeScript bindings (`packages/sdk/src/generated/`) and Codama Rust bindings (`crates/amm-client/src/generated/`).

## ABI Drift Detection

Drift between `idl/*.json`, `programs/*/src/idl.rs`, generated SDKs, and the compiled Rust ABI is blocked at two layers:

1. **Compiled Rust ABI Parity (`crates/amm-client/tests/idl_abi_parity.rs`)**:
   - Runs under `cargo test --workspace --locked`.
   - Parses `idl/universal_amm.json` and `idl/lp_escrow.json` and verifies against compiled `amm_abi`, `universal_amm`, and `lp_escrow`:
     - Program IDs (`universal_amm::ID`, `lp_escrow::ID`)
     - Every instruction discriminant, `core::mem::size_of::<...Ix>()`, every argument field's `core::mem::offset_of!` and type width, and account counts/order/`isMut`/`isSigner`
     - Every account's 8-byte discriminator, `core::mem::size_of`, and every field's `core::mem::offset_of!` and width (plus `TwapObservation` / `TwapExtension`)
     - All 53 `ProtocolError` codes and names
   - Includes deliberate-mutation negative tests (mutating payload length, field offset, discriminant, account role, and program ID in temporary copies) proving each drift class fails closed.
2. **Workspace IDL Drift Gate (`npm run test:idl-drift` / `scripts/test-idl-drift.mjs`)**:
   - Cross-checks committed `idl/*.json` against `crates/amm-abi` and `programs/*/src/idl.rs`, verifies zero codegen drift, and runs deliberate-mutation checks.

## Regenerating & Verifying

```bash
npm run generate:sdk
git diff --exit-code
npm run test:idl-drift
cargo test --workspace --locked
```
