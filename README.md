# Universal Solana Token-Pairing Protocol (`universal-pair-protocol`)

Open-source on-chain Solana protocol, deterministic client SDKs, Jupiter Metis adapter, and sovereign emergency withdrawal CLI for permissionless bilateral token pairing across SPL Token and Token-2022.

## Public Repository Layout

```text
.
├── programs/
│   ├── universal-amm/         # Zero-copy no_std Pinocchio SBF CPMM + Atomic Zap + Firewall
│   └── lp-escrow/             # Lock & Earn LP Escrow + vesting + Fee Key NFT SBF program
├── crates/
│   ├── amm-abi/               # Zero-dependency no_std zero-copy ABI & event/error contracts
│   ├── amm-math/              # Shared no_std checked u128/u256 CPMM, TransferFee & Zap math
│   ├── amm-client/            # Codama-generated Rust client & v0/v1 transaction builders
│   ├── econ-bench/            # Reproducible direct-pair execution cost, IL & Metis benchmarks
│   ├── jupiter-amm/           # SDK-agnostic core + forkable jupiter-amm-interface v0.6.1 adapter
│   └── runtime-probes/        # LiteSVM & Agave empirical runtime/Token-2022 probe suite
├── cli/
│   └── emergency-exit/        # Sovereign non-custodial direct-RPC LP exit & rent sweep CLI
├── idl/                       # Deterministic Shank IDLs (universal_amm.json, lp_escrow.json)
├── packages/
│   └── sdk/                   # @universal-pair/sdk — Codama @solana/kit TypeScript SDK
├── scripts/
│   └── generate-sdk.mjs       # Deterministic Shank + Codama SDK generator
├── tests/
│   └── litesvm/               # LiteSVM integration & SBF binary execution parity tests
├── docs/
│   └── INTEGRATION.md         # Jupiter Metis / Ultra integration guide & solana-verify hashes
├── Dockerfile.solana-verify   # Deterministic container build for solana-verify hash parity
└── .github/workflows/ci.yml   # Supply-chain audit, SBF/LiteSVM, SDK codegen & verifiable build CI
```

## Core Engineering & Security Invariants

1. **Zero-Copy Pool-Local Execution (SIMD-0286 Ready):** Hot-path instructions (`swap`, `deposit`, `withdraw`, `zap`) run in `no_std` Pinocchio (`lazy_program_entrypoint!`, `no_allocator!`) with strictly pool-local fee and TWAP buffers—avoiding shared writable global accounts under Solana's 12M CU per-account block ceiling.
2. **Exact On-Chain / Off-Chain Math Parity:** Curve pricing, Token-2022 `TransferFeeConfig` forward/inverse taxes, and closed-form single-transfer Zap math share `crates/amm-math` with strict pool-favoring rounding (`ceil` inputs, `floor` outputs) and internal tracked reserve accounting.
3. **Sovereign Non-Custodial Exit & Verifiable Builds:** All Cargo and npm dependencies are exact-pinned (`Cargo.lock`, `package-lock.json`) and audited in CI (`cargo audit`, `npm audit`). `cli/emergency-exit` enables direct-RPC LP withdrawal independent of any hosted frontend.

## Prerequisites

- **Rust:** Stable toolchain (`rust-toolchain.toml`, MSRV `1.79` for SBF compatibility)
- **Solana / Agave SBF CLI:** `v2.1.22` (`cargo-build-sbf`)
- **Node.js & npm:** Node `>=22.0.0`, npm `>=10.0.0`
- **Docker:** Required for `jupiter-amm-interface v0.6.1` Linux parity tests and reproducible `solana-verify` container builds

## Local Build & Verification

### Linux / macOS

```bash
# 1. Check and compile Rust workspace + SBF programs
cargo check --workspace --locked
cargo-build-sbf --manifest-path programs/universal-amm/Cargo.toml -- --locked
cargo-build-sbf --manifest-path programs/lp-escrow/Cargo.toml -- --locked

# 2. Run Rust unit tests + LiteSVM SBF integration tests
cargo test --workspace --locked

# 3. Install, verify SDK codegen, and run TypeScript SDK tests
npm ci
npm run generate:sdk && git diff --exit-code
npm run typecheck
npm test --workspaces
npm audit --audit-level=low
```

### Windows (PowerShell)

```powershell
# 1. Rust workspace check + SBF program build
cargo check --workspace --locked
$env:HOME = $env:USERPROFILE
cargo-build-sbf --manifest-path programs/universal-amm/Cargo.toml -- --locked
cargo-build-sbf --manifest-path programs/lp-escrow/Cargo.toml -- --locked

# 2. Rust unit + LiteSVM SBF integration tests
cargo test --workspace --locked

# 3. TypeScript SDK codegen, tests & vulnerability audit
npm.cmd ci
npm.cmd run generate:sdk
npm.cmd typecheck
npm.cmd test --workspaces
npm.cmd audit --audit-level=low
```

### Sovereign Emergency Exit CLI

```bash
cargo run -p emergency-exit -- --help
cargo run -p emergency-exit -- withdraw-lp --pool 11111111111111111111111111111111 --lp-amount 500000
```

## Reproducible `solana-verify` Pipeline

```bash
docker build -f Dockerfile.solana-verify -t universal-pair-verify .
docker run --rm universal-pair-verify
```

Compare the emitted `SOLANA_VERIFY_HASHES.txt` digest against a deployed program via:

```bash
solana-verify get-program-hash -u mainnet-beta <DEPLOYED_PROGRAM_PUBKEY>
```
