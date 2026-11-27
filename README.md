# Universal Solana Token-Pairing Protocol

Permissionless multi-curve Solana DEX and token-pairing engine engineered around zero-copy `no_std` **Pinocchio** smart contracts, a **Three-Tier SPL & Token-2022 Compatibility Firewall**, native single-transfer **Atomic Zap**, **Lock & Earn Fee Key NFT** liquidity escrow, wash-filtered **Yellowstone gRPC** indexing, and deterministic **Jupiter Metis** routing parity.

## Architecture & Monorepo Layout

```text
.
├── programs/
│   ├── universal-amm/      # Zero-copy no_std Pinocchio SBF multi-curve AMM engine
│   └── lp-escrow/          # Lock & Earn LP Escrow + vesting + Fee Key NFT SBF program
├── crates/
│   ├── amm-abi/            # Zero-dependency no_std zero-copy ABI & event/error contracts
│   ├── amm-math/           # Shared no_std checked u128/u256 CPMM, TransferFee & Zap math
│   ├── econ-bench/         # Reproducible direct-pair execution cost, IL & Metis benchmarks
│   ├── jupiter-amm/        # Zero-network Jupiter Metis Amm trait adapter
│   └── runtime-probes/     # LiteSVM & Agave empirical runtime/Token-2022 probe suite
├── cli/
│   └── emergency-exit/     # Sovereign non-custodial direct-RPC LP exit & rent sweep CLI
├── tests/
│   └── litesvm/            # LiteSVM integration & SBF binary execution parity tests
├── packages/
│   └── sdk/                # @universal-pair/sdk — Base58 homograph guard & client builders
├── services/
│   ├── indexer/            # @universal-pair/indexer — Yellowstone gRPC & anti-wash pipeline
│   └── api/                # @universal-pair/api — Rate-limited key proxy & metadata sanitizer
├── apps/
│   └── web/                # @universal-pair/web — 60s Pair Creation Wizard & Pair Terminal
├── Dockerfile.solana-verify # Deterministic container build for solana-verify hash parity
└── .github/workflows/ci.yml # Supply-chain audit, SBF/LiteSVM, TS workspace & verifiable build CI
```

## Core Engineering & Security Invariants

1. **Zero-Copy Pool-Local Execution (SIMD-0286 Ready):** Hot-path instructions (`swap`, `deposit`, `withdraw`, `zap`) run in `no_std` Pinocchio (`lazy_program_entrypoint!`, `no_allocator!`) with strictly pool-local fee and TWAP buffers—avoiding shared writable global accounts under Solana's 12M CU per-account block ceiling.
2. **Exact On-Chain / Off-Chain Math Parity:** Curve pricing, Token-2022 `TransferFeeConfig` forward/inverse taxes, and closed-form single-transfer Zap math share one `no_std` checked integer crate with strict pool-favoring rounding (`ceil` inputs, `floor` outputs) and internal tracked reserve accounting.
3. **Supply-Chain & Client Hardening:** All Cargo and npm dependencies are pinned to exact versions with committed lockfiles (`Cargo.lock`, `package-lock.json`) and audited in CI (`cargo audit`, `npm audit`). Upstream RPC, Jupiter, Birdeye, and simulation keys remain strictly server-side behind `services/api`, while `cli/emergency-exit` guarantees sovereign direct-RPC LP withdrawals independent of any hosted frontend.

## Prerequisites

- **Rust:** Stable toolchain (`rust-toolchain.toml`, MSRV `1.79` for SBF compatibility)
- **Solana / Agave SBF CLI:** `v2.1.22` (`cargo-build-sbf`)
- **Node.js & npm:** Node `>=22.0.0`, npm `>=10.0.0`
- **Docker:** Required only for reproducible `solana-verify` container builds

## Local Build & Verification

### Linux / macOS

```bash
# 1. Check and compile Rust workspace + SBF programs
cargo check --workspace --locked
cargo-build-sbf --manifest-path programs/universal-amm/Cargo.toml
cargo-build-sbf --manifest-path programs/lp-escrow/Cargo.toml

# 2. Run Rust unit tests + LiteSVM SBF integration smoke tests
cargo test --workspace --locked

# 3. Install and verify TypeScript workspaces & supply-chain audit
npm ci
npm run typecheck
npm test --workspaces
npm audit
```

### Windows (PowerShell)

On Windows PowerShell where script execution policy blocks `npm.ps1` and `cargo-build-sbf` expects `HOME`:

```powershell
# 1. Rust workspace check + SBF program build
cargo check --workspace --locked
$env:HOME = $env:USERPROFILE; cargo-build-sbf --manifest-path programs/universal-amm/Cargo.toml

# 2. Rust unit + LiteSVM SBF integration tests
cargo test --workspace --locked

# 3. TypeScript workspace tests & vulnerability audit
npm.cmd test --workspaces
npm.cmd audit
```

### Sovereign Emergency Exit CLI

```bash
cargo run -p emergency-exit -- --help
cargo run -p emergency-exit -- withdraw-lp --pool 11111111111111111111111111111111 --lp-amount 500000
```

## Reproducible `solana-verify` Pipeline

To produce deterministic SBF `.so` binaries and compute verifiable on-chain program hashes matching CI:

```bash
docker build -f Dockerfile.solana-verify -t universal-pair-verify .
docker run --rm universal-pair-verify
```

Compare the emitted `SOLANA_VERIFY_HASHES.txt` digest against a deployed program via:

```bash
solana-verify get-program-hash -u mainnet-beta <DEPLOYED_PROGRAM_PUBKEY>
```
