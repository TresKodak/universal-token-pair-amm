# Universal Pair — Jupiter Metis / Ultra `Amm` Integration Guide (`INTEGRATION.md`)

**Issue:** `TRE-30` (`REQ-MATH-006`, `REQ-ECO-002`, `REQ-ECO-003`)  
**DEX Label:** `"Universal Pair"`  
**Interface Target:** `jupiter-amm-interface = "=0.6.1"` (forkable Rust adapter)  
**Shared Math Core:** `crates/amm-math` (`#![no_std]`, zero floats, exact 1-base-unit parity)  

---

## 1. Architecture & Type-Bridge Isolation

To keep the root Cargo workspace (`litesvm = "=0.9.1"`, `rustc 1.93.0`) 100% Windows-MSVC clean with zero `openssl-sys` or Solana v2/v3/v4 conflicts (`docs/RUNTIME_VALIDATION.md` §4.1–§4.3), the integration uses a two-layer **Zero-Copy Type Bridge**:

1. **SDK-Agnostic Core (`crates/jupiter-amm` — `UniversalAmmCore`):**
   - Operates purely over `[u8; 32]` keys (`RawKey`), `BridgeAccountMeta`, `BridgeClockRef`, `crates/amm-abi`, and `crates/amm-math`.
   - Zero network calls anywhere inside `UniversalAmmCore`.
   - Deserializes zero-copy `PoolState` (`512` B lean / `1,152` B extended TWAP), verifies vault solvency (`raw_vault.amount >= pool.vault_{0,1}_amount`), and parses Token-2022 mint TLV extensions (`TransferFeeConfig` both `older` and `newer` epoch schedules, `Pausable`, `TransferHook`, `InterestBearingConfig`/`ScaledUiAmount` mutual exclusion) inside `update_from_accounts()`.
   - Executes pure deterministic `amm-math` (`swap_base_input_with_transfer_fees` / `swap_base_output_with_transfer_fees`) inside `quote()` using `BridgeClockRef` (`epoch` for `TransferFeeConfig` schedule selection, `unix_timestamp` for `open_time` activation).
   - Implements strict Ed25519 signature verification for Jupiter's optional frontend signer (`sighWH8KaiT7QhtV4w29ReVF8kG6D5yG3EQP1KYyGVF`) over serialized legacy/v0 transaction message bytes (`verify_jupiter_frontend_signer_in_tx` / `verify_jupiter_frontend_signature`), rejecting naive non-signer account-key presence attacks.

2. **Forkable `jupiter-amm-interface` v0.6.1 Wrapper (`crates/jupiter-amm/jupiter-adapter` — `UniversalPairAmm`):**
   - Isolated standalone Cargo workspace (`[workspace]` + committed `crates/jupiter-amm/jupiter-adapter/Cargo.lock` pinned to `jupiter-amm-interface = "=0.6.1"`, `solana-account-decoder = "=2.3.13"`, `solana-pubkey = "=2.4.0"`, and `litesvm = "=0.7.1"`).
   - Implements `jupiter_amm_interface::Amm` over `UniversalAmmCore`:
     - `label() -> "Universal Pair"`
     - `supports_exact_out() -> true` (`SwapBaseOut` `0x04`)
     - `has_dynamic_accounts() -> bool` (`true` when `token_program_flags & 0x30 != 0` or mint has active/updatable `TransferHook`)
     - `get_accounts_len() -> 13` (plus resolved dynamic `TransferHook` extra accounts; avoids the `32`-account default penalty)
     - `is_active() -> bool`: enforces `PoolState.status` `(s & 0x0C) == 0` (`!DISABLE_SWAP && !EMERGENCY_WITHDRAW_ONLY`) and `(s & 0xF0) == 0`, `clock_ref.unix_timestamp >= pool.open_time`, `reentrancy_lock == 0`, vault solvency, non-paused mints, and positive effective reserves.
     - `MemoTransfer` (`ext = 8`) awareness: `UniversalAmmCore::register_destination_account` (or explicit `destination_requires_memo` / `referral_requires_memo` flags) appends read-only `SPL_MEMO_PROGRAM_ID` (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) as the trailing account after fixed + optional referral + optional `TransferHook` accounts.

> **Upstream `Swap` Enum Note (`jupiter-amm-interface` `0.6.1`):**  
> Upstream `jupiter-amm-interface = 0.6.1` defines a closed `Swap` enum without a `UniversalPair` variant. Until Jupiter's onboarding PR (`TRE-40`) adds `Swap::UniversalPair` in `jup-ag/jupiter-amm-interface`, `UniversalPairAmm::get_swap_and_account_metas` returns `Swap::RaydiumCP` alongside the exact Universal Pair `account_metas`, while `UniversalPairAmm::get_universal_swap_instruction` produces the direct executable `universal-amm` `Instruction` with the `SwapBaseInIx` / `SwapBaseOutIx` 24-byte LE wire payload.

---

## 2. Account Dependencies & SIMD-0286 Concurrency Layout

### 2.1 Accounts Requested by `Amm::get_accounts_to_update()`
1. `pool_state` (`PoolState` — `512` B lean or `1,152` B with 16-slot TWAP)
2. `token_0_vault` (Token / Token-2022 vault for vault solvency verification)
3. `token_1_vault` (Token / Token-2022 vault for vault solvency verification)
4. `token_0_mint` (SPL / Token-2022 mint TLV parsing: `TransferFeeConfig`, `Pausable`, `TransferHook`, UI multipliers)
5. `token_1_mint` (SPL / Token-2022 mint TLV parsing)
6. *(Optional dynamic)* `PDA(["extra-account-metas", token_{0,1}_mint], hook_program_id)` when a mint has an active/updatable Tier-2 `TransferHook`.

### 2.2 Swap Instruction Account Order (`SwapBaseIn` `0x03` & `SwapBaseOut` `0x04`)
Zero shared global write locks (`AmmConfig`, `pool_authority`, `event_authority`, token programs, mints, and `SPL_MEMO_PROGRAM_ID` are strictly read-only per `SPEC.md` §1.2):

| Index | Writable | Signer | Account | Notes |
| :---: | :---: | :---: | :--- | :--- |
| `0` | No | **Yes** | `token_transfer_authority` (`payer`) | Trader authority |
| `1` | No | No | `pool_authority` | PDA `[b"pool_authority", pool_state]` |
| `2` | **Yes** | No | `pool_state` | Pool-local reserves, fees, and optional TWAP |
| `3` | **Yes** | No | `user_input_token` | Source token account |
| `4` | **Yes** | No | `user_output_token` | Destination token account |
| `5` | **Yes** | No | `input_vault` | `token_0_vault` or `token_1_vault` |
| `6` | **Yes** | No | `output_vault` | `token_1_vault` or `token_0_vault` |
| `7` | No | No | `input_token_program` | `Tokenkeg...` or `TokenzQd...` |
| `8` | No | No | `output_token_program` | `Tokenkeg...` or `TokenzQd...` |
| `9` | No | No | `input_token_mint` | Input mint (`0..=18` decimals) |
| `10` | No | No | `output_token_mint` | Output mint (`0..=18` decimals) |
| `11` | No | No | `event_authority` | PDA `[b"__event_authority"]` (`universal_amm`) |
| `12` | No | No | `universal_amm_program` | `universal_amm::ID` (Self-CPI `emit_cpi!`) |
| `13` *(opt)* | **Yes** | No | `referral_fee_token_account` | Present iff `has_referral == 1` (`20%` of `protocol_fee`) |
| `13+` *(opt)* | Dynamic | No | `TransferHookExtraIn...`, `TransferHookExtraOut...` | `RemainingAccountsSlice` (`TransferHookA`/`TransferHookB`) |
| Tail *(opt)* | No | No | `SPL_MEMO_PROGRAM_ID` | `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` if destination/referral requires `MemoTransfer` |

---

## 3. Empirical LiteSVM Compute Unit (CU) Benchmarks

Measured directly against compiled Pinocchio SBF binaries (`universal_amm.so`) in LiteSVM (`tests/litesvm` & `docs/RUNTIME_VALIDATION.md` §3.1):

| Scenario / Operation | Measured CUs | Source / Notes |
| :--- | ---: | :--- |
| **SPL <-> SPL `SwapBaseIn` + `emit_cpi!`** | **`22,853 CU`** | `tests/litesvm/tests/cpmm_core.rs` (within Blueprint `20,000–35,000 CU` target) |
| **Token-2022 (`TransferFee 0 bps`) <-> SPL `SwapBaseIn` + `emit_cpi!`** | **`19,399 CU`** | `tests/litesvm/tests/token2022_firewall.rs` |
| **Token-2022 (`TransferFee 200 bps`) <-> SPL `SwapBaseIn` + `emit_cpi!`** | **`19,791 CU`** | `tests/litesvm/tests/token2022_firewall.rs` |
| **Native Single-Transfer `ZapOut` (`200 bps / 200 bps` T22)** | **`33,930 / 33,369 CU`** | `tests/litesvm/tests/atomic_zap.rs` (side 0 / side 1) |
| **Native Single-Transfer `ZapIn` (`200 bps / 200 bps` T22)** | **`87,340 CU`** | `tests/litesvm/tests/atomic_zap.rs` (`+206 bps` / `+2.06%` more LP shares vs external `16,578 + 25,124 CU`) |
| Pinocchio `lazy_program_entrypoint!` no-op ping | **`70 CU`** | `docs/RUNTIME_VALIDATION.md` §3.1 (`crates/runtime-probes`) |
| Self-CPI `emit_cpi!` (`240 B` `SwapEvent`) | **`3,047 CU`** | `docs/RUNTIME_VALIDATION.md` §3.1 (`~1,500 CU` w/ precomputed `EVENT_AUTHORITY_PDA`) |

---

## 4. Exact 1-Unit Quote Parity Verification Commands

### 4.1 Host Workspace (`UniversalAmmCore` + `litesvm 0.9.1`, `1,050+` Randomized Swaps)
```bash
# Build universal_amm.so if not already built (Windows PowerShell: $env:HOME = $env:USERPROFILE)
cargo-build-sbf --manifest-path programs/universal-amm/Cargo.toml -- --locked

# Run unit tests + 1,050+ randomized SwapBaseIn/SwapBaseOut parity swaps + MemoTransfer + Ed25519 signer tests
cargo test -p jupiter-amm --locked
```

### 4.2 Isolated Linux Docker (`jupiter-amm-interface = "=0.6.1"` + `litesvm 0.7.1`)
```bash
docker run --rm -e RUSTUP_TOOLCHAIN=1.93.0 -e CARGO_TARGET_DIR=/tmp/target \
  -v "$(pwd):/workspace" -w /workspace/crates/jupiter-amm/jupiter-adapter \
  rust:1.93.0-bookworm \
  sh -c "cargo test --locked && cargo clippy --all-targets --locked -- -D warnings"
```
Both suites enforce `actual_in_delta == quote.in_amount` and `actual_out_delta == quote.out_amount` to **0 base-unit divergence** across standard SPL pairs, extreme mismatched decimals (`0..=9`), Token-2022 `TransferFeeConfig` (`0..=10,000 bps` including `maximumFee` caps and 100% edge cases), `InterestBearingConfig` raw-principal math, `SwapBaseIn`, and `SwapBaseOut`.

---

## 5. Reproducible Builds (`solana-verify`) & Verified Hashes

Reproducible SBF artifacts are built deterministically via `Dockerfile.solana-verify` (`rust:1.93.0-bookworm` + Agave `v2.1.21` + `solana-verify v0.5.2`):

```bash
docker build -f Dockerfile.solana-verify -t universal-pair-verify:local .
docker run --rm universal-pair-verify:local
```

### Verified Milestone M2 Program Hashes (Commit `d272771`)
| Binary | `solana-verify get-executable-hash` (SHA-256) | Status |
| :--- | :--- | :--- |
| `universal_amm.so` | `63259de63fe3324c61b9343ca0206ea2d3a941bf62969fa116f6d84d98b24944` | Verified (`d272771`) |
| `lp_escrow.so` | `4d8b54655e347d50ccb6aa900b1866b235a46da00acbcb26845118d85a0776fb` | Verified (`d272771`) |

Mainnet `solana-verify verify-from-repo` invocation (executed post-`TRE-40` deployment):
```bash
solana-verify verify-from-repo \
  --url https://api.mainnet-beta.solana.com \
  --program-id <MAINNET_UNIVERSAL_AMM_PROGRAM_ID_TRE_40> \
  https://github.com/universal-pair/pair \
  --library-name universal_amm
```

---

## 6. Jupiter Metis 30-Minute Liquidity Retention Rules

Per Blueprint §4.1 (Safeguard 6, p. 17) and §5.2 (p. 20), newly indexed pools must satisfy Jupiter Metis's 30-minute routing survival thresholds after the token-age grace period:

1. **Rule 1 (`$500` Round-Trip Loss):** `< 30%` loss on a `$500` buy-and-sell round-trip against resting pool reserves (accounting for inbound/outbound `TransferFeeConfig` taxes and pool fees).
2. **OR Rule 2 (`$1,000` vs `$500` Price-Impact Delta):** `< 20%` price-impact delta comparing a `$1,000` buy against a `$500` buy.
3. **Token-Age vs Pool-Age Grace Caveat:** Jupiter's instant-routing grace period tracks **token age** rather than pool age. When pairing two established tokens, initial pool liquidity must satisfy Rule 1 or Rule 2 immediately upon creation (`crates/econ-bench::zap_and_metis` computes exact survival floors per fee/tax tier).

---

## 7. Milestone M5 Launch Boundary Placeholders (`TRE-39` & `TRE-40`)

The following fields remain explicitly gated until Milestone M5 completion and MUST NOT be populated prematurely:

| Artifact / Field | M5 Gate | Status / Placeholder |
| :--- | :--- | :--- |
| **Primary Solana Rust Security Audit Report URL** | `TRE-39` | `PENDING_M5_AUDIT_URL (TRE-39)` — Specialist manual audit + remediation re-audit required with 0 unresolved Critical/High findings prior to mainnet launch. |
| **Mainnet `universal-amm` Program ID** | `TRE-40` | `PENDING_M5_MAINNET_UNIVERSAL_AMM_PROGRAM_ID (TRE-40)` (Canonical devnet/spec ID: `uxqLM7VQu3JRtf42ChYq1Y6VqSjwxBKVGwWWozwSHg4`). |
| **Mainnet `lp-escrow` Program ID** | `TRE-40` | `PENDING_M5_MAINNET_LP_ESCROW_PROGRAM_ID (TRE-40)` (Canonical devnet/spec ID: `uLpE5cR1oCkAnDEArnEscrowV111111111111111112`). |
| **Upgrade & Ops Squads v4 Multisig Addresses** | `TRE-38` / `TRE-40` | `PENDING_M5_SQUADS_V4_MULTISIG_CEREMONY (TRE-38)` (`3/4` Cold Upgrade + `3/5` Ops Multisig). |
