import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  AccountRole,
  generateKeyPairSigner,
  getBase64EncodedWireTransaction,
  getProgramDerivedAddress,
  signTransactionMessageWithSigners,
  type AccountMeta,
  type AccountSignerMeta,
  type Address,
  type Blockhash,
  type Instruction,
  type KeyPairSigner,
  type TransactionSigner,
} from "@solana/kit";
import {
  BPF_LOADER_UPGRADEABLE_ID,
  LP_ESCROW_PROGRAM_ADDRESS,
  SPL_MEMO_PROGRAM_ID,
  SPL_TOKEN_2022_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TokenCompatibilityTier,
  UNIVERSAL_AMM_PROGRAM_ADDRESS,
  addressToBytes,
  buildClaimLockedFeeInstruction,
  buildComputeBudgetTransactionMessage,
  buildDepositInstructions,
  buildInitializePoolInstruction,
  buildLockLpInstruction,
  buildSwapBaseInInstructions,
  buildSwapBaseOutInstructions,
  buildUnlockVestedLpInstruction,
  buildWithdrawInstruction,
  buildZapInInstructions,
  buildZapOutInstruction,
  classifyMintData,
  deriveAmmConfigPda,
  deriveAssociatedTokenAddress,
  deriveCanonicalPoolPda,
  deriveEscrowLpVaultPda,
  deriveEventAuthorityPda,
  deriveLpEscrowPda,
  deriveLpMintPda,
  derivePoolVaultPda,
  estimateLoadedAccountsDataSizeLimit,
  feeConfigWithProtocolSplit,
  getAmmConfigDecoder,
  getInitializeAmmConfigInstruction,
  getLpEscrowStateDecoder,
  getPoolStateDecoder,
  quoteSwapBaseInput,
  quoteSwapBaseOutput,
  sortMintAddressesCanonical,
} from "./index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// Compiled test runs from `packages/sdk/dist/sdk.litesvm.e2e.test.js`
const PROTOCOL_ROOT = path.resolve(__dirname, "..", "..", "..");

const BASE_MINT_LEN = 82;
const BASE_ACCOUNT_LEN = 165;
const MINT_WITH_TRANSFER_FEE_LEN = 278;
const ACCOUNT_IMMUTABLE_OWNER_LEN = 170;
const ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN = 182;

function toB64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function fromB64(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "base64"));
}

interface TokenAccountRpcView {
  readonly exists: boolean;
  readonly owner_program: string;
  readonly mint: string;
  readonly owner: string;
  readonly amount: string;
  readonly delegate: string | null;
  readonly delegated_amount: string;
  readonly state: number;
  readonly data_base64: string;
}

class LiteSvmClient {
  private proc: ChildProcessWithoutNullStreams;
  private rl: readline.Interface;
  private queue: ((line: string) => void)[] = [];
  private closedErr: Error | null = null;

  constructor(binPath: string) {
    this.proc = spawn(binPath, [], {
      cwd: PROTOCOL_ROOT,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.proc.stderr.on("data", (chunk: Buffer) => {
      process.stderr.write(chunk);
    });
    this.proc.on("exit", (code) => {
      this.closedErr = new Error(`ts_litesvm_runner exited unexpectedly with code ${code}`);
      while (this.queue.length > 0) {
        this.queue.shift()!(JSON.stringify({ ok: false, error: this.closedErr.message }));
      }
    });
    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.rl.on("line", (line) => {
      const cb = this.queue.shift();
      if (cb) cb(line);
    });
  }

  private call(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closedErr) {
      return Promise.reject(this.closedErr);
    }
    return new Promise((resolve, reject) => {
      this.queue.push((raw) => {
        try {
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          resolve(parsed);
        } catch (err) {
          reject(err);
        }
      });
      this.proc.stdin.write(`${JSON.stringify(payload)}\n`);
    });
  }

  async req(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const res = await this.call(payload);
    if (!res.ok) {
      throw new Error(
        `LiteSVM op=${String(payload.op)} failed: ${String(res.error)} logs=${JSON.stringify(res.logs ?? [])}`,
      );
    }
    return res;
  }

  async trySendTx(wireBase64: string): Promise<Record<string, unknown>> {
    return this.call({ op: "send_tx", tx_base64: wireBase64 });
  }

  async sendTx(wireBase64: string): Promise<{ computeUnits: number; logs: string[]; latestBlockhash: Blockhash }> {
    const res = await this.req({ op: "send_tx", tx_base64: wireBase64 });
    return {
      computeUnits: Number(res.compute_units),
      logs: (res.logs as string[]) ?? [],
      latestBlockhash: res.latest_blockhash as Blockhash,
    };
  }

  async getLatestBlockhash(expire = true): Promise<Blockhash> {
    const res = await this.req({ op: "get_latest_blockhash", expire });
    return res.blockhash as Blockhash;
  }

  async minRent(space: number): Promise<bigint> {
    const res = await this.req({ op: "min_rent", space });
    return BigInt(res.lamports as number);
  }

  async airdrop(pubkey: Address, lamports: bigint): Promise<void> {
    await this.req({ op: "airdrop", pubkey, lamports: Number(lamports) });
  }

  async setAccount(
    pubkey: Address,
    lamports: bigint,
    data: Uint8Array,
    owner: Address,
    executable = false,
  ): Promise<void> {
    await this.req({
      op: "set_account",
      pubkey,
      lamports: Number(lamports),
      data_base64: toB64(data),
      owner,
      executable,
    });
  }

  async advanceClock(opts: {
    unixTimestamp?: number;
    deltaSeconds?: number;
    slot?: number;
    deltaSlots?: number;
    epoch?: number;
  }): Promise<{ unixTimestamp: number; slot: number; epoch: number; latestBlockhash: Blockhash }> {
    const res = await this.req({
      op: "advance_clock",
      unix_timestamp: opts.unixTimestamp ?? null,
      delta_seconds: opts.deltaSeconds ?? null,
      slot: opts.slot ?? null,
      delta_slots: opts.deltaSlots ?? null,
      epoch: opts.epoch ?? null,
    });
    return {
      unixTimestamp: Number(res.unix_timestamp),
      slot: Number(res.slot),
      epoch: Number(res.epoch),
      latestBlockhash: res.latest_blockhash as Blockhash,
    };
  }

  async getAccountBytes(pubkey: Address): Promise<Uint8Array> {
    const res = await this.req({ op: "get_account", pubkey });
    assert.equal(res.exists, true, `Expected account ${pubkey} to exist`);
    return fromB64(res.data_base64 as string);
  }

  async getTokenAccount(pubkey: Address): Promise<{
    ownerProgram: Address;
    mint: Address;
    owner: Address;
    amount: bigint;
    delegate: Address | null;
    delegatedAmount: bigint;
    data: Uint8Array;
  }> {
    const res = (await this.req({ op: "get_token_account", pubkey })) as unknown as TokenAccountRpcView;
    assert.equal(res.exists, true, `Expected token account ${pubkey} to exist`);
    return {
      ownerProgram: res.owner_program as Address,
      mint: res.mint as Address,
      owner: res.owner as Address,
      amount: BigInt(res.amount),
      delegate: (res.delegate as Address | null) ?? null,
      delegatedAmount: BigInt(res.delegated_amount),
      data: fromB64(res.data_base64),
    };
  }

  close(): void {
    this.rl.close();
    this.proc.stdin.end();
    this.proc.kill();
  }
}

function buildRunnerBinary(): string {
  const exeName = process.platform === "win32" ? "ts_litesvm_runner.exe" : "ts_litesvm_runner";
  const built = spawnSync(
    "cargo",
    ["build", "--example", "ts_litesvm_runner", "-p", "amm-client", "--locked"],
    { cwd: PROTOCOL_ROOT, encoding: "utf8" },
  );
  if (built.status !== 0) {
    throw new Error(`Failed to build ts_litesvm_runner:\n${built.stdout}\n${built.stderr}`);
  }
  const binPath = path.join(PROTOCOL_ROOT, "target", "debug", "examples", exeName);
  assert.ok(fs.existsSync(binPath), `Missing built runner binary at ${binPath}`);
  return binPath;
}

async function execV0(
  svm: LiteSvmClient,
  feePayer: TransactionSigner,
  instructions: readonly Instruction[],
  loadedBytes = 64 * 1024,
) {
  const blockhash = await svm.getLatestBlockhash(true);
  const built = buildComputeBudgetTransactionMessage({
    version: 0,
    feePayer,
    lifetime: { blockhash, lastValidBlockHeight: 1_000_000n },
    instructions,
    simulatedCu: 350_000,
    loadedAccountsDataSizeBytes: Math.max(loadedBytes, estimateLoadedAccountsDataSizeLimit([], 64 * 1024)),
    microLamportsPerCu: 1_000n,
  });
  const signed = await signTransactionMessageWithSigners(built.message);
  return svm.sendTx(getBase64EncodedWireTransaction(signed));
}

function ixSystemCreateAccount(
  payer: TransactionSigner,
  newAccount: TransactionSigner,
  lamports: bigint,
  space: number,
  owner: Address,
): Instruction {
  const data = new Uint8Array(52);
  const view = new DataView(data.buffer);
  view.setUint32(0, 0, true); // CreateAccount
  view.setBigUint64(4, lamports, true);
  view.setBigUint64(12, BigInt(space), true);
  data.set(addressToBytes(owner), 20);
  return {
    programAddress: SYSTEM_PROGRAM_ID,
    accounts: [
      { address: payer.address, role: AccountRole.WRITABLE_SIGNER, signer: payer } satisfies AccountSignerMeta,
      { address: newAccount.address, role: AccountRole.WRITABLE_SIGNER, signer: newAccount } satisfies AccountSignerMeta,
    ] as readonly (AccountMeta | AccountSignerMeta)[],
    data,
  } as Instruction;
}

function ixInitMint2(tokenProgram: Address, mint: Address, decimals: number, authority: Address): Instruction {
  const data = new Uint8Array(35);
  data[0] = 20; // InitializeMint2
  data[1] = decimals;
  data.set(addressToBytes(authority), 2);
  data[34] = 0; // no freeze authority
  return {
    programAddress: tokenProgram,
    accounts: [{ address: mint, role: AccountRole.WRITABLE }],
    data,
  };
}

function ixInitTransferFeeConfig(
  mint: Address,
  auth: Address,
  bps: number,
  maxFee: bigint,
): Instruction {
  const data = new Uint8Array(78);
  const view = new DataView(data.buffer);
  data[0] = 26;
  data[1] = 0;
  data[2] = 1;
  data.set(addressToBytes(auth), 3);
  data[35] = 1;
  data.set(addressToBytes(auth), 36);
  view.setUint16(68, bps, true);
  view.setBigUint64(70, maxFee, true);
  return {
    programAddress: SPL_TOKEN_2022_PROGRAM_ID,
    accounts: [{ address: mint, role: AccountRole.WRITABLE }],
    data,
  };
}

function ixInitImmutableOwner(account: Address): Instruction {
  return {
    programAddress: SPL_TOKEN_2022_PROGRAM_ID,
    accounts: [{ address: account, role: AccountRole.WRITABLE }],
    data: new Uint8Array([22]),
  };
}

function ixInitAccount3(tokenProgram: Address, account: Address, mint: Address, owner: Address): Instruction {
  const data = new Uint8Array(33);
  data[0] = 18;
  data.set(addressToBytes(owner), 1);
  return {
    programAddress: tokenProgram,
    accounts: [
      { address: account, role: AccountRole.WRITABLE },
      { address: mint, role: AccountRole.READONLY },
    ],
    data,
  };
}

function ixMintTo(
  tokenProgram: Address,
  mint: Address,
  dest: Address,
  authority: TransactionSigner,
  amount: bigint,
  decimals: number,
): Instruction {
  const data = new Uint8Array(10);
  data[0] = 14; // MintToChecked
  new DataView(data.buffer).setBigUint64(1, amount, true);
  data[9] = decimals;
  return {
    programAddress: tokenProgram,
    accounts: [
      { address: mint, role: AccountRole.WRITABLE },
      { address: dest, role: AccountRole.WRITABLE },
      { address: authority.address, role: AccountRole.READONLY_SIGNER, signer: authority } satisfies AccountSignerMeta,
    ] as readonly (AccountMeta | AccountSignerMeta)[],
    data,
  } as Instruction;
}

function ixEnableMemoTransfer(account: Address, owner: TransactionSigner): Instruction {
  return {
    programAddress: SPL_TOKEN_2022_PROGRAM_ID,
    accounts: [
      { address: account, role: AccountRole.WRITABLE },
      { address: owner.address, role: AccountRole.READONLY_SIGNER, signer: owner } satisfies AccountSignerMeta,
    ] as readonly (AccountMeta | AccountSignerMeta)[],
    data: new Uint8Array([30, 0]),
  } as Instruction;
}

function ixEnableCpiGuard(account: Address, owner: TransactionSigner): Instruction {
  return {
    programAddress: SPL_TOKEN_2022_PROGRAM_ID,
    accounts: [
      { address: account, role: AccountRole.WRITABLE },
      { address: owner.address, role: AccountRole.READONLY_SIGNER, signer: owner } satisfies AccountSignerMeta,
    ] as readonly (AccountMeta | AccountSignerMeta)[],
    data: new Uint8Array([34, 0]),
  } as Instruction;
}

async function createMintTx(
  svm: LiteSvmClient,
  payer: TransactionSigner,
  decimals: number,
  opts: { is2022: boolean; transferFeeBps?: number; maxFee?: bigint; mintKey?: KeyPairSigner },
): Promise<KeyPairSigner> {
  const mint = opts.mintKey ?? (await generateKeyPairSigner());
  const tokenProgram = opts.is2022 ? SPL_TOKEN_2022_PROGRAM_ID : SPL_TOKEN_PROGRAM_ID;
  const hasFee = opts.transferFeeBps !== undefined;
  const space = hasFee ? MINT_WITH_TRANSFER_FEE_LEN : BASE_MINT_LEN;
  const rent = await svm.minRent(space);
  const ixs: Instruction[] = [
    ixSystemCreateAccount(payer, mint, rent, space, tokenProgram),
  ];
  if (hasFee) {
    ixs.push(ixInitTransferFeeConfig(mint.address, payer.address, opts.transferFeeBps!, opts.maxFee ?? 1_000_000_000n));
  }
  ixs.push(ixInitMint2(tokenProgram, mint.address, decimals, payer.address));
  await execV0(svm, payer, ixs);
  return mint;
}

async function createTokenAccountTx(
  svm: LiteSvmClient,
  payer: TransactionSigner,
  mint: Address,
  owner: TransactionSigner,
  opts: { is2022: boolean; hasTransferFee?: boolean; enableMemo?: boolean; enableCpiGuard?: boolean },
): Promise<KeyPairSigner> {
  const acc = await generateKeyPairSigner();
  const tokenProgram = opts.is2022 ? SPL_TOKEN_2022_PROGRAM_ID : SPL_TOKEN_PROGRAM_ID;
  let space = opts.is2022
    ? opts.hasTransferFee
      ? ACCOUNT_IMMUTABLE_OWNER_TRANSFER_FEE_LEN
      : ACCOUNT_IMMUTABLE_OWNER_LEN
    : BASE_ACCOUNT_LEN;
  if (opts.enableMemo) space += 5;
  if (opts.enableCpiGuard) space += 5;
  const rent = await svm.minRent(space);
  const ixs: Instruction[] = [ixSystemCreateAccount(payer, acc, rent, space, tokenProgram)];
  if (opts.is2022) {
    ixs.push(ixInitImmutableOwner(acc.address));
  }
  ixs.push(ixInitAccount3(tokenProgram, acc.address, mint, owner.address));
  if (opts.enableMemo) {
    ixs.push(ixEnableMemoTransfer(acc.address, owner));
  }
  if (opts.enableCpiGuard) {
    ixs.push(ixEnableCpiGuard(acc.address, owner));
  }
  await execV0(svm, payer, ixs);
  return acc;
}

async function orderedMintPair(firstLtSecond: boolean): Promise<[KeyPairSigner, KeyPairSigner]> {
  const a = await generateKeyPairSigner();
  while (true) {
    const b = await generateKeyPairSigner();
    const { swapped } = sortMintAddressesCanonical(a.address, b.address);
    if (firstLtSecond === !swapped) {
      return [a, b];
    }
  }
}

test("TypeScript @universal-pair/sdk + @solana/kit executes all 6 protocol ops against real SBF programs in LiteSVM", async () => {
  const binPath = buildRunnerBinary();
  const svm = new LiteSvmClient(binPath);

  try {
    await svm.advanceClock({ unixTimestamp: 1_700_000_000 });

    const payer = await generateKeyPairSigner();
    const ops = await generateKeyPairSigner();
    const user = await generateKeyPairSigner();
    const depositor = await generateKeyPairSigner();
    const delegate = await generateKeyPairSigner();
    const beneficiary = await generateKeyPairSigner();
    for (const s of [payer, ops, user, depositor, delegate, beneficiary]) {
      await svm.airdrop(s.address, 50_000_000_000n);
    }

    // Seed ProgramData PDA for InitializeAmmConfig
    const [programDataPda] = await getProgramDerivedAddress({
      programAddress: BPF_LOADER_UPGRADEABLE_ID,
      seeds: [addressToBytes(UNIVERSAL_AMM_PROGRAM_ADDRESS)],
    });
    const pdData = new Uint8Array(45);
    new DataView(pdData.buffer).setUint32(0, 3, true);
    pdData[12] = 1;
    pdData.set(addressToBytes(ops.address), 13);
    await svm.setAccount(programDataPda, await svm.minRent(45), pdData, BPF_LOADER_UPGRADEABLE_ID);

    const [ammConfig] = await deriveAmmConfigPda(0);
    const [eventAuthority] = await deriveEventAuthorityPda();
    const initCfgIx = getInitializeAmmConfigInstruction({
      authority: ops,
      ammConfig,
      protocolFeeRecipient: ops.address,
      fundFeeRecipient: ops.address,
      emergencyPauseAuthority: ops.address,
      systemProgram: SYSTEM_PROGRAM_ID,
      governanceProof: programDataPda,
      opsAuthority: ops.address,
      eventAuthority,
      program: UNIVERSAL_AMM_PROGRAM_ADDRESS,
      disableCreatePool: 0,
      index: 0,
      tradeFeeRate: 2_500,
      protocolFeeRate: 120_000,
      fundFeeRate: 40_000,
      defaultCreatorFeeRate: 5_000,
      referralCarveoutRate: 0,
      curveSupportMask: 1,
      createPoolFeeLamports: 0n,
    });
    await execV0(svm, ops, [initCfgIx]);
    const decodedCfg = getAmmConfigDecoder().decode(await svm.getAccountBytes(ammConfig));
    assert.equal(decodedCfg.tradeFeeRate, 2_500);

    // ── 1A. Initialize (SPL / SPL) + Standard Deposit ────────────────────────
    const [splA, splB] = await orderedMintPair(true);
    await createMintTx(svm, payer, 6, { is2022: false, mintKey: splA });
    await createMintTx(svm, payer, 8, { is2022: false, mintKey: splB });
    const splPoolCreatorT0 = (await createTokenAccountTx(svm, payer, splA.address, payer, { is2022: false })).address;
    const splPoolCreatorT1 = (await createTokenAccountTx(svm, payer, splB.address, payer, { is2022: false })).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_PROGRAM_ID, splA.address, splPoolCreatorT0, payer, 100_000_000n, 6),
      ixMintTo(SPL_TOKEN_PROGRAM_ID, splB.address, splPoolCreatorT1, payer, 10_000_000_000n, 8),
    ]);

    const [poolSpl] = await deriveCanonicalPoolPda(0, ammConfig, splA.address, splB.address, 0);
    const [lpMintSpl] = await deriveLpMintPda(poolSpl);
    const [v0Spl] = await derivePoolVaultPda(poolSpl, splA.address);
    const [v1Spl] = await derivePoolVaultPda(poolSpl, splB.address);
    const creatorLpSpl = await deriveAssociatedTokenAddress(payer.address, lpMintSpl, SPL_TOKEN_PROGRAM_ID);

    const initSplIx = await buildInitializePoolInstruction({
      creator: payer,
      ammConfig,
      poolState: poolSpl,
      token0Mint: splA.address,
      token1Mint: splB.address,
      creatorToken0: splPoolCreatorT0,
      creatorToken1: splPoolCreatorT1,
      creatorLpAta: creatorLpSpl,
      token0Program: SPL_TOKEN_PROGRAM_ID,
      token1Program: SPL_TOKEN_PROGRAM_ID,
      initAmount0: 10_000_000n,
      initAmount1: 1_000_000_000n,
      openTime: 1_700_000_000n,
    });
    await execV0(svm, payer, [initSplIx]);
    const poolSplState = getPoolStateDecoder().decode(await svm.getAccountBytes(poolSpl));
    assert.equal(poolSplState.vault0Amount, 10_000_000n);
    assert.equal(poolSplState.vault1Amount, 1_000_000_000n);

    // Standard Deposit on SPL/SPL
    const preLpSpl = (await svm.getTokenAccount(creatorLpSpl)).amount;
    const preC0Spl = (await svm.getTokenAccount(splPoolCreatorT0)).amount;
    const preC1Spl = (await svm.getTokenAccount(splPoolCreatorT1)).amount;
    const stdDepIxs = await buildDepositInstructions({
      depositor: payer,
      poolState: poolSpl,
      lpMint: lpMintSpl,
      userToken0: splPoolCreatorT0,
      userToken1: splPoolCreatorT1,
      userLpToken: creatorLpSpl,
      token0Vault: v0Spl,
      token1Vault: v1Spl,
      token0Mint: splA.address,
      token1Mint: splB.address,
      token0Program: SPL_TOKEN_PROGRAM_ID,
      token1Program: SPL_TOKEN_PROGRAM_ID,
      lpTokenAmount: 5_000_000n,
      maximumToken0Amount: 5_000_000n,
      maximumToken1Amount: 500_000_000n,
    });
    assert.equal(stdDepIxs.length, 1);
    await execV0(svm, payer, stdDepIxs);
    assert.equal((await svm.getTokenAccount(creatorLpSpl)).amount - preLpSpl, 5_000_000n);
    const d0Std = preC0Spl - (await svm.getTokenAccount(splPoolCreatorT0)).amount;
    const d1Std = preC1Spl - (await svm.getTokenAccount(splPoolCreatorT1)).amount;
    assert.equal((await svm.getTokenAccount(v0Spl)).amount - 10_000_000n, d0Std);
    assert.equal((await svm.getTokenAccount(v1Spl)).amount - 1_000_000_000n, d1Std);

    // ── 2. Mixed CpiGuard Deposit (both orderings + both guarded) ────────────
    // Case (a): token_0 guarded T22 (decimals 6) + token_1 SPL (decimals 8)
    const [m0A, m1A] = await orderedMintPair(true);
    await createMintTx(svm, payer, 6, { is2022: true, mintKey: m0A });
    await createMintTx(svm, payer, 8, { is2022: false, mintKey: m1A });
    const ct0A = (await createTokenAccountTx(svm, payer, m0A.address, payer, { is2022: true })).address;
    const ct1A = (await createTokenAccountTx(svm, payer, m1A.address, payer, { is2022: false })).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m0A.address, ct0A, payer, 100_000_000n, 6),
      ixMintTo(SPL_TOKEN_PROGRAM_ID, m1A.address, ct1A, payer, 10_000_000_000n, 8),
    ]);
    const [poolA] = await deriveCanonicalPoolPda(0, ammConfig, m0A.address, m1A.address, 0);
    const [lpMintA] = await deriveLpMintPda(poolA);
    const [v0A] = await derivePoolVaultPda(poolA, m0A.address);
    const [v1A] = await derivePoolVaultPda(poolA, m1A.address);
    const creatorLpA = await deriveAssociatedTokenAddress(payer.address, lpMintA, SPL_TOKEN_PROGRAM_ID);
    await execV0(svm, payer, [
      await buildInitializePoolInstruction({
        creator: payer,
        ammConfig,
        poolState: poolA,
        token0Mint: m0A.address,
        token1Mint: m1A.address,
        creatorToken0: ct0A,
        creatorToken1: ct1A,
        creatorLpAta: creatorLpA,
        token0Program: SPL_TOKEN_2022_PROGRAM_ID,
        token1Program: SPL_TOKEN_PROGRAM_ID,
        initAmount0: 10_000_000n,
        initAmount1: 1_000_000_000n,
        openTime: 1_700_000_000n,
      }),
    ]);

    const dt0A = (await createTokenAccountTx(svm, payer, m0A.address, depositor, { is2022: true, enableCpiGuard: true })).address;
    const dt1A = (await createTokenAccountTx(svm, payer, m1A.address, depositor, { is2022: false })).address;
    const dlpA = (await createTokenAccountTx(svm, payer, lpMintA, depositor, { is2022: false })).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m0A.address, dt0A, payer, 20_000_000n, 6),
      ixMintTo(SPL_TOKEN_PROGRAM_ID, m1A.address, dt1A, payer, 2_000_000_000n, 8),
    ]);
    const dt0AState = await svm.getTokenAccount(dt0A);
    const dt1AState = await svm.getTokenAccount(dt1A);
    const preV0A = (await svm.getTokenAccount(v0A)).amount;
    const preV1A = (await svm.getTokenAccount(v1A)).amount;
    const depMixedA = await buildDepositInstructions({
      depositor,
      poolState: poolA,
      lpMint: lpMintA,
      userToken0: dt0A,
      userToken1: dt1A,
      userLpToken: dlpA,
      token0Vault: v0A,
      token1Vault: v1A,
      token0Mint: m0A.address,
      token1Mint: m1A.address,
      token0Program: SPL_TOKEN_2022_PROGRAM_ID,
      token1Program: SPL_TOKEN_PROGRAM_ID,
      mint0Decimals: 6,
      mint1Decimals: 8,
      lpTokenAmount: 1_000_000n,
      maximumToken0Amount: 5_000_000n,
      maximumToken1Amount: 500_000_000n,
      userToken0State: { data: dt0AState.data, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
      userToken1State: { data: dt1AState.data, ownerProgram: SPL_TOKEN_PROGRAM_ID },
      cpiGuardDelegate: delegate,
    });
    assert.equal(depMixedA.length, 5);
    await execV0(svm, depositor, depMixedA);
    assert.equal((await svm.getTokenAccount(dlpA)).amount, 1_000_000n);
    const postDt0A = await svm.getTokenAccount(dt0A);
    const postDt1A = await svm.getTokenAccount(dt1A);
    assert.equal((await svm.getTokenAccount(v0A)).amount - preV0A, dt0AState.amount - postDt0A.amount);
    assert.equal((await svm.getTokenAccount(v1A)).amount - preV1A, dt1AState.amount - postDt1A.amount);
    assert.equal(postDt0A.delegate, null);
    assert.equal(postDt0A.delegatedAmount, 0n);
    assert.equal(postDt1A.delegate, null);
    assert.equal(postDt1A.delegatedAmount, 0n);

    // Case (b): token_0 SPL (decimals 8) + token_1 guarded T22 (decimals 6), only userToken1State passed
    const [m0B, m1B] = await orderedMintPair(true);
    await createMintTx(svm, payer, 8, { is2022: false, mintKey: m0B });
    await createMintTx(svm, payer, 6, { is2022: true, mintKey: m1B });
    const ct0B = (await createTokenAccountTx(svm, payer, m0B.address, payer, { is2022: false })).address;
    const ct1B = (await createTokenAccountTx(svm, payer, m1B.address, payer, { is2022: true })).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_PROGRAM_ID, m0B.address, ct0B, payer, 10_000_000_000n, 8),
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m1B.address, ct1B, payer, 100_000_000n, 6),
    ]);
    const [poolB] = await deriveCanonicalPoolPda(0, ammConfig, m0B.address, m1B.address, 0);
    const [lpMintB] = await deriveLpMintPda(poolB);
    const [v0B] = await derivePoolVaultPda(poolB, m0B.address);
    const [v1B] = await derivePoolVaultPda(poolB, m1B.address);
    const creatorLpB = await deriveAssociatedTokenAddress(payer.address, lpMintB, SPL_TOKEN_PROGRAM_ID);
    await execV0(svm, payer, [
      await buildInitializePoolInstruction({
        creator: payer,
        ammConfig,
        poolState: poolB,
        token0Mint: m0B.address,
        token1Mint: m1B.address,
        creatorToken0: ct0B,
        creatorToken1: ct1B,
        creatorLpAta: creatorLpB,
        token0Program: SPL_TOKEN_PROGRAM_ID,
        token1Program: SPL_TOKEN_2022_PROGRAM_ID,
        initAmount0: 1_000_000_000n,
        initAmount1: 10_000_000n,
        openTime: 1_700_000_000n,
      }),
    ]);

    const dt0B = (await createTokenAccountTx(svm, payer, m0B.address, depositor, { is2022: false })).address;
    const dt1B = (await createTokenAccountTx(svm, payer, m1B.address, depositor, { is2022: true, enableCpiGuard: true })).address;
    const dlpB = (await createTokenAccountTx(svm, payer, lpMintB, depositor, { is2022: false })).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_PROGRAM_ID, m0B.address, dt0B, payer, 2_000_000_000n, 8),
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m1B.address, dt1B, payer, 20_000_000n, 6),
    ]);
    const dt0BState = await svm.getTokenAccount(dt0B);
    const dt1BState = await svm.getTokenAccount(dt1B);
    const preV0B = (await svm.getTokenAccount(v0B)).amount;
    const preV1B = (await svm.getTokenAccount(v1B)).amount;
    const depMixedB = await buildDepositInstructions({
      depositor,
      poolState: poolB,
      lpMint: lpMintB,
      userToken0: dt0B,
      userToken1: dt1B,
      userLpToken: dlpB,
      token0Vault: v0B,
      token1Vault: v1B,
      token0Mint: m0B.address,
      token1Mint: m1B.address,
      token0Program: SPL_TOKEN_PROGRAM_ID,
      token1Program: SPL_TOKEN_2022_PROGRAM_ID,
      mint0Decimals: 8,
      mint1Decimals: 6,
      lpTokenAmount: 1_000_000n,
      maximumToken0Amount: 500_000_000n,
      maximumToken1Amount: 5_000_000n,
      userToken1State: { data: dt1BState.data, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
      cpiGuardDelegate: delegate,
    });
    assert.equal(depMixedB.length, 5);
    await execV0(svm, depositor, depMixedB);
    assert.equal((await svm.getTokenAccount(dlpB)).amount, 1_000_000n);
    const postDt0B = await svm.getTokenAccount(dt0B);
    const postDt1B = await svm.getTokenAccount(dt1B);
    assert.equal((await svm.getTokenAccount(v0B)).amount - preV0B, dt0BState.amount - postDt0B.amount);
    assert.equal((await svm.getTokenAccount(v1B)).amount - preV1B, dt1BState.amount - postDt1B.amount);
    assert.equal(postDt0B.delegate, null);
    assert.equal(postDt0B.delegatedAmount, 0n);
    assert.equal(postDt1B.delegate, null);
    assert.equal(postDt1B.delegatedAmount, 0n);

    // Case (c): BOTH guarded Token-2022 (decimals 6 & 8)
    const [m0C, m1C] = await orderedMintPair(true);
    await createMintTx(svm, payer, 6, { is2022: true, mintKey: m0C });
    await createMintTx(svm, payer, 8, { is2022: true, mintKey: m1C });
    const ct0C = (await createTokenAccountTx(svm, payer, m0C.address, payer, { is2022: true })).address;
    const ct1C = (await createTokenAccountTx(svm, payer, m1C.address, payer, { is2022: true })).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m0C.address, ct0C, payer, 100_000_000n, 6),
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m1C.address, ct1C, payer, 10_000_000_000n, 8),
    ]);
    const [poolC] = await deriveCanonicalPoolPda(0, ammConfig, m0C.address, m1C.address, 0);
    const [lpMintC] = await deriveLpMintPda(poolC);
    const [v0C] = await derivePoolVaultPda(poolC, m0C.address);
    const [v1C] = await derivePoolVaultPda(poolC, m1C.address);
    const creatorLpC = await deriveAssociatedTokenAddress(payer.address, lpMintC, SPL_TOKEN_PROGRAM_ID);
    await execV0(svm, payer, [
      await buildInitializePoolInstruction({
        creator: payer,
        ammConfig,
        poolState: poolC,
        token0Mint: m0C.address,
        token1Mint: m1C.address,
        creatorToken0: ct0C,
        creatorToken1: ct1C,
        creatorLpAta: creatorLpC,
        token0Program: SPL_TOKEN_2022_PROGRAM_ID,
        token1Program: SPL_TOKEN_2022_PROGRAM_ID,
        initAmount0: 10_000_000n,
        initAmount1: 1_000_000_000n,
        openTime: 1_700_000_000n,
      }),
    ]);

    const dt0C = (await createTokenAccountTx(svm, payer, m0C.address, depositor, { is2022: true, enableCpiGuard: true })).address;
    const dt1C = (await createTokenAccountTx(svm, payer, m1C.address, depositor, { is2022: true, enableCpiGuard: true })).address;
    const dlpC = (await createTokenAccountTx(svm, payer, lpMintC, depositor, { is2022: false })).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m0C.address, dt0C, payer, 20_000_000n, 6),
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, m1C.address, dt1C, payer, 2_000_000_000n, 8),
    ]);
    const dt0CState = await svm.getTokenAccount(dt0C);
    const dt1CState = await svm.getTokenAccount(dt1C);
    const preV0C = (await svm.getTokenAccount(v0C)).amount;
    const preV1C = (await svm.getTokenAccount(v1C)).amount;
    const depBothC = await buildDepositInstructions({
      depositor,
      poolState: poolC,
      lpMint: lpMintC,
      userToken0: dt0C,
      userToken1: dt1C,
      userLpToken: dlpC,
      token0Vault: v0C,
      token1Vault: v1C,
      token0Mint: m0C.address,
      token1Mint: m1C.address,
      token0Program: SPL_TOKEN_2022_PROGRAM_ID,
      token1Program: SPL_TOKEN_2022_PROGRAM_ID,
      mint0Decimals: 6,
      mint1Decimals: 8,
      lpTokenAmount: 1_000_000n,
      maximumToken0Amount: 5_000_000n,
      maximumToken1Amount: 500_000_000n,
      userToken0State: { data: dt0CState.data, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
      userToken1State: { data: dt1CState.data, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
      cpiGuardDelegate: delegate,
    });
    assert.equal(depBothC.length, 5);
    await execV0(svm, depositor, depBothC);
    assert.equal((await svm.getTokenAccount(dlpC)).amount, 1_000_000n);
    const postDt0C = await svm.getTokenAccount(dt0C);
    const postDt1C = await svm.getTokenAccount(dt1C);
    assert.equal((await svm.getTokenAccount(v0C)).amount - preV0C, dt0CState.amount - postDt0C.amount);
    assert.equal((await svm.getTokenAccount(v1C)).amount - preV1C, dt1CState.amount - postDt1C.amount);
    assert.equal(postDt0C.delegate, null);
    assert.equal(postDt0C.delegatedAmount, 0n);
    assert.equal(postDt1C.delegate, null);
    assert.equal(postDt1C.delegatedAmount, 0n);

    // ── 1B. Initialize (SPL + Token-2022 TransferFeeConfig) ──────────────────
    const splMint = await createMintTx(svm, payer, 6, { is2022: false });
    const t22Mint = await createMintTx(svm, payer, 6, {
      is2022: true,
      transferFeeBps: 100,
      maxFee: 1_000_000_000n,
    });
    const clsT22 = classifyMintData(await svm.getAccountBytes(t22Mint.address), SPL_TOKEN_2022_PROGRAM_ID, 0n);
    assert.equal(clsT22.tier, TokenCompatibilityTier.Tier1PermissionlessNative);
    assert.equal(clsT22.hasTransferFee, true);
    assert.equal(clsT22.transferFeeConfig.transferFeeBasisPoints, 100);

    const ord = sortMintAddressesCanonical(splMint.address, t22Mint.address);
    const token0Mint = ord.token0Mint;
    const token1Mint = ord.token1Mint;
    const [token0Prog, token1Prog, t0Is2022, t1Is2022] = ord.swapped
      ? [SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, true, false]
      : [SPL_TOKEN_PROGRAM_ID, SPL_TOKEN_2022_PROGRAM_ID, false, true];

    const ct0 = (await createTokenAccountTx(svm, payer, token0Mint, payer, { is2022: t0Is2022, hasTransferFee: t0Is2022 })).address;
    const ct1 = (await createTokenAccountTx(svm, payer, token1Mint, payer, { is2022: t1Is2022, hasTransferFee: t1Is2022 })).address;
    await execV0(svm, payer, [
      ixMintTo(token0Prog, token0Mint, ct0, payer, 100_000_000n, 6),
      ixMintTo(token1Prog, token1Mint, ct1, payer, 100_000_000n, 6),
    ]);

    const [pool2] = await deriveCanonicalPoolPda(0, ammConfig, token0Mint, token1Mint, 0);
    const [lpMint2] = await deriveLpMintPda(pool2);
    const [v0] = await derivePoolVaultPda(pool2, token0Mint);
    const [v1] = await derivePoolVaultPda(pool2, token1Mint);
    const creatorLp2 = await deriveAssociatedTokenAddress(payer.address, lpMint2, SPL_TOKEN_PROGRAM_ID);
    await execV0(svm, payer, [
      await buildInitializePoolInstruction({
        creator: payer,
        ammConfig,
        poolState: pool2,
        token0Mint,
        token1Mint,
        creatorToken0: ct0,
        creatorToken1: ct1,
        creatorLpAta: creatorLp2,
        token0Program: token0Prog,
        token1Program: token1Prog,
        initAmount0: 10_000_000n,
        initAmount1: 10_000_000n,
        openTime: 1_700_000_000n,
      }),
    ]);

    const [splVault, t22Vault] = ord.swapped ? [v1, v0] : [v0, v1];
    const userSplAcc = (await createTokenAccountTx(svm, payer, splMint.address, user, { is2022: false })).address;
    const userT22MemoAcc = (
      await createTokenAccountTx(svm, payer, t22Mint.address, user, {
        is2022: true,
        hasTransferFee: true,
        enableMemo: true,
      })
    ).address;
    const userT22CpiAcc = (
      await createTokenAccountTx(svm, payer, t22Mint.address, user, {
        is2022: true,
        hasTransferFee: true,
        enableCpiGuard: true,
      })
    ).address;
    await execV0(svm, payer, [
      ixMintTo(SPL_TOKEN_PROGRAM_ID, splMint.address, userSplAcc, payer, 20_000_000n, 6),
      ixMintTo(SPL_TOKEN_2022_PROGRAM_ID, t22Mint.address, userT22CpiAcc, payer, 20_000_000n, 6),
    ]);

    // ── 3A. SwapBaseIn (SPL -> T22 TransferFee + MemoTransfer destination) ───
    const psBeforeSwap = getPoolStateDecoder().decode(await svm.getAccountBytes(pool2));
    const r0Now = psBeforeSwap.vault0Amount - psBeforeSwap.protocolFeesToken0 - psBeforeSwap.fundFeesToken0 - psBeforeSwap.creatorFeesToken0;
    const r1Now = psBeforeSwap.vault1Amount - psBeforeSwap.protocolFeesToken1 - psBeforeSwap.fundFeesToken1 - psBeforeSwap.creatorFeesToken1;
    const [rSpl, rT22] = ord.swapped ? [r1Now, r0Now] : [r0Now, r1Now];
    const feeCfg = feeConfigWithProtocolSplit(
      BigInt(psBeforeSwap.tradeFeeRate),
      BigInt(psBeforeSwap.protocolFeeRate),
      BigInt(psBeforeSwap.fundFeeRate),
      BigInt(psBeforeSwap.creatorFeeRate),
    );
    const t22Tax = { transferFeeBasisPoints: 100, maximumFee: 1_000_000_000n };
    const qIn = quoteSwapBaseInput(
      500_000n,
      rSpl,
      rT22,
      feeCfg,
      { transferFeeBasisPoints: 0, maximumFee: 0n },
      t22Tax,
    );
    const memoBytes = (await svm.getTokenAccount(userT22MemoAcc)).data;
    const swapInIxs = await buildSwapBaseInInstructions({
      payer: user,
      poolState: pool2,
      userInputToken: userSplAcc,
      userOutputToken: userT22MemoAcc,
      inputVault: splVault,
      outputVault: t22Vault,
      inputTokenProgram: SPL_TOKEN_PROGRAM_ID,
      outputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
      inputTokenMint: splMint.address,
      outputTokenMint: t22Mint.address,
      inputTokenDecimals: 6,
      amountIn: 500_000n,
      minimumAmountOut: qIn.netUserAmountOut,
      userOutputTokenState: { data: memoBytes, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
    });
    assert.equal(swapInIxs.length, 1);
    assert.ok(!swapInIxs.some((ix) => ix.programAddress === SPL_MEMO_PROGRAM_ID));
    const lastAcc = swapInIxs[0]!.accounts![swapInIxs[0]!.accounts!.length - 1]!;
    assert.equal(lastAcc.address, SPL_MEMO_PROGRAM_ID);
    assert.equal(lastAcc.role, AccountRole.READONLY);
    const preSplSwap = (await svm.getTokenAccount(userSplAcc)).amount;
    await execV0(svm, user, swapInIxs);
    assert.equal(preSplSwap - (await svm.getTokenAccount(userSplAcc)).amount, 500_000n);
    assert.equal((await svm.getTokenAccount(userT22MemoAcc)).amount, qIn.netUserAmountOut);

    // ── 3B. SwapBaseOut (T22 CpiGuard + TransferFee -> SPL) ─────────────────
    const psBeforeOut = getPoolStateDecoder().decode(await svm.getAccountBytes(pool2));
    const r0Out = psBeforeOut.vault0Amount - psBeforeOut.protocolFeesToken0 - psBeforeOut.fundFeesToken0 - psBeforeOut.creatorFeesToken0;
    const r1Out = psBeforeOut.vault1Amount - psBeforeOut.protocolFeesToken1 - psBeforeOut.fundFeesToken1 - psBeforeOut.creatorFeesToken1;
    const [rSplOut, rT22Out] = ord.swapped ? [r1Out, r0Out] : [r0Out, r1Out];
    const qOut = quoteSwapBaseOutput(
      200_000n,
      rT22Out,
      rSplOut,
      feeCfg,
      t22Tax,
      { transferFeeBasisPoints: 0, maximumFee: 0n },
    );
    const cpiAccState = await svm.getTokenAccount(userT22CpiAcc);
    const preSplBalOut = (await svm.getTokenAccount(userSplAcc)).amount;
    const swapOutIxs = await buildSwapBaseOutInstructions({
      payer: user,
      poolState: pool2,
      userInputToken: userT22CpiAcc,
      userOutputToken: userSplAcc,
      inputVault: t22Vault,
      outputVault: splVault,
      inputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
      outputTokenProgram: SPL_TOKEN_PROGRAM_ID,
      inputTokenMint: t22Mint.address,
      outputTokenMint: splMint.address,
      inputTokenDecimals: 6,
      maximumAmountIn: qOut.grossUserAmountIn,
      amountOut: 200_000n,
      userInputTokenState: { data: cpiAccState.data, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
      cpiGuardDelegate: delegate,
    });
    assert.equal(swapOutIxs.length, 3);
    await execV0(svm, user, swapOutIxs);
    assert.equal((await svm.getTokenAccount(userSplAcc)).amount - preSplBalOut, 200_000n);
    const postCpiSwapOut = await svm.getTokenAccount(userT22CpiAcc);
    assert.equal(cpiAccState.amount - postCpiSwapOut.amount, qOut.grossUserAmountIn);
    assert.equal(postCpiSwapOut.delegate, null);
    assert.equal(postCpiSwapOut.delegatedAmount, 0n);

    // ── 4. ZapIn & ZapOut (MemoTransfer destination on ZapOut) ───────────────
    const userLp2 = (await createTokenAccountTx(svm, payer, lpMint2, user, { is2022: false })).address;
    const preSplZap = (await svm.getTokenAccount(userSplAcc)).amount;
    const zapInIxs = await buildZapInInstructions({
      user,
      poolState: pool2,
      lpMint: lpMint2,
      userToken: userSplAcc,
      userLpToken: userLp2,
      token0Vault: v0,
      token1Vault: v1,
      tokenMint: splMint.address,
      tokenProgram: SPL_TOKEN_PROGRAM_ID,
      tokenDecimals: 6,
      inputSide: ord.swapped ? 1 : 0,
      amountIn: 400_000n,
      minimumLpOut: 1n,
    });
    await execV0(svm, user, zapInIxs);
    assert.equal(preSplZap - (await svm.getTokenAccount(userSplAcc)).amount, 400_000n);
    const zappedLp = (await svm.getTokenAccount(userLp2)).amount;
    assert.ok(zappedLp > 0n);

    const preMemoZap = (await svm.getTokenAccount(userT22MemoAcc)).amount;
    const zapOutIx = await buildZapOutInstruction({
      user,
      poolState: pool2,
      lpMint: lpMint2,
      userToken: userT22MemoAcc,
      userLpToken: userLp2,
      token0Vault: v0,
      token1Vault: v1,
      tokenMint: t22Mint.address,
      tokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
      outputSide: ord.swapped ? 0 : 1,
      lpTokenAmount: zappedLp / 2n,
      minimumAmountOut: 1n,
      userTokenState: { data: memoBytes, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
    });
    assert.equal(zapOutIx.accounts![zapOutIx.accounts!.length - 1]!.address, SPL_MEMO_PROGRAM_ID);
    await execV0(svm, user, [zapOutIx]);
    assert.ok((await svm.getTokenAccount(userT22MemoAcc)).amount > preMemoZap);
    assert.equal((await svm.getTokenAccount(userLp2)).amount, zappedLp - zappedLp / 2n);

    // ── 5. LockLp (CliffLinearVesting), ClaimLockedFee, UnlockVestedLp ──────
    const feeKeyMint = await generateKeyPairSigner();
    const [lpEscrow] = await deriveLpEscrowPda(pool2, feeKeyMint.address);
    const [escrowLpVault] = await deriveEscrowLpVaultPda(lpEscrow);
    const fkMintRent = await svm.minRent(BASE_MINT_LEN);
    await execV0(svm, payer, [
      ixSystemCreateAccount(payer, feeKeyMint, fkMintRent, BASE_MINT_LEN, SPL_TOKEN_PROGRAM_ID),
      ixInitMint2(SPL_TOKEN_PROGRAM_ID, feeKeyMint.address, 0, lpEscrow),
    ]);
    const feeKeyAta = (await createTokenAccountTx(svm, payer, feeKeyMint.address, payer, { is2022: false })).address;
    const creatorLpBal = (await svm.getTokenAccount(creatorLp2)).amount;
    const lockAmt = creatorLpBal / 4n;

    const lockIx = await buildLockLpInstruction({
      locker: payer,
      poolState: pool2,
      feeKeyMint,
      feeKeyTokenAccount: feeKeyAta,
      userLpToken: creatorLp2,
      lpMint: lpMint2,
      lockMode: 1, // CliffLinearVesting so UnlockVestedLp is also exercisable
      lpAmount: lockAmt,
      cliffTimestamp: 1_700_000_100n,
      endTimestamp: 1_700_000_200n,
      vestingBeneficiary: beneficiary.address,
    });
    await execV0(svm, payer, [lockIx]);
    assert.equal((await svm.getTokenAccount(feeKeyAta)).amount, 1n);
    assert.equal((await svm.getTokenAccount(creatorLp2)).amount, creatorLpBal - lockAmt);
    const escrowState = getLpEscrowStateDecoder().decode(await svm.getAccountBytes(lpEscrow));
    assert.equal(escrowState.currentLockedLp, lockAmt);

    // Generate bidirectional swap fees for ClaimLockedFee
    await execV0(
      svm,
      user,
      await buildSwapBaseInInstructions({
        payer: user,
        poolState: pool2,
        userInputToken: userSplAcc,
        userOutputToken: userT22MemoAcc,
        inputVault: splVault,
        outputVault: t22Vault,
        inputTokenProgram: SPL_TOKEN_PROGRAM_ID,
        outputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
        inputTokenMint: splMint.address,
        outputTokenMint: t22Mint.address,
        inputTokenDecimals: 6,
        amountIn: 5_000_000n,
        minimumAmountOut: 1n,
        userOutputTokenState: { data: memoBytes, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
      }),
    );
    await execV0(
      svm,
      user,
      await buildSwapBaseInInstructions({
        payer: user,
        poolState: pool2,
        userInputToken: userT22CpiAcc,
        userOutputToken: userSplAcc,
        inputVault: t22Vault,
        outputVault: splVault,
        inputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
        outputTokenProgram: SPL_TOKEN_PROGRAM_ID,
        inputTokenMint: t22Mint.address,
        outputTokenMint: splMint.address,
        inputTokenDecimals: 6,
        amountIn: 5_000_000n,
        minimumAmountOut: 1n,
        userInputTokenState: { data: (await svm.getTokenAccount(userT22CpiAcc)).data, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID },
        cpiGuardDelegate: delegate,
      }),
    );

    const payerT22Memo = (
      await createTokenAccountTx(svm, payer, t22Mint.address, payer, {
        is2022: true,
        hasTransferFee: true,
        enableMemo: true,
      })
    ).address;
    const payerMemoBytes = (await svm.getTokenAccount(payerT22Memo)).data;
    const [rec0, rec1, st0, st1] = ord.swapped
      ? [payerT22Memo, ct1, { data: payerMemoBytes, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID }, undefined]
      : [ct0, payerT22Memo, undefined, { data: payerMemoBytes, ownerProgram: SPL_TOKEN_2022_PROGRAM_ID }];

    const claimIx = await buildClaimLockedFeeInstruction({
      feeKeyHolder: payer,
      feeKeyTokenAccount: feeKeyAta,
      poolState: pool2,
      lpEscrow,
      escrowLpVault,
      lpMint: lpMint2,
      recipientToken0: rec0,
      recipientToken1: rec1,
      token0Vault: v0,
      token1Vault: v1,
      token0Mint,
      token1Mint,
      token0Program: token0Prog,
      token1Program: token1Prog,
      maxLpFeeShares: (1n << 64n) - 1n,
      recipientToken0State: st0,
      recipientToken1State: st1,
    });
    assert.equal(claimIx.accounts![claimIx.accounts!.length - 1]!.address, SPL_MEMO_PROGRAM_ID);
    await execV0(svm, payer, [claimIx]);
    assert.ok((await svm.getTokenAccount(payerT22Memo)).amount > 0n);

    // Advance clock past endTimestamp -> UnlockVestedLp
    await svm.advanceClock({ unixTimestamp: 1_700_000_300, deltaSlots: 5 });
    const beneficiaryLp = (await createTokenAccountTx(svm, payer, lpMint2, beneficiary, { is2022: false })).address;
    const unlockIx = await buildUnlockVestedLpInstruction({
      vestingBeneficiary: beneficiary,
      poolState: pool2,
      lpEscrow,
      escrowLpVault,
      beneficiaryLpToken: beneficiaryLp,
      lpMint: lpMint2,
      maxUnlockLp: lockAmt,
    });
    await execV0(svm, beneficiary, [unlockIx]);
    assert.equal((await svm.getTokenAccount(beneficiaryLp)).amount, lockAmt);
    const escrowAfterUnlock = getLpEscrowStateDecoder().decode(await svm.getAccountBytes(lpEscrow));
    assert.equal(escrowAfterUnlock.currentLockedLp, 0n);
    assert.equal(escrowAfterUnlock.unlockedVestedLp, lockAmt);

    // ── 6. Withdraw (into MemoTransfer T22 destination) ──────────────────────
    const preWdrMemo = (await svm.getTokenAccount(payerT22Memo)).amount;
    const preWdrSpl = (await svm.getTokenAccount(ord.swapped ? ct1 : ct0)).amount;
    const preWdrLp = (await svm.getTokenAccount(creatorLp2)).amount;
    const wdrIx = await buildWithdrawInstruction({
      withdrawer: payer,
      poolState: pool2,
      lpMint: lpMint2,
      userToken0: rec0,
      userToken1: rec1,
      userLpToken: creatorLp2,
      token0Vault: v0,
      token1Vault: v1,
      token0Mint,
      token1Mint,
      token0Program: token0Prog,
      token1Program: token1Prog,
      lpTokenAmount: 500_000n,
      minimumToken0Amount: 1n,
      minimumToken1Amount: 1n,
      userToken0State: st0,
      userToken1State: st1,
    });
    assert.equal(wdrIx.accounts![wdrIx.accounts!.length - 1]!.address, SPL_MEMO_PROGRAM_ID);
    await execV0(svm, payer, [wdrIx]);
    assert.equal(preWdrLp - (await svm.getTokenAccount(creatorLp2)).amount, 500_000n);
    assert.ok((await svm.getTokenAccount(payerT22Memo)).amount > preWdrMemo);
    assert.ok((await svm.getTokenAccount(ord.swapped ? ct1 : ct0)).amount > preWdrSpl);
  } finally {
    svm.close();
  }
});
