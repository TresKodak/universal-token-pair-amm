import assert from "node:assert/strict";
import test from "node:test";
import { AccountRole, createNoopSigner, type Address, type Blockhash } from "@solana/kit";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  ExtensionType,
  LP_ESCROW_PROGRAM_ADDRESS,
  SOLANA_TX_V0_MAX_ACCOUNTS,
  SOLANA_TX_V0_MAX_BYTES,
  SOLANA_TX_V1_MAX_ACCOUNTS,
  SOLANA_TX_V1_MAX_BYTES,
  SPL_MEMO_PROGRAM_ID,
  SPL_TOKEN_2022_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SupportMintBadgeExtMask,
  TokenCompatibilityTier,
  UNIVERSAL_AMM_PROGRAM_ADDRESS,
  assertValidAsciiBase58Address,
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
  calculateInitialLiquidity,
  classifyMintData,
  computeCompoundedEffectiveFee,
  computeCuLimitWithBuffer,
  decodeProtocolErrorCode,
  deriveCanonicalPoolPda,
  deriveEscrowLpVaultPda,
  deriveLpEscrowPda,
  deriveLpMintPda,
  derivePoolAuthorityPda,
  derivePoolVaultPda,
  estimateLoadedAccountsDataSizeLimit,
  feeConfigWithProtocolSplit,
  getCleanupUnactivatedPoolInstruction,
  getCollectEscrowExcessLamportsInstruction,
  getCollectExcessLamportsInstruction,
  getInitializeAmmConfigInstruction,
  getUpdatePoolStatusInstruction,
  interestBearingRawToUiAmount,
  quoteSwapBaseInput,
  quoteSwapBaseOutput,
  scaledUiRawToUiAmount,
  solveZapIn,
  solveZapOut,
  sortMintAddressesCanonical,
} from "./index.js";

const ADDR_CREATOR = "11111111111111111111111111111112" as Address;
const ADDR_CONFIG = "11111111111111111111111111111113" as Address;
const ADDR_POOL = "11111111111111111111111111111114" as Address;
const ADDR_MINT_A = "So11111111111111111111111111111111111111112" as Address;
const ADDR_MINT_B = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" as Address;
const ADDR_USER = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T" as Address;
const ADDR_REFERRAL = "5oVNBeEEQvYi1cX3ir8Dx5n1P7pdxydbGF2X6TxVusJm" as Address;
const ADDR_FEE_KEY_MINT = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU" as Address;
const DUMMY_BLOCKHASH = "11111111111111111111111111111111" as Blockhash;

function makeSplMintBytes(decimals = 6): Uint8Array {
  const buf = new Uint8Array(82);
  buf[44] = decimals;
  buf[45] = 1; // is_initialized
  return buf;
}

function makeT22MintWithTlvs(
  decimals: number,
  tlvs: readonly { type: number; value: Uint8Array }[],
  freezeAuthorityTag = 0,
): Uint8Array {
  let totalTlv = 0;
  for (const tlv of tlvs) {
    totalTlv += 4 + tlv.value.length;
  }
  const buf = new Uint8Array(166 + totalTlv);
  const view = new DataView(buf.buffer);
  buf[44] = decimals;
  buf[45] = 1;
  view.setUint32(46, freezeAuthorityTag, true);
  buf[165] = 1; // ACCOUNT_TYPE_MINT
  let offset = 166;
  for (const tlv of tlvs) {
    view.setUint16(offset, tlv.type, true);
    view.setUint16(offset + 2, tlv.value.length, true);
    buf.set(tlv.value, offset + 4);
    offset += 4 + tlv.value.length;
  }
  return buf;
}

function makeT22TokenAccount(opts: {
  amount?: bigint;
  memoRequired?: boolean;
  cpiGuard?: boolean;
  immutableOwner?: boolean;
}): Uint8Array {
  const tlvs: { type: number; value: Uint8Array }[] = [];
  if (opts.immutableOwner ?? true) {
    tlvs.push({ type: ExtensionType.ImmutableOwner, value: new Uint8Array(0) });
  }
  if (opts.memoRequired !== undefined) {
    tlvs.push({
      type: ExtensionType.MemoTransfer,
      value: new Uint8Array([opts.memoRequired ? 1 : 0]),
    });
  }
  if (opts.cpiGuard !== undefined) {
    tlvs.push({
      type: ExtensionType.CpiGuard,
      value: new Uint8Array([opts.cpiGuard ? 1 : 0]),
    });
  }
  const tlvSize = tlvs.reduce((acc, e) => acc + 4 + e.value.length, 0);
  const buf = new Uint8Array(166 + tlvSize);
  const view = new DataView(buf.buffer);
  view.setBigUint64(64, opts.amount ?? 1_000_000n, true);
  buf[108] = 1; // initialized
  buf[165] = 2; // ACCOUNT_TYPE_ACCOUNT
  let off = 166;
  for (const e of tlvs) {
    view.setUint16(off, e.type, true);
    view.setUint16(off + 2, e.value.length, true);
    buf.set(e.value, off + 4);
    off += 4 + e.value.length;
  }
  return buf;
}

test("golden wire layouts & discriminators match crates/amm-abi", async () => {
  const { token0Mint: m0, token1Mint: m1 } = sortMintAddressesCanonical(
    ADDR_MINT_A,
    ADDR_MINT_B,
  );
  const [[v0], [v1], [lpMint]] = await Promise.all([
    derivePoolVaultPda(ADDR_POOL, m0),
    derivePoolVaultPda(ADDR_POOL, m1),
    deriveLpMintPda(ADDR_POOL),
  ]);

  const initIx = await buildInitializePoolInstruction({
    creator: ADDR_CREATOR,
    ammConfig: ADDR_CONFIG,
    poolState: ADDR_POOL,
    token0Mint: m0,
    token1Mint: m1,
    creatorToken0: ADDR_USER,
    creatorToken1: ADDR_USER,
    token0Program: SPL_TOKEN_PROGRAM_ID,
    token1Program: SPL_TOKEN_2022_PROGRAM_ID,
    initAmount0: 1_000_000n,
    initAmount1: 2_000_000n,
    openTime: 1_700_000_000n,
  });
  assert.equal(initIx.programAddress, UNIVERSAL_AMM_PROGRAM_ADDRESS);
  assert.equal(initIx.data!.length, 40);
  assert.equal(initIx.data![0], 0);
  assert.ok(
    initIx.accounts!.some((a) => a.address === ASSOCIATED_TOKEN_PROGRAM_ID),
  );

  const [swapIx] = await buildSwapBaseInInstructions({
    payer: ADDR_USER,
    poolState: ADDR_POOL,
    userInputToken: ADDR_USER,
    userOutputToken: ADDR_REFERRAL,
    inputVault: v0,
    outputVault: v1,
    inputTokenProgram: SPL_TOKEN_PROGRAM_ID,
    outputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
    inputTokenMint: m0,
    outputTokenMint: m1,
    inputTokenDecimals: 6,
    amountIn: 500_000n,
    minimumAmountOut: 400_000n,
  });
  assert.equal(swapIx!.data!.length, 24);
  assert.equal(swapIx!.data![0], 3);

  const [swapOutIx] = await buildSwapBaseOutInstructions({
    payer: ADDR_USER,
    poolState: ADDR_POOL,
    userInputToken: ADDR_USER,
    userOutputToken: ADDR_REFERRAL,
    inputVault: v0,
    outputVault: v1,
    inputTokenProgram: SPL_TOKEN_PROGRAM_ID,
    outputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
    inputTokenMint: m0,
    outputTokenMint: m1,
    inputTokenDecimals: 6,
    maximumAmountIn: 600_000n,
    amountOut: 400_000n,
  });
  assert.equal(swapOutIx!.data!.length, 24);
  assert.equal(swapOutIx!.data![0], 4);

  const [depIx] = await buildDepositInstructions({
    depositor: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken0: ADDR_USER,
    userToken1: ADDR_USER,
    userLpToken: ADDR_USER,
    token0Vault: v0,
    token1Vault: v1,
    token0Mint: m0,
    token1Mint: m1,
    token0Program: SPL_TOKEN_PROGRAM_ID,
    token1Program: SPL_TOKEN_2022_PROGRAM_ID,
    mint0Decimals: 6,
    mint1Decimals: 6,
    lpTokenAmount: 10_000n,
    maximumToken0Amount: 100_000n,
    maximumToken1Amount: 100_000n,
  });
  assert.equal(depIx!.data!.length, 32);
  assert.equal(depIx!.data![0], 1);

  const wdrIx = await buildWithdrawInstruction({
    withdrawer: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken0: ADDR_USER,
    userToken1: ADDR_USER,
    userLpToken: ADDR_USER,
    token0Vault: v0,
    token1Vault: v1,
    token0Mint: m0,
    token1Mint: m1,
    token0Program: SPL_TOKEN_PROGRAM_ID,
    token1Program: SPL_TOKEN_2022_PROGRAM_ID,
    lpTokenAmount: 5_000n,
    minimumToken0Amount: 1n,
    minimumToken1Amount: 1n,
  });
  assert.equal(wdrIx.data!.length, 32);
  assert.equal(wdrIx.data![0], 2);

  const [zapInIx] = await buildZapInInstructions({
    user: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken: ADDR_USER,
    userLpToken: ADDR_USER,
    token0Vault: v0,
    token1Vault: v1,
    tokenMint: m0,
    tokenProgram: SPL_TOKEN_PROGRAM_ID,
    inputSide: 0,
    amountIn: 50_000n,
    minimumLpOut: 1_000n,
  });
  assert.equal(zapInIx!.data!.length, 24);
  assert.equal(zapInIx!.data![0], 5);

  const zapOutIx = await buildZapOutInstruction({
    user: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken: ADDR_USER,
    userLpToken: ADDR_USER,
    token0Vault: v0,
    token1Vault: v1,
    tokenMint: m1,
    tokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
    outputSide: 1,
    lpTokenAmount: 5_000n,
    minimumAmountOut: 1n,
  });
  assert.equal(zapOutIx.data!.length, 24);
  assert.equal(zapOutIx.data![0], 6);

  const lockIx = await buildLockLpInstruction({
    locker: ADDR_USER,
    poolState: ADDR_POOL,
    feeKeyMint: ADDR_FEE_KEY_MINT,
    feeKeyTokenAccount: ADDR_USER,
    userLpToken: ADDR_USER,
    lpMint,
    lockMode: 0,
    lpAmount: 5_000n,
    cliffTimestamp: 0n,
    endTimestamp: 0n,
    vestingBeneficiary: ADDR_USER,
  });
  assert.equal(lockIx.programAddress, LP_ESCROW_PROGRAM_ADDRESS);
  assert.equal(lockIx.data!.length, 64);
  assert.equal(lockIx.data![0], 7);

  const [lpEscrow] = await deriveLpEscrowPda(ADDR_POOL, ADDR_FEE_KEY_MINT);
  const [escrowLpVault] = await deriveEscrowLpVaultPda(lpEscrow);
  const claimIx = await buildClaimLockedFeeInstruction({
    feeKeyHolder: ADDR_USER,
    feeKeyTokenAccount: ADDR_USER,
    poolState: ADDR_POOL,
    lpEscrow,
    escrowLpVault,
    lpMint,
    recipientToken0: ADDR_USER,
    recipientToken1: ADDR_USER,
    token0Vault: v0,
    token1Vault: v1,
    token0Mint: m0,
    token1Mint: m1,
    token0Program: SPL_TOKEN_PROGRAM_ID,
    token1Program: SPL_TOKEN_2022_PROGRAM_ID,
    maxLpFeeShares: 1_000n,
  });
  assert.equal(claimIx.programAddress, LP_ESCROW_PROGRAM_ADDRESS);
  assert.equal(claimIx.data!.length, 16);
  assert.equal(claimIx.data![0], 8);

  const unlockIx = await buildUnlockVestedLpInstruction({
    vestingBeneficiary: ADDR_USER,
    poolState: ADDR_POOL,
    lpEscrow,
    escrowLpVault,
    beneficiaryLpToken: ADDR_USER,
    lpMint,
    maxUnlockLp: 2_500n,
  });
  assert.equal(unlockIx.data!.length, 16);
  assert.equal(unlockIx.data![0], 9);

  const creatorSigner = createNoopSigner(ADDR_CREATOR);
  assert.equal(
    getInitializeAmmConfigInstruction({
      authority: creatorSigner,
      ammConfig: ADDR_CONFIG,
      protocolFeeRecipient: ADDR_CREATOR,
      fundFeeRecipient: ADDR_CREATOR,
      emergencyPauseAuthority: ADDR_CREATOR,
      systemProgram: "11111111111111111111111111111111" as Address,
      governanceProof: ADDR_CONFIG,
      opsAuthority: ADDR_CREATOR,
      eventAuthority: ADDR_POOL,
      program: UNIVERSAL_AMM_PROGRAM_ADDRESS,
      disableCreatePool: 0,
      index: 0,
      tradeFeeRate: 2500,
      protocolFeeRate: 120000,
      fundFeeRate: 40000,
      defaultCreatorFeeRate: 0,
      referralCarveoutRate: 0,
      curveSupportMask: 1,
      createPoolFeeLamports: 0n,
    }).data.length,
    40,
  );
  assert.equal(
    getUpdatePoolStatusInstruction({
      authority: creatorSigner,
      ammConfig: ADDR_CONFIG,
      poolState: ADDR_POOL,
      eventAuthority: ADDR_POOL,
      program: UNIVERSAL_AMM_PROGRAM_ADDRESS,
      newStatus: 0,
    }).data.length,
    8,
  );
  assert.equal(
    getCleanupUnactivatedPoolInstruction({
      caller: creatorSigner,
      poolAuthority: ADDR_POOL,
      poolState: ADDR_POOL,
      poolCreatorRecipient: ADDR_CREATOR,
      token0Vault: v0,
      token1Vault: v1,
      token0Program: SPL_TOKEN_PROGRAM_ID,
      token1Program: SPL_TOKEN_2022_PROGRAM_ID,
      eventAuthority: ADDR_POOL,
      program: UNIVERSAL_AMM_PROGRAM_ADDRESS,
    }).data.length,
    8,
  );
  assert.equal(
    getCollectExcessLamportsInstruction({
      opsAuthority: creatorSigner,
      ammConfig: ADDR_CONFIG,
      recipient: ADDR_CREATOR,
      poolState: ADDR_POOL,
      poolAuthority: ADDR_POOL,
      targetAccount: v0,
      tokenProgram: SPL_TOKEN_PROGRAM_ID,
      eventAuthority: ADDR_POOL,
      program: UNIVERSAL_AMM_PROGRAM_ADDRESS,
      accountShape: 1,
    }).data.length,
    8,
  );
  assert.equal(
    getCollectEscrowExcessLamportsInstruction({
      opsAuthority: creatorSigner,
      ammConfig: ADDR_CONFIG,
      recipient: ADDR_CREATOR,
      poolState: ADDR_POOL,
      poolAuthority: ADDR_POOL,
      targetAccount: lpEscrow,
      tokenProgram: SPL_TOKEN_PROGRAM_ID,
      eventAuthority: ADDR_POOL,
      program: LP_ESCROW_PROGRAM_ADDRESS,
      accountShape: 0,
    }).data.length,
    8,
  );

  assert.equal(decodeProtocolErrorCode(6000)?.code, 6000);
  assert.equal(decodeProtocolErrorCode(6048)?.code, 6048);
  assert.equal(decodeProtocolErrorCode(6077)?.code, 6077);
});

test("Token-2022 mint classifier enforces Tier-1/2/3 & InterestBearing + ScaledUi mutual exclusion", () => {
  const spl = classifyMintData(makeSplMintBytes(9), SPL_TOKEN_PROGRAM_ID, 10n);
  assert.equal(spl.tier, TokenCompatibilityTier.Tier1PermissionlessNative);
  assert.equal(spl.decimals, 9);

  // Revoked TransferHook (all zeros) -> Tier 1 permissionless
  const revokedHook = classifyMintData(
    makeT22MintWithTlvs(6, [{ type: ExtensionType.TransferHook, value: new Uint8Array(64) }]),
    SPL_TOKEN_2022_PROGRAM_ID,
    10n,
  );
  assert.equal(revokedHook.tier, TokenCompatibilityTier.Tier1PermissionlessNative);
  assert.equal(revokedHook.hasRevokedTransferHook, true);

  // Reactivatable TransferHook (authority nonzero, program zero) -> Tier 2
  const hookAuthOnly = new Uint8Array(64);
  hookAuthOnly[0] = 7;
  const reactivatable = classifyMintData(
    makeT22MintWithTlvs(6, [{ type: ExtensionType.TransferHook, value: hookAuthOnly }]),
    SPL_TOKEN_2022_PROGRAM_ID,
    10n,
  );
  assert.equal(reactivatable.tier, TokenCompatibilityTier.Tier2SandboxedOrBadge);
  assert.equal(reactivatable.hasActiveOrUpdatableHook, true);

  // Tier 2 badges mask (non-zero delegate/close authority and active freezeAuthority for DefaultFrozen)
  const nonZeroKey = new Uint8Array(32).fill(9);
  const badgeMint = classifyMintData(
    makeT22MintWithTlvs(
      6,
      [
        { type: ExtensionType.PermanentDelegate, value: nonZeroKey },
        { type: ExtensionType.DefaultAccountState, value: new Uint8Array([2]) },
        { type: ExtensionType.Pausable, value: new Uint8Array(33) },
        { type: ExtensionType.MintCloseAuthority, value: nonZeroKey },
        { type: ExtensionType.TokenGroupMember, value: new Uint8Array(72) },
      ],
      1,
    ),
    SPL_TOKEN_2022_PROGRAM_ID,
    10n,
  );
  assert.equal(badgeMint.tier, TokenCompatibilityTier.Tier2SandboxedOrBadge);
  assert.equal(
    badgeMint.requiredBadgeMask,
    SupportMintBadgeExtMask.PermanentDelegate |
      SupportMintBadgeExtMask.DefaultFrozen |
      SupportMintBadgeExtMask.Pausable |
      SupportMintBadgeExtMask.MintClose |
      SupportMintBadgeExtMask.GroupMember,
  );

  // Hard blocked: NonTransferable (6040), ConfidentialTransferMint/Fee/MintBurn (6041), Pausable paused (6047), Unknown ext (6049)
  assert.equal(
    classifyMintData(
      makeT22MintWithTlvs(6, [{ type: ExtensionType.NonTransferable, value: new Uint8Array(0) }]),
      SPL_TOKEN_2022_PROGRAM_ID,
      10n,
    ).blockReasonCode,
    6040,
  );
  assert.equal(
    classifyMintData(
      makeT22MintWithTlvs(6, [{ type: ExtensionType.ConfidentialTransferMint, value: new Uint8Array(97) }]),
      SPL_TOKEN_2022_PROGRAM_ID,
      10n,
    ).blockReasonCode,
    6041,
  );
  const pausedVal = new Uint8Array(33);
  pausedVal[32] = 1;
  assert.equal(
    classifyMintData(
      makeT22MintWithTlvs(6, [{ type: ExtensionType.Pausable, value: pausedVal }]),
      SPL_TOKEN_2022_PROGRAM_ID,
      10n,
    ).blockReasonCode,
    6047,
  );
  assert.equal(
    classifyMintData(
      makeT22MintWithTlvs(6, [{ type: 999, value: new Uint8Array(4) }]),
      SPL_TOKEN_2022_PROGRAM_ID,
      10n,
    ).blockReasonCode,
    6049,
  );

  // Mutual exclusion InterestBearingConfig + ScaledUiAmount -> 6048
  const both = classifyMintData(
    makeT22MintWithTlvs(6, [
      { type: ExtensionType.InterestBearingConfig, value: new Uint8Array(52) },
      { type: ExtensionType.ScaledUiAmount, value: new Uint8Array(56) },
    ]),
    SPL_TOKEN_2022_PROGRAM_ID,
    10n,
  );
  assert.equal(both.tier, TokenCompatibilityTier.Tier3HardBlocked);
  assert.equal(both.blockReasonCode, 6048);

  // UI helpers keep curve math on raw principal
  const ibUi = interestBearingRawToUiAmount(
    1_000_000n,
    6,
    {
      rateAuthority: ADDR_CREATOR,
      initializationTimestamp: 0n,
      preUpdateAverageRateBps: 0,
      lastUpdateTimestamp: 0n,
      currentRateBps: 500, // 5% APY
    },
    31_557_600n,
  );
  assert.ok(ibUi > 1.05 && ibUi < 1.052);

  const scaledUi = scaledUiRawToUiAmount(
    1_000_000n,
    6,
    {
      authority: ADDR_CREATOR,
      multiplier: 2.0,
      newMultiplierEffectiveTimestamp: 200n,
      newMultiplier: 3.0,
    },
    250n,
  );
  assert.equal(scaledUi, 3.0);
});

test("CVE-2025-27611 strict ASCII Base58 & canonical PDA ordering", async () => {
  assert.doesNotThrow(() => assertValidAsciiBase58Address(ADDR_MINT_A));
  // Non-ASCII homograph Cyrillic 'а'
  assert.throws(() => assertValidAsciiBase58Address("So1111111111111111111111111111111111111111\u0430"));
  assert.throws(() => assertValidAsciiBase58Address("0OIl"));

  const { token0Mint: m0, token1Mint: m1, swapped } = sortMintAddressesCanonical(
    ADDR_MINT_A,
    ADDR_MINT_B,
  );
  const rev = sortMintAddressesCanonical(ADDR_MINT_B, ADDR_MINT_A);
  assert.equal(m0, rev.token0Mint);
  assert.equal(m1, rev.token1Mint);
  assert.notEqual(swapped, rev.swapped);

  const [pda] = await deriveCanonicalPoolPda(0, ADDR_CONFIG, m0, m1, 0);
  const [pda2] = await deriveCanonicalPoolPda(0, ADDR_CONFIG, rev.token0Mint, rev.token1Mint, 0);
  assert.equal(pda, pda2);
  const [auth] = await derivePoolAuthorityPda(pda);
  assert.ok(auth.length > 32);
});

test("Compounded fee quotes, CPMM, and Zap math match integer invariants", () => {
  const feeCfg = feeConfigWithProtocolSplit(2500n, 120_000n, 40_000n, 500n);
  const inTax = { transferFeeBasisPoints: 100, maximumFee: 500_000n }; // 1%
  const outTax = { transferFeeBasisPoints: 200, maximumFee: 500_000n }; // 2%

  const qIn = quoteSwapBaseInput(1_000_000n, 10_000_000n, 10_000_000n, feeCfg, inTax, outTax);
  assert.equal(qIn.inboundTransferFee, 10_000n);
  assert.equal(qIn.swap.amountIn, 990_000n);
  assert.ok(qIn.swap.netAmountIn < 990_000n);
  assert.ok(qIn.outboundTransferFee > 0n);
  assert.equal(qIn.netUserAmountOut + qIn.outboundTransferFee, qIn.swap.amountOut);

  const compounded = computeCompoundedEffectiveFee(feeCfg, inTax, outTax);
  assert.ok(compounded.effectiveFeePpm > 32_000n);

  const qOut = quoteSwapBaseOutput(qIn.netUserAmountOut, 10_000_000n, 10_000_000n, feeCfg, inTax, outTax);
  assert.ok(qOut.netUserAmountOut >= qIn.netUserAmountOut);
  const roundTripIn = quoteSwapBaseInput(qOut.grossUserAmountIn, 10_000_000n, 10_000_000n, feeCfg, inTax, outTax);
  assert.ok(roundTripIn.netUserAmountOut >= qIn.netUserAmountOut);
  const diff = qIn.grossAmountIn >= qOut.grossUserAmountIn
    ? qIn.grossAmountIn - qOut.grossUserAmountIn
    : qOut.grossUserAmountIn - qIn.grossAmountIn;
  assert.ok(diff <= 5n, `Expected small integer floor rounding delta, got ${diff}`);

  const initLp = calculateInitialLiquidity(1_000_000n, 4_000_000n);
  assert.equal(initLp.creatorLp, 2_000_000n - 1_000n);
  assert.equal(initLp.totalLpSupply, 2_000_000n);

  const zIn = solveZapIn(500_000n, 10_000_000n, 10_000_000n, 10_000_000n, feeCfg);
  assert.ok(zIn.lpMinted > 0n);
  const zOut = solveZapOut(
    zIn.lpMinted,
    10_000_000n + 500_000n,
    10_000_000n,
    10_000_000n + zIn.lpMinted,
    feeCfg,
  );
  assert.ok(zOut.netAmountOut > 0n && zOut.netAmountOut < 500_000n);
});

test("Mandatory MemoTransfer, CpiGuard, and v0/v1 compute budget transaction builders", async () => {
  const { token0Mint: m0, token1Mint: m1 } = sortMintAddressesCanonical(
    ADDR_MINT_A,
    ADDR_MINT_B,
  );
  const [[v0], [v1], [lpMint]] = await Promise.all([
    derivePoolVaultPda(ADDR_POOL, m0),
    derivePoolVaultPda(ADDR_POOL, m1),
    deriveLpMintPda(ADDR_POOL),
  ]);

  const memoRequiredAcc = {
    data: makeT22TokenAccount({ memoRequired: true }),
    ownerProgram: SPL_TOKEN_2022_PROGRAM_ID,
  };
  const cpiGuardAcc = {
    data: makeT22TokenAccount({ cpiGuard: true }),
    ownerProgram: SPL_TOKEN_2022_PROGRAM_ID,
  };

  // SwapBaseIn with CpiGuard source + MemoTransfer destination + referral + hook
  const swapIxs = await buildSwapBaseInInstructions({
    payer: ADDR_USER,
    poolState: ADDR_POOL,
    userInputToken: ADDR_USER,
    userOutputToken: ADDR_REFERRAL,
    inputVault: v0,
    outputVault: v1,
    inputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
    outputTokenProgram: SPL_TOKEN_2022_PROGRAM_ID,
    inputTokenMint: m0,
    outputTokenMint: m1,
    inputTokenDecimals: 6,
    amountIn: 100_000n,
    minimumAmountOut: 50_000n,
    referralTokenAccount: ADDR_REFERRAL,
    hookOutExtraAccounts: [{ address: ADDR_CONFIG, role: AccountRole.READONLY }],
    userInputTokenState: cpiGuardAcc,
    userOutputTokenState: memoRequiredAcc,
    cpiGuardDelegate: ADDR_CREATOR,
  });

  // ApproveChecked -> SwapBaseIn -> Revoke (ZERO standalone spl_memo instruction!)
  assert.equal(swapIxs.length, 3);
  assert.equal(swapIxs[0]!.programAddress, SPL_TOKEN_2022_PROGRAM_ID);
  assert.equal(swapIxs[0]!.data![0], 13); // ApproveChecked
  assert.equal(swapIxs[1]!.programAddress, UNIVERSAL_AMM_PROGRAM_ADDRESS);
  assert.equal(swapIxs[2]!.programAddress, SPL_TOKEN_2022_PROGRAM_ID);
  assert.equal(swapIxs[2]!.data![0], 5); // Revoke
  assert.ok(!swapIxs.some((ix) => ix.programAddress === SPL_MEMO_PROGRAM_ID));

  // Trailing SPL_MEMO_PROGRAM_ID MUST be last after referral & hook accounts, READONLY
  const ammAccounts = swapIxs[1]!.accounts!;
  const lastAccount = ammAccounts[ammAccounts.length - 1]!;
  assert.equal(lastAccount.address, SPL_MEMO_PROGRAM_ID);
  assert.equal(lastAccount.role, AccountRole.READONLY);

  // Withdraw & ZapOut & ClaimLockedFee also append SPL_MEMO_PROGRAM_ID as trailing READONLY
  const wdrMemo = await buildWithdrawInstruction({
    withdrawer: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken0: ADDR_USER,
    userToken1: ADDR_USER,
    userLpToken: ADDR_USER,
    token0Vault: v0,
    token1Vault: v1,
    token0Mint: m0,
    token1Mint: m1,
    token0Program: SPL_TOKEN_2022_PROGRAM_ID,
    token1Program: SPL_TOKEN_PROGRAM_ID,
    lpTokenAmount: 100n,
    minimumToken0Amount: 1n,
    minimumToken1Amount: 1n,
    userToken0State: memoRequiredAcc,
  });
  assert.equal(
    wdrMemo.accounts![wdrMemo.accounts!.length - 1]!.address,
    SPL_MEMO_PROGRAM_ID,
  );

  // Compute budget v0 & v1 builders
  const loadedBytes = estimateLoadedAccountsDataSizeLimit(
    [
      { address: ADDR_POOL, dataBytes: 1024 },
      { address: v0, dataBytes: 170 },
    ],
    2048,
  );
  assert.ok(loadedBytes > 2048);
  assert.equal(computeCuLimitWithBuffer(100_000), 110_000);

  const txV0 = buildComputeBudgetTransactionMessage({
    version: 0,
    feePayer: ADDR_USER,
    lifetime: { blockhash: DUMMY_BLOCKHASH, lastValidBlockHeight: 100n },
    instructions: swapIxs,
    simulatedCu: 100_000,
    loadedAccountsDataSizeBytes: loadedBytes,
    microLamportsPerCu: 1_000n,
  });
  assert.equal(txV0.version, 0);
  assert.equal(txV0.maxByteSize, SOLANA_TX_V0_MAX_BYTES);
  assert.equal(txV0.maxAccounts, SOLANA_TX_V0_MAX_ACCOUNTS);
  assert.equal(txV0.computeUnitLimit, 110_000);

  const txV1 = buildComputeBudgetTransactionMessage({
    version: 1,
    feePayer: ADDR_USER,
    lifetime: { blockhash: DUMMY_BLOCKHASH, lastValidBlockHeight: 100n },
    instructions: swapIxs,
    simulatedCu: 100_000,
    loadedAccountsDataSizeBytes: loadedBytes,
    microLamportsPerCu: 1_000n,
  });
  assert.equal(txV1.version, 1);
  assert.equal(txV1.maxByteSize, SOLANA_TX_V1_MAX_BYTES);
  assert.equal(txV1.maxAccounts, SOLANA_TX_V1_MAX_ACCOUNTS);
});

test("Mixed CpiGuard Deposit authorizes ALL legs, rejects missing decimals, and guards pre-open distinct delegates", async () => {
  const { token0Mint: m0, token1Mint: m1 } = sortMintAddressesCanonical(
    ADDR_MINT_A,
    ADDR_MINT_B,
  );
  const [[v0], [v1], [lpMint]] = await Promise.all([
    derivePoolVaultPda(ADDR_POOL, m0),
    derivePoolVaultPda(ADDR_POOL, m1),
    deriveLpMintPda(ADDR_POOL),
  ]);

  const cpiGuardAcc = {
    data: makeT22TokenAccount({ cpiGuard: true }),
    ownerProgram: SPL_TOKEN_2022_PROGRAM_ID,
  };
  const splAcc = {
    data: new Uint8Array(165),
    ownerProgram: SPL_TOKEN_PROGRAM_ID,
  };

  // (a) token_0 guarded T22 (decimals 6) + token_1 SPL (decimals 8)
  const mixed0 = await buildDepositInstructions({
    depositor: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken0: ADDR_USER,
    userToken1: ADDR_REFERRAL,
    userLpToken: ADDR_POOL,
    token0Vault: v0,
    token1Vault: v1,
    token0Mint: m0,
    token1Mint: m1,
    token0Program: SPL_TOKEN_2022_PROGRAM_ID,
    token1Program: SPL_TOKEN_PROGRAM_ID,
    mint0Decimals: 6,
    mint1Decimals: 8,
    lpTokenAmount: 100n,
    maximumToken0Amount: 200n,
    maximumToken1Amount: 300n,
    userToken0State: cpiGuardAcc,
    userToken1State: splAcc,
    cpiGuardDelegate: ADDR_CREATOR,
  });
  assert.equal(mixed0.length, 5);
  assert.equal(mixed0[0]!.programAddress, SPL_TOKEN_2022_PROGRAM_ID);
  assert.equal(mixed0[0]!.data![0], 13);
  assert.equal(mixed0[0]!.data![9], 6);
  assert.equal(mixed0[1]!.programAddress, SPL_TOKEN_PROGRAM_ID);
  assert.equal(mixed0[1]!.data![0], 13);
  assert.equal(mixed0[1]!.data![9], 8);
  assert.equal(mixed0[2]!.programAddress, UNIVERSAL_AMM_PROGRAM_ADDRESS);
  assert.equal(mixed0[2]!.accounts![0]!.address, ADDR_CREATOR);
  assert.equal(mixed0[3]!.programAddress, SPL_TOKEN_2022_PROGRAM_ID);
  assert.equal(mixed0[3]!.data![0], 5);
  assert.equal(mixed0[4]!.programAddress, SPL_TOKEN_PROGRAM_ID);
  assert.equal(mixed0[4]!.data![0], 5);

  // (b) Only userToken1State passed (guarded), userToken0State omitted (SPL) -> still approves & revokes BOTH!
  const mixed1Only = await buildDepositInstructions({
    depositor: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken0: ADDR_USER,
    userToken1: ADDR_REFERRAL,
    userLpToken: ADDR_POOL,
    token0Vault: v0,
    token1Vault: v1,
    token0Mint: m0,
    token1Mint: m1,
    token0Program: SPL_TOKEN_PROGRAM_ID,
    token1Program: SPL_TOKEN_2022_PROGRAM_ID,
    mint0Decimals: 8,
    mint1Decimals: 6,
    lpTokenAmount: 100n,
    maximumToken0Amount: 200n,
    maximumToken1Amount: 300n,
    userToken1State: cpiGuardAcc,
    cpiGuardDelegate: ADDR_CREATOR,
  });
  assert.equal(mixed1Only.length, 5);
  assert.equal(mixed1Only[0]!.programAddress, SPL_TOKEN_PROGRAM_ID);
  assert.equal(mixed1Only[0]!.data![9], 8);
  assert.equal(mixed1Only[1]!.programAddress, SPL_TOKEN_2022_PROGRAM_ID);
  assert.equal(mixed1Only[1]!.data![9], 6);

  // Zero legs guarded -> preserves single instruction even without decimals
  const unguarded = await buildDepositInstructions({
    depositor: ADDR_USER,
    poolState: ADDR_POOL,
    lpMint,
    userToken0: ADDR_USER,
    userToken1: ADDR_REFERRAL,
    userLpToken: ADDR_POOL,
    token0Vault: v0,
    token1Vault: v1,
    token0Mint: m0,
    token1Mint: m1,
    token0Program: SPL_TOKEN_PROGRAM_ID,
    token1Program: SPL_TOKEN_PROGRAM_ID,
    lpTokenAmount: 100n,
    maximumToken0Amount: 200n,
    maximumToken1Amount: 300n,
    userToken0State: splAcc,
    cpiGuardDelegate: ADDR_CREATOR,
  });
  assert.equal(unguarded.length, 1);
  assert.equal(unguarded[0]!.accounts![0]!.address, ADDR_USER);

  // Missing mint decimals when CpiGuard triggers -> explicit error (no silent fallback to 9)
  await assert.rejects(
    () =>
      buildDepositInstructions({
        depositor: ADDR_USER,
        poolState: ADDR_POOL,
        lpMint,
        userToken0: ADDR_USER,
        userToken1: ADDR_REFERRAL,
        userLpToken: ADDR_POOL,
        token0Vault: v0,
        token1Vault: v1,
        token0Mint: m0,
        token1Mint: m1,
        token0Program: SPL_TOKEN_2022_PROGRAM_ID,
        token1Program: SPL_TOKEN_PROGRAM_ID,
        mint0Decimals: 6,
        lpTokenAmount: 100n,
        maximumToken0Amount: 200n,
        maximumToken1Amount: 300n,
        userToken0State: cpiGuardAcc,
        cpiGuardDelegate: ADDR_CREATOR,
      }),
    /mint0Decimals and mint1Decimals/,
  );

  // Pre-open distinct delegate rejection -> explicit PoolNotYetOpen (6007) error
  await assert.rejects(
    () =>
      buildDepositInstructions({
        depositor: ADDR_USER,
        poolState: ADDR_POOL,
        lpMint,
        userToken0: ADDR_USER,
        userToken1: ADDR_REFERRAL,
        userLpToken: ADDR_POOL,
        token0Vault: v0,
        token1Vault: v1,
        token0Mint: m0,
        token1Mint: m1,
        token0Program: SPL_TOKEN_2022_PROGRAM_ID,
        token1Program: SPL_TOKEN_PROGRAM_ID,
        mint0Decimals: 6,
        mint1Decimals: 8,
        lpTokenAmount: 100n,
        maximumToken0Amount: 200n,
        maximumToken1Amount: 300n,
        poolOpenTime: 2_000_000_000n,
        currentUnixTimestamp: 1_700_000_000n,
        userToken0State: cpiGuardAcc,
        cpiGuardDelegate: ADDR_CREATOR,
      }),
    /PoolNotYetOpen \(6007\)/,
  );
});
