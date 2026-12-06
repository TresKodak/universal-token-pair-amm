export const FEE_RATE_DENOMINATOR = 1_000_000n;
export const BPS_DENOMINATOR = 10_000n;
export const MAX_TOTAL_FEE_RATE = 990_000n;
export const MAX_TRANSFER_FEE_BASIS_POINTS = 10_000;
export const MINIMUM_LIQUIDITY = 1_000n;
export const MINIMUM_GEOMETRIC_MEAN = 100n;

const U64_MAX = (1n << 64n) - 1n;

export interface TransferFeeConfig {
  readonly transferFeeBasisPoints: number;
  readonly maximumFee: bigint;
}

export interface InverseTransferFee {
  readonly grossAmount: bigint;
  readonly transferFee: bigint;
  readonly netReceived: bigint;
}

export interface FeeConfig {
  readonly tradeFeeRate: bigint;
  readonly protocolFeeRate: bigint;
  readonly fundFeeRate: bigint;
  readonly creatorFeeRate: bigint;
}

export interface FeeBreakdown {
  readonly grossAmount: bigint;
  readonly netAmount: bigint;
  readonly tradeFee: bigint;
  readonly protocolFee: bigint;
  readonly fundFee: bigint;
  readonly creatorFee: bigint;
  readonly totalFee: bigint;
}

export interface SwapBaseInputResult {
  readonly amountIn: bigint;
  readonly netAmountIn: bigint;
  readonly amountOut: bigint;
  readonly tradeFee: bigint;
  readonly protocolFee: bigint;
  readonly fundFee: bigint;
  readonly creatorFee: bigint;
  readonly totalFee: bigint;
  readonly newReserveIn: bigint;
  readonly newReserveOut: bigint;
}

export interface SwapBaseOutputResult {
  readonly amountIn: bigint;
  readonly netAmountIn: bigint;
  readonly amountOut: bigint;
  readonly tradeFee: bigint;
  readonly protocolFee: bigint;
  readonly fundFee: bigint;
  readonly creatorFee: bigint;
  readonly totalFee: bigint;
  readonly newReserveIn: bigint;
  readonly newReserveOut: bigint;
}

export interface CompoundedEffectiveFee {
  /** Exact compounded effective fee rate in parts-per-million (`0..=1_000_000`, rounded up conservatively). */
  readonly effectiveFeePpm: bigint;
  /** Exact compounded effective fee rate in basis points (`0..=10_000`, `effectiveFeePercent * 100`). */
  readonly effectiveFeeBps: number;
  /** Exact compounded effective fee fraction in `[0, 1]` for UI display. */
  readonly effectiveFeeRatio: number;
  readonly inboundTransferFeeBps: number;
  readonly ammFeePpm: bigint;
  readonly outboundTransferFeeBps: number;
}

export interface QuotedSwapInputResult {
  readonly grossAmountIn: bigint;
  readonly inboundTransferFee: bigint;
  readonly swap: SwapBaseInputResult;
  readonly outboundTransferFee: bigint;
  readonly netUserAmountOut: bigint;
  readonly compoundedEffectiveFee: CompoundedEffectiveFee;
}

export interface QuotedSwapOutputResult {
  readonly grossUserAmountIn: bigint;
  readonly inboundTransferFee: bigint;
  readonly swap: SwapBaseOutputResult;
  readonly outboundTransferFee: bigint;
  readonly netUserAmountOut: bigint;
  readonly compoundedEffectiveFee: CompoundedEffectiveFee;
}

export interface ZapInQuoteResult {
  readonly amountInTotal: bigint;
  readonly inboundTransferFee: bigint;
  readonly netAmountIn: bigint;
  readonly swapAmount: bigint;
  readonly virtualPairedOut: bigint;
  readonly remainingDepositIn: bigint;
  readonly lpMinted: bigint;
  readonly virtualSwap: SwapBaseInputResult;
  readonly newReserveIn: bigint;
  readonly newReserveOut: bigint;
  readonly newLpSupply: bigint;
}

export interface ZapOutQuoteResult {
  readonly lpBurned: bigint;
  readonly withdrawnDesired: bigint;
  readonly withdrawnPaired: bigint;
  readonly swappedDesired: bigint;
  readonly grossAmountOut: bigint;
  readonly outboundTransferFee: bigint;
  readonly netAmountOut: bigint;
  readonly tradeFeePaired: bigint;
  readonly protocolFeePaired: bigint;
  readonly fundFeePaired: bigint;
  readonly creatorFeePaired: bigint;
  readonly newReserveDesired: bigint;
  readonly newReservePaired: bigint;
  readonly newLpSupply: bigint;
}

function assertU64(value: bigint, label = "u64"): bigint {
  if (value < 0n || value > U64_MAX) {
    throw new Error(`Value out of u64 range (${label}): ${value}`);
  }
  return value;
}

export function mulDivFloor(a: bigint, b: bigint, denom: bigint): bigint {
  if (denom <= 0n) {
    throw new Error("Division by zero");
  }
  return (a * b) / denom;
}

export function mulDivCeil(a: bigint, b: bigint, denom: bigint): bigint {
  if (denom <= 0n) {
    throw new Error("Division by zero");
  }
  const prod = a * b;
  if (prod === 0n) return 0n;
  return (prod + denom - 1n) / denom;
}

export function isqrtBigInt(n: bigint): bigint {
  if (n < 0n) {
    throw new Error("Square root of negative bigint");
  }
  if (n < 2n) return n;
  let x = n;
  let y = (x + 1n) >> 1n;
  while (y < x) {
    x = y;
    y = (x + n / x) >> 1n;
  }
  return x;
}

export function calculateTransferFee(
  grossAmount: bigint,
  config: TransferFeeConfig,
): bigint {
  assertU64(grossAmount, "grossAmount");
  const bps = config.transferFeeBasisPoints;
  if (bps < 0 || bps > MAX_TRANSFER_FEE_BASIS_POINTS) {
    throw new Error(`Invalid transferFeeBasisPoints: ${bps}`);
  }
  if (grossAmount === 0n || bps === 0 || config.maximumFee === 0n) {
    return 0n;
  }
  if (bps === MAX_TRANSFER_FEE_BASIS_POINTS) {
    return grossAmount < config.maximumFee ? grossAmount : config.maximumFee;
  }
  const rawFee = mulDivCeil(grossAmount, BigInt(bps), BPS_DENOMINATOR);
  const capped = rawFee < config.maximumFee ? rawFee : config.maximumFee;
  return capped < grossAmount ? capped : grossAmount;
}

export function calculateNetReceived(
  grossAmount: bigint,
  config: TransferFeeConfig,
): bigint {
  return grossAmount - calculateTransferFee(grossAmount, config);
}

export function calculateInverseTransferFee(
  targetNet: bigint,
  config: TransferFeeConfig,
): InverseTransferFee {
  assertU64(targetNet, "targetNet");
  const bps = config.transferFeeBasisPoints;
  if (bps < 0 || bps > MAX_TRANSFER_FEE_BASIS_POINTS) {
    throw new Error(`Invalid transferFeeBasisPoints: ${bps}`);
  }
  if (targetNet === 0n) {
    return { grossAmount: 0n, transferFee: 0n, netReceived: 0n };
  }
  if (bps === 0 || config.maximumFee === 0n) {
    return { grossAmount: targetNet, transferFee: 0n, netReceived: targetNet };
  }
  const xCapped = targetNet + config.maximumFee;
  const xStar =
    bps === MAX_TRANSFER_FEE_BASIS_POINTS
      ? xCapped
      : (() => {
          const oneMinusBps = BPS_DENOMINATOR - BigInt(bps);
          const xUncapped = mulDivCeil(targetNet, BPS_DENOMINATOR, oneMinusBps);
          return xCapped < xUncapped ? xCapped : xUncapped;
        })();

  const grossAmount = assertU64(xStar, "inverseGrossAmount");
  const transferFee = calculateTransferFee(grossAmount, config);
  const netReceived = grossAmount - transferFee;
  if (netReceived < targetNet) {
    throw new Error("Inverse transfer fee invariant failed");
  }
  return { grossAmount, transferFee, netReceived };
}

export function feeConfigWithProtocolSplit(
  totalTradeFeeRate: bigint,
  protocolSharePpm: bigint,
  fundSharePpm: bigint,
  creatorFeeRate: bigint,
): FeeConfig {
  if (protocolSharePpm + fundSharePpm > FEE_RATE_DENOMINATOR) {
    throw new Error("protocolSharePpm + fundSharePpm exceeds 1_000_000");
  }
  const protocolFeeRate = mulDivFloor(
    totalTradeFeeRate,
    protocolSharePpm,
    FEE_RATE_DENOMINATOR,
  );
  const fundFeeRate = mulDivFloor(
    totalTradeFeeRate,
    fundSharePpm,
    FEE_RATE_DENOMINATOR,
  );
  const tradeFeeRate = totalTradeFeeRate - protocolFeeRate - fundFeeRate;
  const total =
    tradeFeeRate + protocolFeeRate + fundFeeRate + creatorFeeRate;
  if (total > MAX_TOTAL_FEE_RATE) {
    throw new Error(`Total fee rate ${total} exceeds MAX_TOTAL_FEE_RATE`);
  }
  return { tradeFeeRate, protocolFeeRate, fundFeeRate, creatorFeeRate };
}

export function calculateFeeFloorMinOne(amount: bigint, rate: bigint): bigint {
  if (rate >= FEE_RATE_DENOMINATOR) {
    throw new Error(`Fee rate ${rate} >= 1_000_000`);
  }
  if (amount === 0n || rate === 0n) {
    return 0n;
  }
  const floored = mulDivFloor(amount, rate, FEE_RATE_DENOMINATOR);
  return floored > 1n ? floored : 1n;
}

export function calculateSwapFees(
  amountIn: bigint,
  config: FeeConfig,
): FeeBreakdown {
  if (amountIn <= 0n) {
    throw new Error("InsufficientInputAmount");
  }
  const totalRate =
    config.tradeFeeRate +
    config.protocolFeeRate +
    config.fundFeeRate +
    config.creatorFeeRate;
  if (totalRate > MAX_TOTAL_FEE_RATE) {
    throw new Error("InvalidFeeRate");
  }
  const tradeFee = calculateFeeFloorMinOne(amountIn, config.tradeFeeRate);
  const protocolFee = calculateFeeFloorMinOne(amountIn, config.protocolFeeRate);
  const fundFee = calculateFeeFloorMinOne(amountIn, config.fundFeeRate);
  const creatorFee = calculateFeeFloorMinOne(amountIn, config.creatorFeeRate);
  const totalFee = tradeFee + protocolFee + fundFee + creatorFee;
  if (totalFee >= amountIn) {
    throw new Error("InsufficientInputAmount");
  }
  return {
    grossAmount: amountIn,
    netAmount: amountIn - totalFee,
    tradeFee,
    protocolFee,
    fundFee,
    creatorFee,
    totalFee,
  };
}

export function solveGrossForNetAfterFees(
  requiredNetIn: bigint,
  config: FeeConfig,
): FeeBreakdown {
  if (requiredNetIn <= 0n) {
    throw new Error("InsufficientInputAmount");
  }
  const k = BigInt(
    Number(config.tradeFeeRate > 0n) +
      Number(config.protocolFeeRate > 0n) +
      Number(config.fundFeeRate > 0n) +
      Number(config.creatorFeeRate > 0n),
  );
  if (k === 0n) {
    return {
      grossAmount: requiredNetIn,
      netAmount: requiredNetIn,
      tradeFee: 0n,
      protocolFee: 0n,
      fundFee: 0n,
      creatorFee: 0n,
      totalFee: 0n,
    };
  }
  const rSum =
    config.tradeFeeRate +
    config.protocolFeeRate +
    config.fundFeeRate +
    config.creatorFeeRate;
  const d = FEE_RATE_DENOMINATOR;
  const denom = d - rSum;
  const lowMinFees = requiredNetIn + k;
  const lhs = requiredNetIn * d;
  const slack = k * (d - 1n);
  const lowRate = lhs > slack ? mulDivCeil(lhs - slack, 1n, denom) : 1n;
  let candidate = lowMinFees > lowRate ? lowMinFees : lowRate;

  while (true) {
    assertU64(candidate, "solveGrossCandidate");
    try {
      const breakdown = calculateSwapFees(candidate, config);
      if (breakdown.netAmount >= requiredNetIn) {
        return breakdown;
      }
    } catch {
      // continue incrementing
    }
    candidate += 1n;
  }
}

export function swapBaseInput(
  amountIn: bigint,
  reserveIn: bigint,
  reserveOut: bigint,
  feeConfig: FeeConfig,
): SwapBaseInputResult {
  if (reserveIn <= 0n || reserveOut <= 0n) {
    throw new Error("InsufficientLiquidity");
  }
  assertU64(reserveIn + amountIn, "vaultCapacity");
  const fees = calculateSwapFees(amountIn, feeConfig);
  const denominator = reserveIn + fees.netAmount;
  const amountOut = assertU64(
    mulDivFloor(reserveOut, fees.netAmount, denominator),
    "amountOut",
  );
  if (amountOut === 0n) {
    throw new Error("ZeroSwapOutput");
  }
  if (amountOut >= reserveOut) {
    throw new Error("InsufficientLiquidity");
  }
  const newReserveIn = reserveIn + fees.netAmount + fees.tradeFee;
  const newReserveOut = reserveOut - amountOut;
  if (newReserveIn * newReserveOut < reserveIn * reserveOut) {
    throw new Error("InvariantViolation");
  }
  return {
    amountIn,
    netAmountIn: fees.netAmount,
    amountOut,
    tradeFee: fees.tradeFee,
    protocolFee: fees.protocolFee,
    fundFee: fees.fundFee,
    creatorFee: fees.creatorFee,
    totalFee: fees.totalFee,
    newReserveIn,
    newReserveOut,
  };
}

export function swapBaseOutput(
  amountOut: bigint,
  reserveIn: bigint,
  reserveOut: bigint,
  feeConfig: FeeConfig,
): SwapBaseOutputResult {
  if (reserveIn <= 0n || reserveOut <= 0n) {
    throw new Error("InsufficientLiquidity");
  }
  if (amountOut <= 0n || amountOut >= reserveOut) {
    throw new Error("InsufficientOutputAmount");
  }
  const newReserveOut = reserveOut - amountOut;
  const requiredNetIn = assertU64(
    mulDivCeil(reserveIn, amountOut, newReserveOut),
    "requiredNetIn",
  );
  const fees = solveGrossForNetAfterFees(requiredNetIn, feeConfig);
  const amountIn = fees.grossAmount;
  assertU64(reserveIn + amountIn, "vaultCapacity");
  const newReserveIn = reserveIn + fees.netAmount + fees.tradeFee;
  if (newReserveIn * newReserveOut < reserveIn * reserveOut) {
    throw new Error("InvariantViolation");
  }
  return {
    amountIn,
    netAmountIn: fees.netAmount,
    amountOut,
    tradeFee: fees.tradeFee,
    protocolFee: fees.protocolFee,
    fundFee: fees.fundFee,
    creatorFee: fees.creatorFee,
    totalFee: fees.totalFee,
    newReserveIn,
    newReserveOut,
  };
}

/**
 * Computes compounded effective fee `1 - (1 - t_in)(1 - f_amm)(1 - t_out)` (`REQ-FW-002`).
 */
export function computeCompoundedEffectiveFee(
  feeConfig: FeeConfig,
  inboundTax: TransferFeeConfig,
  outboundTax: TransferFeeConfig,
): CompoundedEffectiveFee {
  const ammFeePpm =
    feeConfig.tradeFeeRate +
    feeConfig.protocolFeeRate +
    feeConfig.fundFeeRate +
    feeConfig.creatorFeeRate;
  const keepIn = BPS_DENOMINATOR - BigInt(inboundTax.transferFeeBasisPoints);
  const keepAmm = FEE_RATE_DENOMINATOR - ammFeePpm;
  const keepOut = BPS_DENOMINATOR - BigInt(outboundTax.transferFeeBasisPoints);
  const fullScale = BPS_DENOMINATOR * FEE_RATE_DENOMINATOR * BPS_DENOMINATOR;
  const keepProd = keepIn * keepAmm * keepOut;
  const feeProd = fullScale - keepProd;
  const effectiveFeePpm = mulDivCeil(feeProd, FEE_RATE_DENOMINATOR, fullScale);
  const effectiveFeeRatio = Number(feeProd) / Number(fullScale);
  const effectiveFeeBps = Math.round(effectiveFeeRatio * 10_000);
  return {
    effectiveFeePpm,
    effectiveFeeBps,
    effectiveFeeRatio,
    inboundTransferFeeBps: inboundTax.transferFeeBasisPoints,
    ammFeePpm,
    outboundTransferFeeBps: outboundTax.transferFeeBasisPoints,
  };
}

export function quoteSwapBaseInput(
  grossAmountIn: bigint,
  reserveIn: bigint,
  reserveOut: bigint,
  feeConfig: FeeConfig,
  inboundTax: TransferFeeConfig = { transferFeeBasisPoints: 0, maximumFee: 0n },
  outboundTax: TransferFeeConfig = {
    transferFeeBasisPoints: 0,
    maximumFee: 0n,
  },
): QuotedSwapInputResult {
  const inboundTransferFee = calculateTransferFee(grossAmountIn, inboundTax);
  const netVaultIn = grossAmountIn - inboundTransferFee;
  const swap = swapBaseInput(netVaultIn, reserveIn, reserveOut, feeConfig);
  const outboundTransferFee = calculateTransferFee(swap.amountOut, outboundTax);
  const netUserAmountOut = calculateNetReceived(swap.amountOut, outboundTax);
  if (netUserAmountOut === 0n) {
    throw new Error("ZeroSwapOutput");
  }
  return {
    grossAmountIn,
    inboundTransferFee,
    swap,
    outboundTransferFee,
    netUserAmountOut,
    compoundedEffectiveFee: computeCompoundedEffectiveFee(
      feeConfig,
      inboundTax,
      outboundTax,
    ),
  };
}

export function quoteSwapBaseOutput(
  desiredNetUserOut: bigint,
  reserveIn: bigint,
  reserveOut: bigint,
  feeConfig: FeeConfig,
  inboundTax: TransferFeeConfig = { transferFeeBasisPoints: 0, maximumFee: 0n },
  outboundTax: TransferFeeConfig = {
    transferFeeBasisPoints: 0,
    maximumFee: 0n,
  },
): QuotedSwapOutputResult {
  if (desiredNetUserOut <= 0n) {
    throw new Error("InsufficientOutputAmount");
  }
  const invOut = calculateInverseTransferFee(desiredNetUserOut, outboundTax);
  const swap = swapBaseOutput(invOut.grossAmount, reserveIn, reserveOut, feeConfig);
  const invIn = calculateInverseTransferFee(swap.amountIn, inboundTax);
  return {
    grossUserAmountIn: invIn.grossAmount,
    inboundTransferFee: invIn.transferFee,
    swap,
    outboundTransferFee: invOut.transferFee,
    netUserAmountOut: invOut.netReceived,
    compoundedEffectiveFee: computeCompoundedEffectiveFee(
      feeConfig,
      inboundTax,
      outboundTax,
    ),
  };
}

export function effectiveReserves(
  vaultAmount: bigint,
  protocolFees: bigint,
  fundFees: bigint,
  creatorFees: bigint,
): bigint {
  const res = vaultAmount - protocolFees - fundFees - creatorFees;
  if (res < 0n) {
    throw new Error("FeeAccountingUnderflow");
  }
  return res;
}

export function calculateInitialLiquidity(
  netAmount0: bigint,
  netAmount1: bigint,
): { readonly totalLpSupply: bigint; readonly creatorLp: bigint } {
  const totalLpSupply = isqrtBigInt(netAmount0 * netAmount1);
  if (
    totalLpSupply < MINIMUM_GEOMETRIC_MEAN ||
    totalLpSupply <= MINIMUM_LIQUIDITY
  ) {
    throw new Error("InitLpAmountTooLess");
  }
  return {
    totalLpSupply,
    creatorLp: totalLpSupply - MINIMUM_LIQUIDITY,
  };
}

export function depositTokensForLpCeil(
  lpAmount: bigint,
  reserve0: bigint,
  reserve1: bigint,
  lpSupply: bigint,
): { readonly token0Amount: bigint; readonly token1Amount: bigint } {
  if (lpAmount <= 0n || reserve0 <= 0n || reserve1 <= 0n || lpSupply <= 0n) {
    throw new Error("InsufficientLiquidity");
  }
  return {
    token0Amount: assertU64(mulDivCeil(lpAmount, reserve0, lpSupply), "dep0"),
    token1Amount: assertU64(mulDivCeil(lpAmount, reserve1, lpSupply), "dep1"),
  };
}

export function withdrawLiquidityFloor(
  lpAmount: bigint,
  reserve0: bigint,
  reserve1: bigint,
  lpSupply: bigint,
): {
  readonly token0Amount: bigint;
  readonly token1Amount: bigint;
  readonly newLpSupply: bigint;
} {
  if (lpAmount <= 0n) {
    throw new Error("ZeroAmount");
  }
  if (lpSupply <= MINIMUM_LIQUIDITY || lpAmount > lpSupply - MINIMUM_LIQUIDITY) {
    throw new Error("InsufficientLiquidity");
  }
  return {
    token0Amount: mulDivFloor(lpAmount, reserve0, lpSupply),
    token1Amount: mulDivFloor(lpAmount, reserve1, lpSupply),
    newLpSupply: lpSupply - lpAmount,
  };
}

function solveZapInSwapAmountWithBuckets(
  reserveIn: bigint,
  netAmountIn: bigint,
  feeConfig: FeeConfig,
): bigint {
  const totalRate =
    feeConfig.tradeFeeRate +
    feeConfig.protocolFeeRate +
    feeConfig.fundFeeRate +
    feeConfig.creatorFeeRate;
  const nonLpRate =
    feeConfig.protocolFeeRate +
    feeConfig.fundFeeRate +
    feeConfig.creatorFeeRate;
  const d = FEE_RATE_DENOMINATOR;
  if (nonLpRate === 0n) {
    const oneMinusF = d - totalRate;
    const twoMinusF = 2n * d - totalRate;
    const inner =
      4n * d * oneMinusF * netAmountIn + twoMinusF * twoMinusF * reserveIn;
    const root = isqrtBigInt(reserveIn * inner);
    return (root - twoMinusF * reserveIn) / (2n * oneMinusF);
  }
  const cTotal = d - totalRate;
  const cOut = d - nonLpRate;
  const bCoeff = 2n * d - totalRate;
  const dSq = d * d;
  const inner =
    4n * dSq * cTotal * cOut * netAmountIn + dSq * bCoeff * bCoeff * reserveIn;
  const root = isqrtBigInt(reserveIn * inner);
  const subtrahend = d * bCoeff * reserveIn;
  const denom = 2n * cTotal * cOut;
  return (root - subtrahend) / denom;
}

export function solveZapIn(
  amountInTotal: bigint,
  reserveIn: bigint,
  reserveOut: bigint,
  lpSupply: bigint,
  feeConfig: FeeConfig,
  inboundTax: TransferFeeConfig = { transferFeeBasisPoints: 0, maximumFee: 0n },
): ZapInQuoteResult {
  if (amountInTotal <= 0n) {
    throw new Error("ZeroAmount");
  }
  const inboundTransferFee = calculateTransferFee(amountInTotal, inboundTax);
  const netAmountIn = amountInTotal - inboundTransferFee;
  if (netAmountIn === 0n) {
    throw new Error("ZeroAmount");
  }

  const sStar = solveZapInSwapAmountWithBuckets(
    reserveIn,
    netAmountIn,
    feeConfig,
  );
  let best: ZapInQuoteResult | null = null;

  for (let delta = -3n; delta <= 3n; delta += 1n) {
    const swapAmount = sStar + delta;
    if (swapAmount <= 0n || swapAmount >= netAmountIn) continue;
    let virtualSwap: SwapBaseInputResult;
    try {
      virtualSwap = swapBaseInput(swapAmount, reserveIn, reserveOut, feeConfig);
    } catch {
      continue;
    }
    const virtualPairedOut = virtualSwap.amountOut;
    const remainingDepositIn = netAmountIn - swapAmount;
    const lpFromIn = mulDivFloor(
      remainingDepositIn,
      lpSupply,
      virtualSwap.newReserveIn,
    );
    const lpFromPaired = mulDivFloor(
      virtualPairedOut,
      lpSupply,
      virtualSwap.newReserveOut,
    );
    const lpMinted = lpFromIn < lpFromPaired ? lpFromIn : lpFromPaired;
    if (lpMinted === 0n) continue;
    const cand: ZapInQuoteResult = {
      amountInTotal,
      inboundTransferFee,
      netAmountIn,
      swapAmount,
      virtualPairedOut,
      remainingDepositIn,
      lpMinted,
      virtualSwap,
      newReserveIn: virtualSwap.newReserveIn + remainingDepositIn,
      newReserveOut: reserveOut,
      newLpSupply: lpSupply + lpMinted,
    };
    if (best === null || cand.lpMinted > best.lpMinted) {
      best = cand;
    }
  }

  if (best === null) {
    throw new Error("ZeroZapOutput");
  }
  return best;
}

export function solveZapOut(
  lpBurned: bigint,
  reserveDesired: bigint,
  reservePaired: bigint,
  lpSupply: bigint,
  feeConfig: FeeConfig,
  outboundTax: TransferFeeConfig = {
    transferFeeBasisPoints: 0,
    maximumFee: 0n,
  },
): ZapOutQuoteResult {
  if (lpBurned <= 0n) {
    throw new Error("ZeroAmount");
  }
  if (lpSupply <= MINIMUM_LIQUIDITY || lpBurned > lpSupply - MINIMUM_LIQUIDITY) {
    throw new Error("InsufficientLiquidity");
  }
  const withdrawnDesired = mulDivFloor(lpBurned, reserveDesired, lpSupply);
  const withdrawnPaired = mulDivFloor(lpBurned, reservePaired, lpSupply);
  const rDesiredRem = reserveDesired - withdrawnDesired;
  const rPairedRem = reservePaired - withdrawnPaired;
  const virtualSwap = swapBaseInput(
    withdrawnPaired,
    rPairedRem,
    rDesiredRem,
    feeConfig,
  );
  const grossAmountOut = withdrawnDesired + virtualSwap.amountOut;
  const outboundTransferFee = calculateTransferFee(grossAmountOut, outboundTax);
  const netAmountOut = calculateNetReceived(grossAmountOut, outboundTax);
  if (netAmountOut === 0n) {
    throw new Error("ZeroSwapOutput");
  }
  return {
    lpBurned,
    withdrawnDesired,
    withdrawnPaired,
    swappedDesired: virtualSwap.amountOut,
    grossAmountOut,
    outboundTransferFee,
    netAmountOut,
    tradeFeePaired: virtualSwap.tradeFee,
    protocolFeePaired: virtualSwap.protocolFee,
    fundFeePaired: virtualSwap.fundFee,
    creatorFeePaired: virtualSwap.creatorFee,
    newReserveDesired: virtualSwap.newReserveOut,
    newReservePaired: virtualSwap.newReserveIn,
    newLpSupply: lpSupply - lpBurned,
  };
}
