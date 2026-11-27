/** Minimum USD trade notional required to count toward organic trending volume (Blueprint Section 5.1). */
export const MIN_ORGANIC_SWAP_USD = 5;

/** Circular round-trip wash-trading detection window in seconds (Blueprint Section 5.1). */
export const CIRCULAR_WASH_WINDOW_SECONDS = 60;

export interface SwapSample {
  readonly wallet: string;
  readonly gasFunder: string;
  readonly pool: string;
  readonly direction: "A_TO_B" | "B_TO_A";
  readonly notionalUsd: number;
  readonly unixTimestamp: number;
}

/**
 * Computes Verified Effective Liquidity from real quote-side anchor reserve depth (`2 * anchorReserveUsd`)
 * rather than manipulable symmetric nominal TVL.
 */
export function computeVerifiedEffectiveLiquidityUsd(anchorQuoteReserveUsd: number): number {
  if (!Number.isFinite(anchorQuoteReserveUsd) || anchorQuoteReserveUsd < 0) {
    throw new Error("anchorQuoteReserveUsd must be a non-negative finite number");
  }
  return anchorQuoteReserveUsd * 2;
}

/**
 * Flags sub-economic Sybil micro-swaps (<$5) or rapid (<60s) circular round-trips from the same wallet or gas funder.
 */
export function isOrganicSwapSample(current: SwapSample, recent: readonly SwapSample[]): boolean {
  if (current.notionalUsd < MIN_ORGANIC_SWAP_USD) {
    return false;
  }

  for (const prev of recent) {
    if (prev.pool !== current.pool || prev.direction === current.direction) {
      continue;
    }
    const deltaSeconds = Math.abs(current.unixTimestamp - prev.unixTimestamp);
    const sharedActor =
      prev.wallet === current.wallet || prev.gasFunder === current.gasFunder;
    if (sharedActor && deltaSeconds < CIRCULAR_WASH_WINDOW_SECONDS) {
      return false;
    }
  }

  return true;
}
