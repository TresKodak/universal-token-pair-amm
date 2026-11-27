export interface MetisReadinessInput {
  /** Percentage loss (0..100) on a $500 buy-and-sell round-trip. */
  readonly roundTripLoss500Pct: number;
  /** Price impact percentage (0..100) on a $500 buy. */
  readonly priceImpact500Pct: number;
  /** Price impact percentage (0..100) on a $1,000 buy. */
  readonly priceImpact1000Pct: number;
}

export interface MetisReadinessVerdict {
  readonly eligibleForRetention: boolean;
  readonly passesRoundTripRule: boolean;
  readonly passesImpactDeltaRule: boolean;
  readonly impactDeltaPct: number;
}

/**
 * Evaluates Jupiter Metis 30-minute routing retention rules (Blueprint Section 4.1):
 * `<30%` loss on a `$500` buy-and-sell round-trip OR `<20%` price-impact delta between `$1,000` and `$500` buys.
 */
export function evaluateMetisRoutingReadiness(
  input: MetisReadinessInput,
): MetisReadinessVerdict {
  const passesRoundTripRule = input.roundTripLoss500Pct < 30;
  const impactDeltaPct = Math.abs(input.priceImpact1000Pct - input.priceImpact500Pct);
  const passesImpactDeltaRule = impactDeltaPct < 20;

  return {
    eligibleForRetention: passesRoundTripRule || passesImpactDeltaRule,
    passesRoundTripRule,
    passesImpactDeltaRule,
    impactDeltaPct,
  };
}
