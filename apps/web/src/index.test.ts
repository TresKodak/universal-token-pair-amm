import assert from "node:assert/strict";
import test from "node:test";
import { evaluateMetisRoutingReadiness } from "./index.js";

test("evaluateMetisRoutingReadiness enforces Jupiter Metis 30-min liquidity thresholds", () => {
  const healthyPool = evaluateMetisRoutingReadiness({
    roundTripLoss500Pct: 4.2,
    priceImpact500Pct: 1.8,
    priceImpact1000Pct: 3.6,
  });
  assert.equal(healthyPool.eligibleForRetention, true);
  assert.equal(healthyPool.passesRoundTripRule, true);
  assert.equal(healthyPool.passesImpactDeltaRule, true);

  const thinPool = evaluateMetisRoutingReadiness({
    roundTripLoss500Pct: 48.0,
    priceImpact500Pct: 22.0,
    priceImpact1000Pct: 55.0,
  });
  assert.equal(thinPool.eligibleForRetention, false);
});
