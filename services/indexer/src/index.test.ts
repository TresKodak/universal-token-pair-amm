import assert from "node:assert/strict";
import test from "node:test";
import {
  computeVerifiedEffectiveLiquidityUsd,
  isOrganicSwapSample,
  type SwapSample,
} from "./index.js";

test("computeVerifiedEffectiveLiquidityUsd doubles real anchor reserve depth", () => {
  assert.equal(computeVerifiedEffectiveLiquidityUsd(19), 38);
  assert.throws(() => computeVerifiedEffectiveLiquidityUsd(-1));
});

test("isOrganicSwapSample scrubs <$5 micro-swaps and <60s circular round-trips", () => {
  const buyLeg: SwapSample = {
    wallet: "8RvqEo9pqTmzhPbaEcnENY9WXJdRqHFWQVFqKA7QCCs5",
    gasFunder: "Funder1111111111111111111111111111111111111",
    pool: "Pool111111111111111111111111111111111111111",
    direction: "A_TO_B",
    notionalUsd: 11_100,
    unixTimestamp: 1_763_900_000,
  };

  const washSellLeg: SwapSample = {
    ...buyLeg,
    direction: "B_TO_A",
    unixTimestamp: 1_763_900_022,
  };
  assert.equal(isOrganicSwapSample(washSellLeg, [buyLeg]), false);

  const microSwap: SwapSample = {
    ...buyLeg,
    notionalUsd: 0.2,
    unixTimestamp: 1_763_900_500,
  };
  assert.equal(isOrganicSwapSample(microSwap, []), false);

  const genuineTrade: SwapSample = {
    wallet: "OrganicTrader111111111111111111111111111111",
    gasFunder: "OrganicFunder111111111111111111111111111111",
    pool: buyLeg.pool,
    direction: "B_TO_A",
    notionalUsd: 250,
    unixTimestamp: 1_763_900_030,
  };
  assert.equal(isOrganicSwapSample(genuineTrade, [buyLeg]), true);
});
