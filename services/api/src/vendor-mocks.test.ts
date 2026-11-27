import assert from "node:assert/strict";
import test from "node:test";
import {
  MOCK_MINTS,
  MOCK_WALLETS,
  computeImpliedCrossRate,
  createMockVendorSuite,
  evaluateOracleQuote,
  evaluateTokenHygieneFlags,
  isVendorMockMode,
  parseGeofencedCountryCodes,
} from "./index.js";

test("isVendorMockMode enables offline mode strictly when VENDOR_MOCK_MODE=true", () => {
  assert.equal(isVendorMockMode({ VENDOR_MOCK_MODE: "true" }), true);
  assert.equal(isVendorMockMode({ VENDOR_MOCK_MODE: " TRUE " }), true);
  assert.equal(isVendorMockMode({ VENDOR_MOCK_MODE: "false" }), false);
  assert.equal(isVendorMockMode({}), false);
});

test("Jupiter Tokens v2 mock exposes raw 0..100 organicScore and flags spoofed clones", async () => {
  const suite = createMockVendorSuite();

  const sol = await suite.jupiterTokens.getTokenInfo(MOCK_MINTS.SOL);
  assert.ok(sol);
  assert.equal(sol.isVerified, true);
  assert.equal(sol.organicScore, 99);
  const solAssessment = evaluateTokenHygieneFlags(sol);
  assert.equal(solAssessment.highRisk, false);
  assert.deepEqual(solAssessment.flags, []);

  const fakeUsdc = await suite.jupiterTokens.getTokenInfo(MOCK_MINTS.FAKE_USDC_CLONE);
  assert.ok(fakeUsdc);
  assert.equal(fakeUsdc.isVerified, false);
  assert.equal(fakeUsdc.audit.isSus, true);
  assert.ok(fakeUsdc.organicScore >= 0 && fakeUsdc.organicScore <= 100);
  const fakeAssessment = evaluateTokenHygieneFlags(fakeUsdc);
  assert.equal(fakeAssessment.highRisk, true);
  assert.ok(fakeAssessment.flags.includes("JUPITER_AUDIT_SUS"));
  assert.ok(fakeAssessment.flags.includes("TOP10_HOLDERS_GTE_15PCT"));
  assert.ok(fakeAssessment.flags.includes("DEV_HOLDING_GTE_15PCT"));
  assert.ok(fakeAssessment.flags.includes("BUNDLER_HOLDING_GTE_5PCT"));
  assert.ok(fakeAssessment.flags.includes("INSIDER_HOLDING_GTE_5PCT"));
  assert.ok(fakeAssessment.flags.includes("SNIPER_HOLDING_GTE_5PCT"));
});

test("Jupiter Price v3 mock returns usdPrice/blockId and flags >7d inactivity or manipulation omissions", async () => {
  const suite = createMockVendorSuite({ defaultBlockId: 400_000_000 });

  const sol = await suite.jupiterPrice.getPrice(MOCK_MINTS.SOL);
  assert.equal(sol.omitted, false);
  assert.equal(sol.usdPrice, 180.0);
  assert.equal(sol.blockId, 400_000_000);

  const inactive = await suite.jupiterPrice.getPrice(MOCK_MINTS.EXOTIC_INACTIVE_GT_7D);
  assert.equal(inactive.omitted, true);
  assert.equal(inactive.usdPrice, null);
  assert.equal(inactive.omissionReason, "INACTIVE_GT_7D");

  const spoof = await suite.jupiterPrice.getPrice(MOCK_MINTS.FAKE_USDC_CLONE);
  assert.equal(spoof.omitted, true);
  assert.equal(spoof.omissionReason, "MANIPULATION_HEURISTIC");
});

test("Pyth and RedStone oracle mocks enforce staleness and confidence-interval guards", async () => {
  const nowUnixSec = 1_795_700_100;
  const suite = createMockVendorSuite({ nowUnixSec });

  const pythSol = await suite.oracles.getQuote(MOCK_MINTS.SOL, "pyth");
  const redstoneJito = await suite.oracles.getQuote(MOCK_MINTS.JITO_SOL, "redstone");
  assert.ok(pythSol);
  assert.ok(redstoneJito);
  assert.equal(pythSol.provider, "pyth");
  assert.equal(redstoneJito.provider, "redstone");

  const validEval = evaluateOracleQuote(pythSol, nowUnixSec);
  assert.equal(validEval.valid, true);
  assert.equal(validEval.confidenceBps, 10);

  // Cross-rate: JitoSOL / SOL = 207 / 180 = 1.15
  assert.equal(computeImpliedCrossRate(redstoneJito.priceUsd, pythSol.priceUsd), 1.15);

  // Staleness guard (> 30s rejected)
  const staleEval = evaluateOracleQuote(pythSol, nowUnixSec + 60);
  assert.equal(staleEval.valid, false);
  assert.equal(staleEval.rejectionReason, "STALE_QUOTE");

  // Confidence-interval guard (> 200 bps rejected)
  const wideConfEval = evaluateOracleQuote(
    { ...pythSol, confidenceUsd: 9.0 }, // 500 bps
    nowUnixSec,
  );
  assert.equal(wideConfEval.valid, false);
  assert.equal(wideConfEval.rejectionReason, "CONFIDENCE_TOO_WIDE");
});

test("RugCheck mock distinguishes locked clean tokens from high-risk honeypots", async () => {
  const suite = createMockVendorSuite();
  const active = await suite.rugCheck.getTokenReport(MOCK_MINTS.EXOTIC_ACTIVE);
  assert.equal(active.riskLevel, "GOOD");
  assert.ok(active.lpLockedPct > 90);

  const honeypot = await suite.rugCheck.getTokenReport(MOCK_MINTS.HONEYPOT_HOOK);
  assert.equal(honeypot.riskLevel, "DANGER");
  assert.equal(honeypot.lpLockedPct, 0);
  assert.ok(honeypot.risks.length > 0);
});

test("Blockaid and Blowfish pre-sign simulator mocks block malicious drainers and return balance diffs", async () => {
  for (const provider of ["blockaid", "blowfish"] as const) {
    const suite = createMockVendorSuite({ simulationProvider: provider });

    const safe = await suite.simulator.simulate({
      walletAddress: MOCK_WALLETS.CLEAN_USER,
      serializedTransactionsBase64: ["SAFE_SWAP_TX_BASE64"],
    });
    assert.equal(safe.provider, provider);
    assert.equal(safe.verdict, "SAFE");
    assert.equal(safe.shouldBlockSigning, false);
    assert.equal(safe.balanceDiffs.length, 2);

    const malicious = await suite.simulator.simulate({
      walletAddress: MOCK_WALLETS.CLEAN_USER,
      serializedTransactionsBase64: ["MALICIOUS_DRAINER_TX"],
    });
    assert.equal(malicious.verdict, "MALICIOUS");
    assert.equal(malicious.shouldBlockSigning, true);
    assert.ok(malicious.warnings.some((w) => w.includes("MALICIOUS")));

    const warn = await suite.simulator.simulate({
      walletAddress: MOCK_WALLETS.CLEAN_USER,
      serializedTransactionsBase64: ["WARN_PERMANENT_DELEGATE_TX"],
    });
    assert.equal(warn.verdict, "WARNING");
    assert.equal(warn.shouldBlockSigning, false);
  }
});

test("TRM Labs and Chainalysis compliance mocks enforce OFAC blocking, fail-closed outages, and geofencing", async () => {
  for (const provider of ["trm_labs", "chainalysis"] as const) {
    const suite = createMockVendorSuite({
      complianceProvider: provider,
      complianceFailClosed: true,
    });

    const clean = await suite.compliance.screenWallet(MOCK_WALLETS.CLEAN_USER);
    assert.equal(clean.provider, provider);
    assert.equal(clean.action, "ALLOW");
    assert.equal(clean.httpStatus, 200);
    assert.equal(clean.sovereignExitCliAvailable, true);

    const sanctioned = await suite.compliance.screenWallet(MOCK_WALLETS.OFAC_SANCTIONED);
    assert.equal(sanctioned.action, "BLOCK");
    assert.equal(sanctioned.httpStatus, 403);
    assert.equal(sanctioned.sanctioned, true);

    const illicit = await suite.compliance.screenWallet(MOCK_WALLETS.ILLICIT_EXPLOITER);
    assert.equal(illicit.action, "BLOCK");
    assert.equal(illicit.httpStatus, 403);

    const blocklisted = await suite.compliance.screenWallet(MOCK_WALLETS.STABLECOIN_BLOCKLISTED);
    assert.equal(blocklisted.action, "WARN_STABLECOIN_BLOCKLIST");
    assert.equal(blocklisted.stablecoinBlocklisted, true);

    // Fail-closed default on provider outage
    const outageFailClosed = await suite.compliance.screenWallet(MOCK_WALLETS.CLEAN_USER, {
      simulateProviderOutage: true,
    });
    assert.equal(outageFailClosed.action, "BLOCK_PROVIDER_UNAVAILABLE");
    assert.equal(outageFailClosed.httpStatus, 503);
    assert.equal(outageFailClosed.sovereignExitCliAvailable, true);

    // Non-prod degraded mode override
    const outageDegraded = await suite.compliance.screenWallet(MOCK_WALLETS.CLEAN_USER, {
      simulateProviderOutage: true,
      failClosed: false,
    });
    assert.equal(outageDegraded.action, "DEGRADED_ALLOW_WITH_WARNING");
    assert.equal(outageDegraded.httpStatus, 200);

    // Geofencing checks
    const codes = parseGeofencedCountryCodes("CU,IR,KP,SY,RU,BY");
    const blockedGeo = suite.compliance.checkGeofence("kp", codes);
    assert.equal(blockedGeo.blocked, true);
    assert.equal(blockedGeo.httpStatus, 451);
    assert.equal(blockedGeo.sovereignExitCliAvailable, true);

    const allowedGeo = suite.compliance.checkGeofence("US", codes);
    assert.equal(allowedGeo.blocked, false);
    assert.equal(allowedGeo.httpStatus, 200);
  }
});
