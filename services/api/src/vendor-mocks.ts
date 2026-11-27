/**
 * Offline Deterministic Mock Vendor Adapters (TRE-24)
 *
 * Enables M3 (`TRE-32`) backend API, cross-rate pricer, token hygiene, pre-sign simulation,
 * and compliance middleware to build and test 100% offline when `VENDOR_MOCK_MODE=true` ($0/mo).
 *
 * SECURITY INVARIANTS:
 * - Zero network I/O anywhere in this module.
 * - Zero Switchboard support (permanently shut down September 25, 2026; Blueprint Section 5.2).
 * - Production compliance defaults strictly to fail-closed (`COMPLIANCE_FAIL_CLOSED=true`).
 */

export type SimulationProvider = "blockaid" | "blowfish";
export type ComplianceProvider = "trm_labs" | "chainalysis";
export type OracleProvider = "pyth" | "redstone";

export const DEFAULT_GEOFENCED_COUNTRY_CODES: readonly string[] = [
  "CU",
  "IR",
  "KP",
  "SY",
  "RU",
  "BY",
];

/**
 * Deterministic Solana mint pubkeys for offline testing (valid Base58 addresses).
 */
export const MOCK_MINTS = {
  SOL: "So11111111111111111111111111111111111111112",
  USDC: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  USDT: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
  JITO_SOL: "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn",
  EXOTIC_ACTIVE: "Exot1cPairToken11111111111111111111111111111",
  EXOTIC_INACTIVE_GT_7D: "Inact1veToken7d11111111111111111111111111111",
  FAKE_USDC_CLONE: "FakeUSDCc1one1111111111111111111111111111111",
  HONEYPOT_HOOK: "HoneypotHook11111111111111111111111111111111",
} as const;

/**
 * Deterministic Solana wallet addresses for offline compliance & simulation testing.
 */
export const MOCK_WALLETS = {
  CLEAN_USER: "CleanUserWallet11111111111111111111111111111",
  OFAC_SANCTIONED: "SanctionedOfacWallet111111111111111111111111",
  ILLICIT_EXPLOITER: "IllicitStolenFundsWallet11111111111111111111",
  STABLECOIN_BLOCKLISTED: "FrozenStablecoinWallet1111111111111111111111",
} as const;

export function isVendorMockMode(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  return env["VENDOR_MOCK_MODE"]?.trim().toLowerCase() === "true";
}

export function parseGeofencedCountryCodes(
  raw: string | undefined,
): readonly string[] {
  if (!raw || raw.trim().length === 0) {
    return DEFAULT_GEOFENCED_COUNTRY_CODES;
  }
  return raw
    .split(",")
    .map((code) => code.trim().toUpperCase())
    .filter((code) => /^[A-Z]{2}$/.test(code));
}

// -----------------------------------------------------------------------------
// 1. Jupiter Tokens API v2 (Blueprint Section 4.1 #1)
// -----------------------------------------------------------------------------

export interface JupiterTokenV2Audit {
  readonly isSus: boolean;
  readonly mintAuthorityDisabled: boolean;
  readonly freezeAuthorityDisabled: boolean;
  readonly topHoldersPercentage: number;
  readonly devBalancePercentage: number;
  readonly bundlerPercentage: number;
  readonly insiderPercentage: number;
  readonly sniperPercentage: number;
}

export interface JupiterTokenV2 {
  readonly mint: string;
  readonly symbol: string;
  readonly name: string;
  readonly decimals: number;
  readonly isVerified: boolean;
  /** Raw 0..100 numeric organic score — never use coarse string labels (Blueprint Section 4.1 #1). */
  readonly organicScore: number;
  readonly tags: readonly string[];
  readonly audit: JupiterTokenV2Audit;
}

export interface TokenHygieneAssessment {
  readonly mint: string;
  readonly isVerified: boolean;
  readonly organicScore: number;
  readonly flags: readonly string[];
  readonly highRisk: boolean;
}

export interface JupiterTokensClient {
  getTokenInfo(mint: string): Promise<JupiterTokenV2 | null>;
}

/**
 * Evaluates Blueprint Section 4.1 #1 risk thresholds against Jupiter Tokens API v2 telemetry.
 */
export function evaluateTokenHygieneFlags(
  token: JupiterTokenV2,
): TokenHygieneAssessment {
  const flags: string[] = [];
  if (!token.isVerified) {
    flags.push("UNVERIFIED_TOKEN");
  }
  if (token.audit.isSus) {
    flags.push("JUPITER_AUDIT_SUS");
  }
  if (!token.audit.mintAuthorityDisabled) {
    flags.push("MINT_AUTHORITY_ACTIVE");
  }
  if (!token.audit.freezeAuthorityDisabled) {
    flags.push("FREEZE_AUTHORITY_ACTIVE");
  }
  if (token.audit.topHoldersPercentage >= 15) {
    flags.push("TOP10_HOLDERS_GTE_15PCT");
  }
  if (token.audit.devBalancePercentage >= 15) {
    flags.push("DEV_HOLDING_GTE_15PCT");
  }
  if (token.audit.bundlerPercentage >= 5) {
    flags.push("BUNDLER_HOLDING_GTE_5PCT");
  }
  if (token.audit.insiderPercentage >= 5) {
    flags.push("INSIDER_HOLDING_GTE_5PCT");
  }
  if (token.audit.sniperPercentage >= 5) {
    flags.push("SNIPER_HOLDING_GTE_5PCT");
  }
  if (token.organicScore < 40) {
    flags.push("LOW_ORGANIC_SCORE");
  }

  return {
    mint: token.mint,
    isVerified: token.isVerified,
    organicScore: token.organicScore,
    flags,
    highRisk: token.audit.isSus || flags.length >= 3,
  };
}

// -----------------------------------------------------------------------------
// 2. Jupiter Price API v3 (Blueprint Section 4.1 #5)
// -----------------------------------------------------------------------------

export type PriceOmissionReason =
  | "INACTIVE_GT_7D"
  | "MANIPULATION_HEURISTIC"
  | "UNKNOWN_MINT";

export interface JupiterPriceV3 {
  readonly mint: string;
  readonly usdPrice: number | null;
  readonly blockId: number | null;
  readonly omitted: boolean;
  readonly omissionReason?: PriceOmissionReason;
}

export interface JupiterPriceClient {
  getPrice(mint: string): Promise<JupiterPriceV3>;
}

// -----------------------------------------------------------------------------
// 3. Reference Oracles — Pyth Pull/Lazer & RedStone Wormhole (ZERO Switchboard)
// -----------------------------------------------------------------------------

export interface OracleQuote {
  readonly provider: OracleProvider;
  readonly mint: string;
  readonly feedId: string;
  readonly priceUsd: number;
  readonly confidenceUsd: number;
  readonly publishTimeUnixSec: number;
  readonly slot: number;
}

export interface OracleGuardConfig {
  readonly maxStalenessSec: number;
  readonly maxConfidenceBps: number;
}

export const DEFAULT_ORACLE_GUARD_CONFIG: OracleGuardConfig = {
  maxStalenessSec: 30,
  maxConfidenceBps: 200, // 2.00%
};

export interface OracleGuardEvaluation {
  readonly valid: boolean;
  readonly stalenessSec: number;
  readonly confidenceBps: number;
  readonly rejectionReason?: "NON_POSITIVE_PRICE" | "STALE_QUOTE" | "FUTURE_TIMESTAMP_SKEW" | "CONFIDENCE_TOO_WIDE";
}

export interface OracleClient {
  getQuote(
    mint: string,
    provider?: OracleProvider,
  ): Promise<OracleQuote | null>;
}

export function evaluateOracleQuote(
  quote: OracleQuote,
  nowUnixSec: number,
  config: OracleGuardConfig = DEFAULT_ORACLE_GUARD_CONFIG,
): OracleGuardEvaluation {
  const stalenessSec = nowUnixSec - quote.publishTimeUnixSec;
  if (!Number.isFinite(quote.priceUsd) || quote.priceUsd <= 0) {
    return {
      valid: false,
      stalenessSec,
      confidenceBps: Number.POSITIVE_INFINITY,
      rejectionReason: "NON_POSITIVE_PRICE",
    };
  }

  const confidenceBps = Math.round((quote.confidenceUsd / quote.priceUsd) * 10_000);
  if (stalenessSec < -5) {
    return {
      valid: false,
      stalenessSec,
      confidenceBps,
      rejectionReason: "FUTURE_TIMESTAMP_SKEW",
    };
  }
  if (stalenessSec > config.maxStalenessSec) {
    return {
      valid: false,
      stalenessSec,
      confidenceBps,
      rejectionReason: "STALE_QUOTE",
    };
  }
  if (confidenceBps > config.maxConfidenceBps) {
    return {
      valid: false,
      stalenessSec,
      confidenceBps,
      rejectionReason: "CONFIDENCE_TOO_WIDE",
    };
  }

  return {
    valid: true,
    stalenessSec,
    confidenceBps,
  };
}

export function computeImpliedCrossRate(
  baseUsdPrice: number,
  quoteUsdPrice: number,
): number {
  if (!Number.isFinite(baseUsdPrice) || !Number.isFinite(quoteUsdPrice) || baseUsdPrice <= 0 || quoteUsdPrice <= 0) {
    throw new Error("Oracle USD prices must be finite positive numbers");
  }
  return baseUsdPrice / quoteUsdPrice;
}

// -----------------------------------------------------------------------------
// 4. RugCheck Token Hygiene & LP Lock Telemetry
// -----------------------------------------------------------------------------

export interface RugCheckReport {
  readonly mint: string;
  readonly riskScore: number;
  readonly riskLevel: "GOOD" | "WARN" | "DANGER";
  readonly lpLockedPct: number;
  readonly mintAuthorityActive: boolean;
  readonly freezeAuthorityActive: boolean;
  readonly risks: readonly string[];
}

export interface RugCheckClient {
  getTokenReport(mint: string): Promise<RugCheckReport>;
}

// -----------------------------------------------------------------------------
// 5. Pre-Sign Transaction Simulation — Blockaid & Blowfish
// -----------------------------------------------------------------------------

export interface SimulationRequest {
  readonly walletAddress: string;
  readonly serializedTransactionsBase64: readonly string[];
  readonly origin?: string;
}

export interface BalanceDiff {
  readonly mint: string;
  readonly symbol: string;
  readonly deltaRaw: string;
  readonly deltaUi: number;
  readonly direction: "IN" | "OUT";
}

export interface SimulationResult {
  readonly provider: SimulationProvider;
  readonly verdict: "SAFE" | "WARNING" | "MALICIOUS";
  readonly shouldBlockSigning: boolean;
  readonly estimatedComputeUnits: number;
  readonly balanceDiffs: readonly BalanceDiff[];
  readonly warnings: readonly string[];
}

export interface TransactionSimulatorClient {
  readonly provider: SimulationProvider;
  simulate(request: SimulationRequest): Promise<SimulationResult>;
}

// -----------------------------------------------------------------------------
// 6. Sanctions & Illicit-Exposure Screening + Geofencing (TRM Labs / Chainalysis)
// -----------------------------------------------------------------------------

export type ScreeningAction =
  | "ALLOW"
  | "WARN_STABLECOIN_BLOCKLIST"
  | "BLOCK"
  | "BLOCK_PROVIDER_UNAVAILABLE"
  | "DEGRADED_ALLOW_WITH_WARNING";

export interface WalletScreeningOptions {
  readonly failClosed?: boolean;
  readonly simulateProviderOutage?: boolean;
}

export interface WalletScreeningResult {
  readonly provider: ComplianceProvider;
  readonly walletAddress: string;
  readonly action: ScreeningAction;
  readonly httpStatus: 200 | 403 | 503;
  readonly riskLevel: "LOW" | "MEDIUM" | "HIGH" | "SEVERE" | "UNKNOWN";
  readonly sanctioned: boolean;
  readonly stablecoinBlocklisted: boolean;
  readonly categories: readonly string[];
  readonly sovereignExitCliAvailable: true;
}

export interface GeofenceDecision {
  readonly countryCode: string;
  readonly blocked: boolean;
  readonly httpStatus: 200 | 451;
  readonly reason: string;
  readonly sovereignExitCliAvailable: true;
}

export interface ComplianceClient {
  readonly provider: ComplianceProvider;
  screenWallet(
    walletAddress: string,
    options?: WalletScreeningOptions,
  ): Promise<WalletScreeningResult>;
  checkGeofence(
    countryCode: string,
    geofencedCodes?: readonly string[],
  ): GeofenceDecision;
}

// -----------------------------------------------------------------------------
// Deterministic Mock Dataset & Factory
// -----------------------------------------------------------------------------

export interface MockVendorSuiteOptions {
  readonly nowUnixSec?: number;
  readonly defaultBlockId?: number;
  readonly simulationProvider?: SimulationProvider;
  readonly complianceProvider?: ComplianceProvider;
  readonly complianceFailClosed?: boolean;
  readonly geofencedCountryCodes?: readonly string[];
}

export interface MockVendorSuite {
  readonly mockMode: true;
  readonly jupiterTokens: JupiterTokensClient;
  readonly jupiterPrice: JupiterPriceClient;
  readonly oracles: OracleClient;
  readonly rugCheck: RugCheckClient;
  readonly simulator: TransactionSimulatorClient;
  readonly compliance: ComplianceClient;
}

const DEFAULT_FIXTURE_UNIX_SEC = 1_795_700_000; // Nov 2026 deterministic epoch
const DEFAULT_FIXTURE_SLOT = 385_000_000;

const JUPITER_TOKEN_FIXTURES: Readonly<Record<string, JupiterTokenV2>> = {
  [MOCK_MINTS.SOL]: {
    mint: MOCK_MINTS.SOL,
    symbol: "SOL",
    name: "Wrapped SOL",
    decimals: 9,
    isVerified: true,
    organicScore: 99,
    tags: ["verified", "strict"],
    audit: {
      isSus: false,
      mintAuthorityDisabled: true,
      freezeAuthorityDisabled: true,
      topHoldersPercentage: 4.2,
      devBalancePercentage: 0,
      bundlerPercentage: 0,
      insiderPercentage: 0,
      sniperPercentage: 0,
    },
  },
  [MOCK_MINTS.USDC]: {
    mint: MOCK_MINTS.USDC,
    symbol: "USDC",
    name: "USD Coin",
    decimals: 6,
    isVerified: true,
    organicScore: 99,
    tags: ["verified", "strict", "stablecoin"],
    audit: {
      isSus: false,
      mintAuthorityDisabled: false,
      freezeAuthorityDisabled: false,
      topHoldersPercentage: 11.5,
      devBalancePercentage: 0,
      bundlerPercentage: 0,
      insiderPercentage: 0,
      sniperPercentage: 0,
    },
  },
  [MOCK_MINTS.JITO_SOL]: {
    mint: MOCK_MINTS.JITO_SOL,
    symbol: "JitoSOL",
    name: "Jito Staked SOL",
    decimals: 9,
    isVerified: true,
    organicScore: 97,
    tags: ["verified", "lst"],
    audit: {
      isSus: false,
      mintAuthorityDisabled: false,
      freezeAuthorityDisabled: true,
      topHoldersPercentage: 8.1,
      devBalancePercentage: 0,
      bundlerPercentage: 0,
      insiderPercentage: 0,
      sniperPercentage: 0,
    },
  },
  [MOCK_MINTS.EXOTIC_ACTIVE]: {
    mint: MOCK_MINTS.EXOTIC_ACTIVE,
    symbol: "EXOT",
    name: "Exotic Ecosystem Token",
    decimals: 6,
    isVerified: false,
    organicScore: 72,
    tags: ["community"],
    audit: {
      isSus: false,
      mintAuthorityDisabled: true,
      freezeAuthorityDisabled: true,
      topHoldersPercentage: 12.4,
      devBalancePercentage: 3.1,
      bundlerPercentage: 1.5,
      insiderPercentage: 2.0,
      sniperPercentage: 1.2,
    },
  },
  [MOCK_MINTS.FAKE_USDC_CLONE]: {
    mint: MOCK_MINTS.FAKE_USDC_CLONE,
    symbol: "USDC",
    name: "USD Coin (Spoofed Clone)",
    decimals: 6,
    isVerified: false,
    organicScore: 6,
    tags: [],
    audit: {
      isSus: true,
      mintAuthorityDisabled: false,
      freezeAuthorityDisabled: false,
      topHoldersPercentage: 84.5,
      devBalancePercentage: 42.0,
      bundlerPercentage: 29.0,
      insiderPercentage: 15.0,
      sniperPercentage: 18.0,
    },
  },
};

export function createMockVendorSuite(
  options: MockVendorSuiteOptions = {},
): MockVendorSuite {
  const nowUnixSec = options.nowUnixSec ?? DEFAULT_FIXTURE_UNIX_SEC;
  const blockId = options.defaultBlockId ?? DEFAULT_FIXTURE_SLOT;
  const simProvider: SimulationProvider = options.simulationProvider ?? "blockaid";
  const compProvider: ComplianceProvider = options.complianceProvider ?? "trm_labs";
  const defaultFailClosed = options.complianceFailClosed ?? true;
  const defaultGeofenced = options.geofencedCountryCodes ?? DEFAULT_GEOFENCED_COUNTRY_CODES;

  const jupiterTokens: JupiterTokensClient = {
    async getTokenInfo(mint: string): Promise<JupiterTokenV2 | null> {
      return JUPITER_TOKEN_FIXTURES[mint] ?? null;
    },
  };

  const jupiterPrice: JupiterPriceClient = {
    async getPrice(mint: string): Promise<JupiterPriceV3> {
      switch (mint) {
        case MOCK_MINTS.SOL:
          return { mint, usdPrice: 180.0, blockId, omitted: false };
        case MOCK_MINTS.USDC:
        case MOCK_MINTS.USDT:
          return { mint, usdPrice: 1.0, blockId, omitted: false };
        case MOCK_MINTS.JITO_SOL:
          return { mint, usdPrice: 207.0, blockId, omitted: false };
        case MOCK_MINTS.EXOTIC_ACTIVE:
          return { mint, usdPrice: 0.45, blockId, omitted: false };
        case MOCK_MINTS.EXOTIC_INACTIVE_GT_7D:
          return {
            mint,
            usdPrice: null,
            blockId: null,
            omitted: true,
            omissionReason: "INACTIVE_GT_7D",
          };
        case MOCK_MINTS.FAKE_USDC_CLONE:
          return {
            mint,
            usdPrice: null,
            blockId: null,
            omitted: true,
            omissionReason: "MANIPULATION_HEURISTIC",
          };
        default:
          return {
            mint,
            usdPrice: null,
            blockId: null,
            omitted: true,
            omissionReason: "UNKNOWN_MINT",
          };
      }
    },
  };

  const oracles: OracleClient = {
    async getQuote(
      mint: string,
      provider: OracleProvider = "pyth",
    ): Promise<OracleQuote | null> {
      if (mint === MOCK_MINTS.SOL) {
        return {
          provider,
          mint,
          feedId:
            provider === "pyth"
              ? "0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d"
              : "REDSTONE:SOL/USD",
          priceUsd: 180.0,
          confidenceUsd: 0.18, // 10 bps
          publishTimeUnixSec: nowUnixSec - 2,
          slot: blockId,
        };
      }
      if (mint === MOCK_MINTS.USDC) {
        return {
          provider,
          mint,
          feedId:
            provider === "pyth"
              ? "0xeaa020c61cc479712813461ce153894a96a6c00b21ed0cfc2798d1f9a9e9c94a"
              : "REDSTONE:USDC/USD",
          priceUsd: 1.0,
          confidenceUsd: 0.0005, // 5 bps
          publishTimeUnixSec: nowUnixSec - 1,
          slot: blockId,
        };
      }
      if (mint === MOCK_MINTS.JITO_SOL) {
        return {
          provider,
          mint,
          feedId:
            provider === "pyth"
              ? "0x67be9f519b95cf24338801051f9a808eff0a578ccb388db73b7f6fe1de019ffb"
              : "REDSTONE:JITOSOL/USD",
          priceUsd: 207.0,
          confidenceUsd: 0.35, // ~17 bps
          publishTimeUnixSec: nowUnixSec - 4,
          slot: blockId,
        };
      }
      if (mint === MOCK_MINTS.EXOTIC_ACTIVE) {
        return {
          provider,
          mint,
          feedId: provider === "pyth" ? "0xexotic_pyth_mock" : "REDSTONE:EXOT/USD",
          priceUsd: 0.45,
          confidenceUsd: 0.0045, // 100 bps (1%)
          publishTimeUnixSec: nowUnixSec - 6,
          slot: blockId,
        };
      }
      return null;
    },
  };

  const rugCheck: RugCheckClient = {
    async getTokenReport(mint: string): Promise<RugCheckReport> {
      if (mint === MOCK_MINTS.SOL || mint === MOCK_MINTS.JITO_SOL) {
        return {
          mint,
          riskScore: 10,
          riskLevel: "GOOD",
          lpLockedPct: 100,
          mintAuthorityActive: false,
          freezeAuthorityActive: false,
          risks: [],
        };
      }
      if (mint === MOCK_MINTS.EXOTIC_ACTIVE) {
        return {
          mint,
          riskScore: 220,
          riskLevel: "GOOD",
          lpLockedPct: 95.5,
          mintAuthorityActive: false,
          freezeAuthorityActive: false,
          risks: [],
        };
      }
      if (mint === MOCK_MINTS.FAKE_USDC_CLONE || mint === MOCK_MINTS.HONEYPOT_HOOK) {
        return {
          mint,
          riskScore: 980,
          riskLevel: "DANGER",
          lpLockedPct: 0,
          mintAuthorityActive: true,
          freezeAuthorityActive: true,
          risks: [
            "Active Mint Authority",
            "Active Freeze Authority",
            "Top 10 holders own >80% of supply",
            "No locked liquidity detected",
          ],
        };
      }
      return {
        mint,
        riskScore: 450,
        riskLevel: "WARN",
        lpLockedPct: 0,
        mintAuthorityActive: false,
        freezeAuthorityActive: false,
        risks: ["Unindexed or newly created mint"],
      };
    },
  };

  const simulator: TransactionSimulatorClient = {
    provider: simProvider,
    async simulate(request: SimulationRequest): Promise<SimulationResult> {
      const joined = request.serializedTransactionsBase64.join("|");
      if (joined.includes("MALICIOUS_DRAINER")) {
        return {
          provider: simProvider,
          verdict: "MALICIOUS",
          shouldBlockSigning: true,
          estimatedComputeUnits: 42_000,
          balanceDiffs: [
            {
              mint: MOCK_MINTS.SOL,
              symbol: "SOL",
              deltaRaw: "-10000000000",
              deltaUi: -10,
              direction: "OUT",
            },
          ],
          warnings: [
            "MALICIOUS: Unauthorized SetAuthority / full-wallet SOL drainer detected",
          ],
        };
      }
      if (joined.includes("WARN_PERMANENT_DELEGATE")) {
        return {
          provider: simProvider,
          verdict: "WARNING",
          shouldBlockSigning: false,
          estimatedComputeUnits: 34_500,
          balanceDiffs: [
            {
              mint: MOCK_MINTS.USDC,
              symbol: "USDC",
              deltaRaw: "-250000000",
              deltaUi: -250,
              direction: "OUT",
            },
            {
              mint: MOCK_MINTS.EXOTIC_ACTIVE,
              symbol: "EXOT",
              deltaRaw: "550000000",
              deltaUi: 550,
              direction: "IN",
            },
          ],
          warnings: [
            "Tier-2 PermanentDelegate extension detected on counterparty mint",
          ],
        };
      }
      return {
        provider: simProvider,
        verdict: "SAFE",
        shouldBlockSigning: false,
        estimatedComputeUnits: 28_500,
        balanceDiffs: [
          {
            mint: MOCK_MINTS.SOL,
            symbol: "SOL",
            deltaRaw: "-1000000000",
            deltaUi: -1,
            direction: "OUT",
          },
          {
            mint: MOCK_MINTS.EXOTIC_ACTIVE,
            symbol: "EXOT",
            deltaRaw: "398000000",
            deltaUi: 398,
            direction: "IN",
          },
        ],
        warnings: [],
      };
    },
  };

  const compliance: ComplianceClient = {
    provider: compProvider,
    async screenWallet(
      walletAddress: string,
      screenOpts: WalletScreeningOptions = {},
    ): Promise<WalletScreeningResult> {
      const failClosed = screenOpts.failClosed ?? defaultFailClosed;

      if (screenOpts.simulateProviderOutage) {
        if (failClosed) {
          return {
            provider: compProvider,
            walletAddress,
            action: "BLOCK_PROVIDER_UNAVAILABLE",
            httpStatus: 503,
            riskLevel: "UNKNOWN",
            sanctioned: false,
            stablecoinBlocklisted: false,
            categories: ["COMPLIANCE_PROVIDER_UNAVAILABLE"],
            sovereignExitCliAvailable: true,
          };
        }
        return {
          provider: compProvider,
          walletAddress,
          action: "DEGRADED_ALLOW_WITH_WARNING",
          httpStatus: 200,
          riskLevel: "UNKNOWN",
          sanctioned: false,
          stablecoinBlocklisted: false,
          categories: ["COMPLIANCE_PROVIDER_DEGRADED"],
          sovereignExitCliAvailable: true,
        };
      }

      if (walletAddress === MOCK_WALLETS.OFAC_SANCTIONED) {
        return {
          provider: compProvider,
          walletAddress,
          action: "BLOCK",
          httpStatus: 403,
          riskLevel: "SEVERE",
          sanctioned: true,
          stablecoinBlocklisted: true,
          categories: ["OFAC_SANCTIONS"],
          sovereignExitCliAvailable: true,
        };
      }

      if (walletAddress === MOCK_WALLETS.ILLICIT_EXPLOITER) {
        return {
          provider: compProvider,
          walletAddress,
          action: "BLOCK",
          httpStatus: 403,
          riskLevel: "HIGH",
          sanctioned: false,
          stablecoinBlocklisted: false,
          categories: ["STOLEN_FUNDS"],
          sovereignExitCliAvailable: true,
        };
      }

      if (walletAddress === MOCK_WALLETS.STABLECOIN_BLOCKLISTED) {
        return {
          provider: compProvider,
          walletAddress,
          action: "WARN_STABLECOIN_BLOCKLIST",
          httpStatus: 200,
          riskLevel: "MEDIUM",
          sanctioned: false,
          stablecoinBlocklisted: true,
          categories: ["STABLECOIN_ISSUER_BLOCKLIST"],
          sovereignExitCliAvailable: true,
        };
      }

      return {
        provider: compProvider,
        walletAddress,
        action: "ALLOW",
        httpStatus: 200,
        riskLevel: "LOW",
        sanctioned: false,
        stablecoinBlocklisted: false,
        categories: [],
        sovereignExitCliAvailable: true,
      };
    },

    checkGeofence(
      countryCode: string,
      geofencedCodes: readonly string[] = defaultGeofenced,
    ): GeofenceDecision {
      const normalized = countryCode.trim().toUpperCase();
      const blockedSet = new Set(geofencedCodes.map((c) => c.trim().toUpperCase()));
      const blocked = blockedSet.has(normalized);
      return {
        countryCode: normalized,
        blocked,
        httpStatus: blocked ? 451 : 200,
        reason: blocked
          ? `Hosted web/API access is restricted in jurisdiction ${normalized}; non-custodial LPs may exit directly via cli/emergency-exit.`
          : "Jurisdiction permitted on hosted interface.",
        sovereignExitCliAvailable: true,
      };
    },
  };

  return {
    mockMode: true,
    jupiterTokens,
    jupiterPrice,
    oracles,
    rugCheck,
    simulator,
    compliance,
  };
}
