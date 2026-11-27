export interface PublicHealthStatus {
  readonly status: "ok";
  readonly service: "@universal-pair/api";
  readonly upstreamKeysExposed: false;
}

/**
 * Sanitizes off-chain token metadata strings and blocks raw inline SVG or `<script>` XSS payloads
 * (Blueprint Section 6.3).
 */
export function sanitizeTokenMetadataField(raw: string, maxLength = 128): string {
  const lowered = raw.toLowerCase();
  if (
    lowered.includes("<script") ||
    lowered.includes("<svg") ||
    lowered.includes("javascript:") ||
    lowered.includes("onerror=") ||
    lowered.includes("onload=")
  ) {
    throw new Error("Blocked unsafe inline script or SVG payload in token metadata");
  }
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, maxLength);
}

/**
 * Returns public gateway health telemetry without exposing server-only RPC/Jupiter/Birdeye secrets.
 */
export function buildPublicHealthStatus(): PublicHealthStatus {
  return {
    status: "ok",
    service: "@universal-pair/api",
    upstreamKeysExposed: false,
  };
}

export * from "./vendor-mocks.js";
