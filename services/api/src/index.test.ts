import assert from "node:assert/strict";
import test from "node:test";
import { buildPublicHealthStatus, sanitizeTokenMetadataField } from "./index.js";

test("sanitizeTokenMetadataField strips control chars and blocks inline SVG/script XSS", () => {
  assert.equal(sanitizeTokenMetadataField("  Universal Pair\u0000  "), "Universal Pair");
  assert.throws(
    () => sanitizeTokenMetadataField('<svg onload="alert(1)"></svg>'),
    /Blocked unsafe inline script or SVG payload/,
  );
  assert.throws(
    () => sanitizeTokenMetadataField("<script>fetch('https://evil.example')</script>"),
    /Blocked unsafe inline script or SVG payload/,
  );
});

test("buildPublicHealthStatus never leaks upstream credentials", () => {
  const health = buildPublicHealthStatus();
  assert.equal(health.status, "ok");
  assert.equal(health.upstreamKeysExposed, false);
});
