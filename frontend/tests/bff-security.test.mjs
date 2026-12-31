import assert from "node:assert/strict";
import { test } from "node:test";

// Inline pure mirror of BFF path/CSRF validation logic so tests run natively on Node 22.
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9_-]+$/;
const STATE_CHANGING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function validateProxyPath(segments) {
  if (!segments.length || segments.length > 10) return null;
  if ((segments[0] || "").toLowerCase() === "internal") return null;
  for (const raw of segments) {
    let decoded;
    try {
      decoded = decodeURIComponent(raw);
    } catch {
      return null;
    }
    if (
      !decoded ||
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      decoded.includes("%") ||
      !SAFE_SEGMENT_RE.test(decoded)
    ) {
      return null;
    }
  }
  return segments.join("/");
}

function validateCsrfOrigin(method, origin, expected) {
  if (!STATE_CHANGING.has(method.toUpperCase())) return true;
  if (!origin) return false;
  return origin.replace(/\/+$/, "") === expected.replace(/\/+$/, "");
}

test("blocks path traversal and internal telemetry SSRF", () => {
  assert.equal(validateProxyPath(["endpoints"]), "endpoints");
  assert.equal(validateProxyPath(["endpoints", "abc-123"]), "endpoints/abc-123");
  assert.equal(validateProxyPath(["..", "..", "internal", "v1", "telemetry", "kong"]), null);
  assert.equal(validateProxyPath(["%2e%2e", "internal"]), null);
  assert.equal(validateProxyPath(["internal", "v1", "telemetry", "kong"]), null);
  assert.equal(validateProxyPath(["endpoints", "a/b"]), null);
  assert.equal(validateProxyPath([]), null);
});

test("rejects cross-origin state-changing requests (CSRF)", () => {
  assert.equal(validateCsrfOrigin("GET", "https://evil.example", "http://localhost:3000"), true);
  assert.equal(validateCsrfOrigin("POST", "https://evil.example", "http://localhost:3000"), false);
  assert.equal(validateCsrfOrigin("POST", null, "http://localhost:3000"), false);
  assert.equal(
    validateCsrfOrigin("POST", "http://localhost:3000", "http://localhost:3000"),
    true,
  );
});
