/**
 * Strict server-side BFF security helpers.
 * Tokens remain exclusively in HttpOnly; SameSite=Strict cookies and never enter browser JS.
 */

export const ACCESS_COOKIE_NAME = "zombieapi_access";
export const REFRESH_COOKIE_NAME = "zombieapi_refresh";

const SAFE_SEGMENT_RE = /^[a-zA-Z0-9_-]+$/;
const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export function getBackendBaseUrl(): string {
  return (process.env.BACKEND_INTERNAL_URL || "http://inspection-engine:8000").replace(/\/+$/, "");
}

export function getPublicOrigin(): string {
  return (process.env.PUBLIC_DASHBOARD_ORIGIN || "http://localhost:3000").replace(/\/+$/, "");
}

export function isCookieSecure(): boolean {
  return process.env.COOKIE_SECURE !== "false";
}

export function validateCsrfOrigin(request: Request): boolean {
  if (!STATE_CHANGING_METHODS.has(request.method.toUpperCase())) {
    return true;
  }
  const expected = getPublicOrigin();
  const origin = request.headers.get("origin");
  if (origin) {
    return origin.replace(/\/+$/, "") === expected;
  }
  const referer = request.headers.get("referer");
  if (referer) {
    try {
      return new URL(referer).origin === expected;
    } catch {
      return false;
    }
  }
  return false;
}

export function validateProxyPath(segments: string[]): string | null {
  if (segments.length === 0 || segments.length > 10) {
    return null;
  }
  const first = segments[0]?.toLowerCase() ?? "";
  if (first === "internal") {
    return null;
  }
  for (const rawSeg of segments) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(rawSeg);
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
