import { NextResponse, type NextRequest } from "next/server";

const PUBLIC_PATHS = new Set(["/login", "/favicon.ico"]);

export function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // Generate per-request CSP nonce (random Web Crypto UUID base64).
  const nonce = btoa(crypto.randomUUID());
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "object-src 'none'",
  ].join("; ");

  const isApi = pathname.startsWith("/api/");
  const isAsset = pathname.startsWith("/_next/");
  const isPublic = PUBLIC_PATHS.has(pathname);
  const hasAccess = Boolean(request.cookies.get("zombieapi_access")?.value);
  const hasRefresh = Boolean(request.cookies.get("zombieapi_refresh")?.value);

  if (!isApi && !isAsset && !isPublic && !hasAccess && !hasRefresh) {
    const loginUrl = new URL("/login", request.url);
    return NextResponse.redirect(loginUrl);
  }

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);

  const response = NextResponse.next({
    request: { headers: requestHeaders },
  });
  response.headers.set("Content-Security-Policy", csp);
  response.headers.set("X-Frame-Options", "DENY");
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  response.headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  return response;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
