import { NextResponse, type NextRequest } from "next/server";
import {
  ACCESS_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
  getBackendBaseUrl,
  isCookieSecure,
  validateCsrfOrigin,
} from "@/lib/bff";

interface BackendAuthResponse {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  user: Record<string, unknown>;
}

function attachAuthCookies(response: NextResponse, data: BackendAuthResponse): void {
  const secure = isCookieSecure();
  response.cookies.set(ACCESS_COOKIE_NAME, data.access_token, {
    httpOnly: true,
    sameSite: "strict",
    secure,
    path: "/",
    maxAge: data.expires_in,
  });
  response.cookies.set(REFRESH_COOKIE_NAME, data.refresh_token, {
    httpOnly: true,
    sameSite: "strict",
    secure,
    path: "/api/auth",
    maxAge: 604800,
  });
}

function clearAuthCookies(response: NextResponse): void {
  const secure = isCookieSecure();
  response.cookies.set(ACCESS_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "strict",
    secure,
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(REFRESH_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "strict",
    secure,
    path: "/api/auth",
    maxAge: 0,
  });
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  if (!validateCsrfOrigin(request)) {
    return NextResponse.json({ error: "csrf_origin_rejected" }, { status: 403 });
  }

  const { path } = await context.params;
  const action = path.join("/");
  const backendUrl = getBackendBaseUrl();

  if (action === "login") {
    const body = await request.text();
    const upstream = await fetch(`${backendUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      cache: "no-store",
    });
    if (!upstream.ok) {
      const errBody = await upstream.text();
      return new NextResponse(errBody, {
        status: upstream.status,
        headers: { "Content-Type": "application/json" },
      });
    }
    const data = (await upstream.json()) as BackendAuthResponse;
    // Never expose raw JWT/refresh token to browser JS!
    const response = NextResponse.json({ user: data.user }, { status: 200 });
    attachAuthCookies(response, data);
    return response;
  }

  if (action === "refresh") {
    const refreshToken = request.cookies.get(REFRESH_COOKIE_NAME)?.value;
    if (!refreshToken) {
      return NextResponse.json({ error: "missing_refresh_token" }, { status: 401 });
    }
    const upstream = await fetch(`${backendUrl}/api/v1/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refreshToken }),
      cache: "no-store",
    });
    if (!upstream.ok) {
      const res = NextResponse.json({ error: "refresh_failed" }, { status: 401 });
      clearAuthCookies(res);
      return res;
    }
    const data = (await upstream.json()) as BackendAuthResponse;
    const response = NextResponse.json({ user: data.user }, { status: 200 });
    attachAuthCookies(response, data);
    return response;
  }

  if (action === "logout") {
    const accessToken = request.cookies.get(ACCESS_COOKIE_NAME)?.value;
    const refreshToken = request.cookies.get(REFRESH_COOKIE_NAME)?.value;
    if (accessToken) {
      await fetch(`${backendUrl}/api/v1/auth/logout`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ refresh_token: refreshToken ?? null }),
        cache: "no-store",
      }).catch(() => undefined);
    }
    const response = NextResponse.json({ status: "signed_out" }, { status: 200 });
    clearAuthCookies(response);
    return response;
  }

  return NextResponse.json({ error: "not_found" }, { status: 404 });
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  const { path } = await context.params;
  if (path.join("/") !== "me") {
    return NextResponse.json({ error: "not_found" }, { status: 404 });
  }
  const accessToken = request.cookies.get(ACCESS_COOKIE_NAME)?.value;
  if (!accessToken) {
    return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  }
  const upstream = await fetch(`${getBackendBaseUrl()}/api/v1/auth/me`, {
    headers: { Authorization: `Bearer ${accessToken}` },
    cache: "no-store",
  });
  const text = await upstream.text();
  return new NextResponse(text, {
    status: upstream.status,
    headers: { "Content-Type": "application/json" },
  });
}
