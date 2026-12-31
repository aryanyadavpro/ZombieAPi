import { NextResponse, type NextRequest } from "next/server";
import {
  ACCESS_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
  getBackendBaseUrl,
  isCookieSecure,
  validateCsrfOrigin,
  validateProxyPath,
} from "@/lib/bff";

async function tryRefresh(refreshToken: string) {
  const res = await fetch(`${getBackendBaseUrl()}/api/v1/auth/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refreshToken }),
    cache: "no-store",
  });
  if (!res.ok) return null;
  return (await res.json()) as {
    access_token: string;
    refresh_token: string;
    expires_in: number;
  };
}

async function handleProxy(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  if (!validateCsrfOrigin(request)) {
    return NextResponse.json({ error: "csrf_origin_rejected" }, { status: 403 });
  }

  const { path } = await context.params;
  const safePath = validateProxyPath(path);
  if (!safePath) {
    return NextResponse.json({ error: "invalid_proxy_path" }, { status: 400 });
  }

  const backendUrl = new URL(`${getBackendBaseUrl()}/api/v1/${safePath}`);
  request.nextUrl.searchParams.forEach((value, key) => {
    backendUrl.searchParams.append(key, value);
  });

  let accessToken = request.cookies.get(ACCESS_COOKIE_NAME)?.value;
  const refreshToken = request.cookies.get(REFRESH_COOKIE_NAME)?.value;
  const method = request.method.toUpperCase();
  const contentType = request.headers.get("content-type");
  const hasBody = method !== "GET" && method !== "HEAD" && method !== "DELETE";
  const bodyBuffer = hasBody ? await request.arrayBuffer() : undefined;

  const forward = async (token?: string) => {
    const headers = new Headers();
    if (token) headers.set("Authorization", `Bearer ${token}`);
    if (contentType) headers.set("Content-Type", contentType);
    const reqId = request.headers.get("x-request-id");
    if (reqId) headers.set("X-Request-ID", reqId);
    return fetch(backendUrl.toString(), {
      method,
      headers,
      body: bodyBuffer,
      cache: "no-store",
    });
  };

  let rotated: { access_token: string; refresh_token: string; expires_in: number } | null = null;
  let upstream = await forward(accessToken);

  if (upstream.status === 401 && refreshToken) {
    rotated = await tryRefresh(refreshToken);
    if (rotated) {
      accessToken = rotated.access_token;
      upstream = await forward(accessToken);
    }
  }

  const responseBody = upstream.status === 204 ? null : await upstream.arrayBuffer();
  const response = new NextResponse(responseBody, {
    status: upstream.status,
    headers: {
      "Content-Type": upstream.headers.get("content-type") || "application/json",
      "Cache-Control": "no-store",
    },
  });

  if (rotated) {
    const secure = isCookieSecure();
    response.cookies.set(ACCESS_COOKIE_NAME, rotated.access_token, {
      httpOnly: true,
      sameSite: "strict",
      secure,
      path: "/",
      maxAge: rotated.expires_in,
    });
    response.cookies.set(REFRESH_COOKIE_NAME, rotated.refresh_token, {
      httpOnly: true,
      sameSite: "strict",
      secure,
      path: "/api/auth",
      maxAge: 604800,
    });
  }

  return response;
}

export const GET = handleProxy;
export const POST = handleProxy;
export const PATCH = handleProxy;
export const PUT = handleProxy;
export const DELETE = handleProxy;
