import type { NextRequest } from "next/server";
import { ACCESS_COOKIE_NAME, getBackendBaseUrl } from "@/lib/bff";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const accessToken = request.cookies.get(ACCESS_COOKIE_NAME)?.value;
  if (!accessToken) {
    return new Response("unauthorized", { status: 401 });
  }

  const controller = new AbortController();
  request.signal.addEventListener("abort", () => controller.abort());

  const upstream = await fetch(`${getBackendBaseUrl()}/api/v1/events/stream`, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "text/event-stream",
    },
    signal: controller.signal,
    cache: "no-store",
  });

  if (!upstream.ok || !upstream.body) {
    return new Response("stream_unavailable", { status: upstream.status || 502 });
  }

  return new Response(upstream.body, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
