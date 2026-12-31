"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { ApiError, apiFetch } from "@/lib/api-client";
import type { ServiceItem } from "@/types/api";

interface ProbeResult {
  path: string;
  status_code: number;
  latency_ms: number;
  error?: string | null;
}

function normalizeProbeLine(raw: string, activeHost?: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (activeHost && /^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const base = new URL(activeHost);
      if (parsed.origin === base.origin) {
        return parsed.pathname || "/";
      }
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

export default function ServicesPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [upstreamUrl, setUpstreamUrl] = useState("");
  const [environment, setEnvironment] = useState<"prod" | "staging" | "dev">("prod");
  const [activateNow, setActivateNow] = useState(true);
  const [pathsText, setPathsText] = useState("/\n/api/health\n/openapi.json");
  const [probeResults, setProbeResults] = useState<ProbeResult[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const { data: services } = useQuery({
    queryKey: ["services"],
    queryFn: () => apiFetch<ServiceItem[]>("/api/proxy/services"),
  });

  const activeService = services?.find((s) => s.is_kong_active);

  const connect = useMutation({
    mutationFn: () =>
      apiFetch<ServiceItem>("/api/proxy/services", {
        method: "POST",
        body: JSON.stringify({
          name: name.trim().toLowerCase(),
          upstream_url: upstreamUrl.trim(),
          environment,
          activate: activateNow,
        }),
      }),
    onSuccess: (svc) => {
      setMsg(`Connected "${svc.name}" (${svc.host}) to Kong automatically.`);
      setName("");
      setUpstreamUrl("");
      void queryClient.invalidateQueries({ queryKey: ["services"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Failed to connect website."),
  });

  const activate = useMutation({
    mutationFn: (id: string) =>
      apiFetch<ServiceItem>(`/api/proxy/services/${id}/activate`, { method: "POST" }),
    onSuccess: (svc) => {
      setMsg(`Kong catch-all now points to "${svc.name}".`);
      setProbeResults(null);
      void queryClient.invalidateQueries({ queryKey: ["services"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Activation failed."),
  });

  const probe = useMutation({
    mutationFn: (id: string) => {
      const paths = pathsText
        .split(/\r?\n/)
        .map((p) => normalizeProbeLine(p, activeService?.host))
        .filter(Boolean);
      return apiFetch<ProbeResult[]>(`/api/proxy/services/${id}/probe`, {
        method: "POST",
        body: JSON.stringify({ paths }),
      });
    },
    onSuccess: (rows) => {
      setProbeResults(rows);
      setMsg(
        `Sent ${rows.length} safe GET request(s) through Kong. Check API Inventory in ~15s!`,
      );
      void queryClient.invalidateQueries({ queryKey: ["endpoints"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Safe check failed."),
  });

  function onConnect(e: FormEvent) {
    e.preventDefault();
    connect.mutate();
  }

  function onProbe(e: FormEvent) {
    e.preventDefault();
    if (activeService) probe.mutate(activeService.id);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Websites &amp; Services</h1>
        <p className="text-sm text-slate-400">
          Connect any deployed website (Vercel, AWS, Render, etc.) and run safe checks from the
          browser — zero PowerShell commands needed.
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-4 py-2 text-xs text-indigo-200">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form
          onSubmit={onConnect}
          className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
        >
          <h2 className="text-sm font-semibold">1. Add &amp; Connect a Website</h2>
          <input
            required
            pattern="[a-z0-9][a-z0-9-]*"
            placeholder="Short name (e.g. my-store-app)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono"
          />
          <input
            required
            type="url"
            placeholder="https://my-app.vercel.app"
            value={upstreamUrl}
            onChange={(e) => setUpstreamUrl(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs"
          />
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <select
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as "prod" | "staging" | "dev")}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            >
              <option value="prod">prod</option>
              <option value="staging">staging</option>
              <option value="dev">dev</option>
            </select>
            <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={activateNow}
                onChange={(e) => setActivateNow(e.target.checked)}
                className="accent-indigo-500"
              />
              Set active in Kong right away
            </label>
          </div>
          <button
            type="submit"
            disabled={connect.isPending}
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50"
          >
            {connect.isPending ? "Connecting..." : "Add & Connect Website"}
          </button>
          <p className="text-xs text-slate-500">
            SSRF-protected: public HTTPS URLs only (private/internal IPs are blocked).
          </p>
        </form>

        <form
          onSubmit={onProbe}
          className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
        >
          <h2 className="text-sm font-semibold">
            2. Run Safe Read-Only Check (Active:{" "}
            <span className="font-mono text-emerald-300">{activeService?.name ?? "none"}</span>)
          </h2>
          <textarea
            rows={4}
            value={pathsText}
            onChange={(e) => setPathsText(e.target.value)}
            placeholder="/&#10;/chat&#10;/api/health"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono"
          />
          <p className="text-xs text-slate-500">
            One path per line. Pasting a full URL for the active website automatically strips its
            domain and query string; other origins are rejected.
          </p>
          <button
            type="submit"
            disabled={!activeService || probe.isPending}
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-600/25 border border-emerald-500/40 text-emerald-200 hover:bg-emerald-600/35 disabled:opacity-50"
          >
            {probe.isPending ? "Checking through Kong..." : "Run Safe GET Checks"}
          </button>
          {probeResults && (
            <div className="space-y-1 text-xs pt-2 border-t border-slate-800">
              {probeResults.map((r) => (
                <div
                  key={r.path}
                  className="flex items-center justify-between font-mono bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
                >
                  <span>{r.path}</span>
                  <span
                    className={
                      r.status_code >= 200 && r.status_code < 300
                        ? "text-emerald-300"
                        : r.status_code === 404
                          ? "text-amber-300"
                          : "text-rose-300"
                    }
                  >
                    HTTP {r.status_code} ({r.latency_ms}ms)
                  </span>
                </div>
              ))}
            </div>
          )}
        </form>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="border-b border-slate-800 text-xs text-slate-400 uppercase">
            <tr>
              <th className="px-4 py-3">Website / Service</th>
              <th className="px-4 py-3">Upstream URL</th>
              <th className="px-4 py-3">Env</th>
              <th className="px-4 py-3">Kong Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-xs">
            {services?.map((s) => (
              <tr key={s.id}>
                <td className="px-4 py-3 font-mono font-semibold">{s.name}</td>
                <td className="px-4 py-3 font-mono text-slate-400">{s.host}</td>
                <td className="px-4 py-3 uppercase text-slate-400">{s.environment}</td>
                <td className="px-4 py-3">
                  {s.is_kong_active ? (
                    <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-semibold">
                      ACTIVE
                    </span>
                  ) : (
                    <span className="text-slate-500">Standby</span>
                  )}
                </td>
                <td className="px-4 py-3 text-right space-x-2">
                  <Link
                    href={`/endpoints?service_id=${s.id}`}
                    className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-slate-200 hover:border-slate-500"
                  >
                    View Routes
                  </Link>
                  {!s.is_kong_active && (
                    <button
                      onClick={() => activate.mutate(s.id)}
                      className="px-2.5 py-1 rounded bg-indigo-600/20 border border-indigo-500/40 text-indigo-200"
                    >
                      Set Active
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
