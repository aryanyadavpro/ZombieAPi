"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe, Play, Plus } from "lucide-react";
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
  const [pathsText, setPathsText] = useState("/\n/api/health");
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
      setMsg(`Connected "${svc.name}" (${svc.host}) to Kong.`);
      setName("");
      setUpstreamUrl("");
      void queryClient.invalidateQueries({ queryKey: ["services"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Could not connect website."),
  });

  const activate = useMutation({
    mutationFn: (id: string) =>
      apiFetch<ServiceItem>(`/api/proxy/services/${id}/activate`, { method: "POST" }),
    onSuccess: (svc) => {
      setMsg(`Now watching "${svc.name}" through Kong.`);
      setProbeResults(null);
      void queryClient.invalidateQueries({ queryKey: ["services"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Could not switch active website."),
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
      setMsg(`Checked ${rows.length} path(s). New routes show up in API Routes in ~15 seconds.`);
      void queryClient.invalidateQueries({ queryKey: ["endpoints"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Check failed."),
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
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="space-y-1">
        <h1 className="text-3xl font-bold tracking-tight text-[#111318]">Websites</h1>
        <p className="text-sm text-[#6B7182]">
          Connect your live website or API and run safe read-only checks right from your browser.
        </p>
      </div>

      {msg && (
        <div className="glass-panel rounded-2xl px-4 py-3 text-xs font-medium text-[#1A589E] border border-[#C6DFF9] bg-[#E7F2FE]/80">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form onSubmit={onConnect} className="glass-panel rounded-[26px] p-6 space-y-4">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-[#E7F2FE] text-[#1A589E] flex items-center justify-center">
              <Plus className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#111318]">Add a website</h2>
              <p className="text-xs text-[#7B8192]">Public HTTPS URLs only (SSRF protected)</p>
            </div>
          </div>

          <input
            required
            pattern="[a-z0-9][a-z0-9-]*"
            placeholder="Short name (e.g. my-store-app)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-full rounded-2xl glass-input px-4 py-2.5 text-xs font-mono"
          />
          <input
            required
            type="url"
            placeholder="https://my-app.vercel.app"
            value={upstreamUrl}
            onChange={(e) => setUpstreamUrl(e.target.value)}
            className="w-full rounded-2xl glass-input px-4 py-2.5 text-xs"
          />
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <select
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as "prod" | "staging" | "dev")}
              className="rounded-full glass-input px-4 py-2"
            >
              <option value="prod">Production</option>
              <option value="staging">Staging</option>
              <option value="dev">Development</option>
            </select>
            <label className="flex items-center gap-2 text-[#4A5060] cursor-pointer">
              <input
                type="checkbox"
                checked={activateNow}
                onChange={(e) => setActivateNow(e.target.checked)}
                className="accent-[#111318]"
              />
              Watch this site right away
            </label>
          </div>
          <button
            type="submit"
            disabled={connect.isPending}
            className="rounded-full btn-dark px-5 py-2.5 text-xs font-semibold"
          >
            {connect.isPending ? "Connecting..." : "Connect website"}
          </button>
        </form>

        <form onSubmit={onProbe} className="glass-panel rounded-[26px] p-6 space-y-4">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-[#E7F7EF] text-[#146340] flex items-center justify-center">
              <Play className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-[#111318] truncate">
                Quick route check
              </h2>
              <p className="text-xs text-[#7B8192] truncate">
                Active site:{" "}
                <span className="font-semibold text-[#146340]">
                  {activeService?.name ?? "None selected"}
                </span>
              </p>
            </div>
          </div>

          <textarea
            rows={4}
            value={pathsText}
            onChange={(e) => setPathsText(e.target.value)}
            placeholder="/&#10;/chat&#10;/api/health"
            className="w-full rounded-2xl glass-input px-4 py-3 text-xs font-mono"
          />
          <p className="text-[11px] text-[#7B8192] leading-snug">
            One path per line. Pasting a full link for the active website automatically trims the
            domain and query string.
          </p>
          <button
            type="submit"
            disabled={!activeService || probe.isPending}
            className="rounded-full btn-mint-soft px-5 py-2.5 text-xs font-semibold disabled:opacity-45"
          >
            {probe.isPending ? "Checking..." : "Run safe GET check"}
          </button>

          {probeResults && (
            <div className="space-y-1.5 text-xs pt-3 border-t border-[#111318]/[0.06]">
              {probeResults.map((r) => (
                <div
                  key={r.path}
                  className="flex items-center justify-between font-mono bg-white/75 border border-[#111318]/[0.06] rounded-xl px-3 py-2"
                >
                  <span className="text-[#111318]">{r.path}</span>
                  <span
                    className={`font-semibold ${
                      r.status_code >= 200 && r.status_code < 300
                        ? "text-[#146340]"
                        : r.status_code === 404
                          ? "text-[#8F5C06]"
                          : "text-[#A92139]"
                    }`}
                  >
                    {r.status_code} · {r.latency_ms}ms
                  </span>
                </div>
              ))}
            </div>
          )}
        </form>
      </div>

      <div className="glass-panel rounded-[26px] overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="glass-table-head text-[11px] uppercase tracking-wider">
            <tr>
              <th className="px-5 py-3.5 font-semibold">Website</th>
              <th className="px-5 py-3.5 font-semibold">Address</th>
              <th className="px-5 py-3.5 font-semibold">Stage</th>
              <th className="px-5 py-3.5 font-semibold">Status</th>
              <th className="px-5 py-3.5 font-semibold text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="glass-divider text-xs">
            {services?.map((s) => (
              <tr key={s.id} className="hover:bg-white/45 transition">
                <td className="px-5 py-3.5">
                  <div className="flex items-center gap-2.5 font-semibold text-[#111318]">
                    <span className="h-7 w-7 rounded-lg bg-white/90 border border-[#111318]/[0.06] flex items-center justify-center">
                      <Globe className="h-3.5 w-3.5 text-[#5B5CE6]" />
                    </span>
                    <span className="font-mono">{s.name}</span>
                  </div>
                </td>
                <td className="px-5 py-3.5 font-mono text-[#5F6575]">{s.host}</td>
                <td className="px-5 py-3.5 uppercase text-[#7B8192] font-medium">
                  {s.environment}
                </td>
                <td className="px-5 py-3.5">
                  {s.is_kong_active ? (
                    <span className="px-2.5 py-0.5 rounded-full bg-[#E7F7EF] text-[#146340] border border-[#BBEAD1] text-[11px] font-semibold">
                      Active
                    </span>
                  ) : (
                    <span className="px-2.5 py-0.5 rounded-full bg-[#F1F2F7] text-[#5E6474] border border-[#E0E3EC] text-[11px] font-medium">
                      Standby
                    </span>
                  )}
                </td>
                <td className="px-5 py-3.5 text-right space-x-2 whitespace-nowrap">
                  <Link
                    href={`/endpoints?service_id=${s.id}`}
                    className="inline-flex px-3 py-1.5 rounded-full btn-glass text-xs font-medium"
                  >
                    View routes
                  </Link>
                  {!s.is_kong_active && (
                    <button
                      onClick={() => activate.mutate(s.id)}
                      className="inline-flex px-3 py-1.5 rounded-full btn-dark text-xs font-semibold"
                    >
                      Set active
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
