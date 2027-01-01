"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { ClassificationBadge, EnforcementBadge, SeverityBadge } from "@/components/badges";
import { apiFetch } from "@/lib/api-client";
import type {
  ApiClassification,
  EndpointSummary,
  PageMeta,
  RiskSeverity,
  ServiceItem,
} from "@/types/api";

interface ListResponse {
  items: EndpointSummary[];
  meta: PageMeta;
}

function EndpointsContent() {
  const searchParams = useSearchParams();
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState(searchParams.get("q") ?? "");
  const [serviceId, setServiceId] = useState<string>(searchParams.get("service_id") ?? "");
  const [classification, setClassification] = useState<string>(
    searchParams.get("classification") ?? "",
  );
  const [severity, setSeverity] = useState<string>(searchParams.get("severity") ?? "");

  useEffect(() => {
    const q = searchParams.get("q");
    const cls = searchParams.get("classification");
    const svc = searchParams.get("service_id");
    if (q !== null) setSearch(q);
    if (cls !== null) setClassification(cls);
    if (svc !== null) setServiceId(svc);
    setPage(1);
  }, [searchParams]);

  const { data: services } = useQuery({
    queryKey: ["services"],
    queryFn: () => apiFetch<ServiceItem[]>("/api/proxy/services"),
  });

  const params = new URLSearchParams({ page: String(page), page_size: "25" });
  if (search.trim()) params.set("q", search.trim());
  if (serviceId) params.set("service_id", serviceId);
  if (classification) params.set("classification", classification);
  if (severity) params.set("severity", severity);

  const { data, isLoading } = useQuery({
    queryKey: ["endpoints", page, search, serviceId, classification, severity],
    queryFn: () => apiFetch<ListResponse>(`/api/proxy/endpoints?${params.toString()}`),
  });

  const serviceNameById = new Map<string, string>(
    (services ?? []).map((s) => [s.id, s.name]),
  );
  const totalPages = data ? Math.max(1, Math.ceil(data.meta.total / data.meta.page_size)) : 1;

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      <div className="space-y-1">
        <h1 className="text-3xl font-bold tracking-tight text-[#111318]">API Routes</h1>
        <p className="text-sm text-[#6B7182]">
          Every page and API path seen across your connected websites. Click any row to view
          details or protect it.
        </p>
      </div>

      <div className="glass-panel rounded-[24px] p-4 flex flex-wrap items-center gap-3">
        <input
          type="search"
          placeholder="Search path (e.g. /orders)..."
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(1);
          }}
          className="rounded-full glass-input px-4 py-2 text-xs flex-1 min-w-[200px] max-w-xs"
        />
        <select
          value={serviceId}
          onChange={(e) => {
            setServiceId(e.target.value);
            setPage(1);
          }}
          className="rounded-full glass-input px-4 py-2 text-xs"
        >
          <option value="">All websites</option>
          {services?.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </select>
        <select
          value={classification}
          onChange={(e) => {
            setClassification(e.target.value as ApiClassification | "");
            setPage(1);
          }}
          className="rounded-full glass-input px-4 py-2 text-xs"
        >
          <option value="">All statuses</option>
          <option value="ZOMBIE">Old &amp; Active (Zombie)</option>
          <option value="SHADOW">Undocumented (Shadow)</option>
          <option value="DEPRECATED">Retiring (Deprecated)</option>
          <option value="ORPHAN">Unused (Orphan)</option>
          <option value="DOCUMENTED">Verified (Documented)</option>
          <option value="ALLOWLISTED">Protected (Allowlisted)</option>
        </select>
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value as RiskSeverity | "");
            setPage(1);
          }}
          className="rounded-full glass-input px-4 py-2 text-xs"
        >
          <option value="">All risk levels</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </div>

      <div className="glass-panel rounded-[26px] overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="glass-table-head text-[11px] uppercase tracking-wider">
            <tr>
              <th className="px-5 py-3.5 font-semibold">Route</th>
              <th className="px-5 py-3.5 font-semibold">Website</th>
              <th className="px-5 py-3.5 font-semibold">Status</th>
              <th className="px-5 py-3.5 font-semibold">Risk</th>
              <th className="px-5 py-3.5 font-semibold">Protection</th>
              <th className="px-5 py-3.5 font-semibold text-right">Visits</th>
              <th className="px-5 py-3.5 font-semibold text-right">No-Login 2xx</th>
            </tr>
          </thead>
          <tbody className="glass-divider text-xs">
            {isLoading && (
              <tr>
                <td colSpan={7} className="px-5 py-8 text-[#7B8192] text-center">
                  Loading routes...
                </td>
              </tr>
            )}
            {data?.items.length === 0 && (
              <tr>
                <td colSpan={7} className="px-5 py-8 text-[#7B8192] text-center">
                  No routes match your filter yet.
                </td>
              </tr>
            )}
            {data?.items.map((ep) => (
              <tr key={ep.id} className="hover:bg-white/45 transition">
                <td className="px-5 py-3.5 font-mono">
                  <Link
                    href={`/endpoints/${ep.id}`}
                    className="text-[#111318] hover:text-[#4F46E5] hover:underline"
                  >
                    <span className="font-bold mr-2 px-1.5 py-0.5 rounded-md bg-white/85 border border-[#111318]/[0.07] text-[10px]">
                      {ep.method}
                    </span>
                    {ep.path_template}
                  </Link>
                </td>
                <td className="px-5 py-3.5">
                  <span className="px-2.5 py-0.5 rounded-full bg-white/75 border border-[#111318]/[0.08] font-mono text-[11px] text-[#4A5060]">
                    {serviceNameById.get(ep.service_id) ?? "unknown"}
                  </span>
                </td>
                <td className="px-5 py-3.5">
                  <ClassificationBadge value={ep.classification} />
                </td>
                <td className="px-5 py-3.5">
                  <div className="flex items-center gap-2">
                    <span className="font-bold tabular-nums text-[#111318]">{ep.risk_score}</span>
                    <SeverityBadge value={ep.severity} />
                  </div>
                </td>
                <td className="px-5 py-3.5">
                  <EnforcementBadge value={ep.enforcement_state} />
                </td>
                <td className="px-5 py-3.5 text-right tabular-nums text-[#4A5060]">
                  {ep.total_requests}
                </td>
                <td
                  className={`px-5 py-3.5 text-right tabular-nums font-semibold ${
                    ep.unauth_2xx_count > 0 ? "text-[#A92139]" : "text-[#8B91A1]"
                  }`}
                >
                  {ep.unauth_2xx_count}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between text-xs text-[#6B7182]">
        <span>
          Page {page} of {totalPages} · {data?.meta.total ?? 0} total routes
        </span>
        <div className="flex gap-2">
          <button
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
            className="px-4 py-1.5 rounded-full btn-glass font-medium"
          >
            Previous
          </button>
          <button
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="px-4 py-1.5 rounded-full btn-glass font-medium"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}

export default function EndpointsPage() {
  return (
    <Suspense
      fallback={<div className="py-12 text-center text-sm text-[#6B7182]">Loading routes...</div>}
    >
      <EndpointsContent />
    </Suspense>
  );
}
