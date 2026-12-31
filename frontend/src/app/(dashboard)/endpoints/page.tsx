"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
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
  const [search, setSearch] = useState("");
  const [serviceId, setServiceId] = useState<string>(searchParams.get("service_id") ?? "");
  const [classification, setClassification] = useState<string>("");
  const [severity, setSeverity] = useState<string>("");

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
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">API Inventory</h1>
        <p className="text-sm text-slate-400">
          Filter by website/service to inspect each deployed app separately.
        </p>
      </div>

      <div className="flex flex-wrap gap-3">
        <input
          type="search"
          placeholder="Filter path template..."
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm w-60 focus:border-indigo-500 focus:outline-none"
        />
        <select
          value={serviceId}
          onChange={(e) => {
            setServiceId(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm"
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
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm"
        >
          <option value="">All classifications</option>
          <option value="ZOMBIE">ZOMBIE</option>
          <option value="SHADOW">SHADOW</option>
          <option value="DEPRECATED">DEPRECATED</option>
          <option value="ORPHAN">ORPHAN</option>
          <option value="DOCUMENTED">DOCUMENTED</option>
          <option value="ALLOWLISTED">ALLOWLISTED</option>
        </select>
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value as RiskSeverity | "");
            setPage(1);
          }}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm"
        >
          <option value="">All severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="border-b border-slate-800 text-xs text-slate-400 uppercase">
            <tr>
              <th className="px-4 py-3">Endpoint</th>
              <th className="px-4 py-3">Website</th>
              <th className="px-4 py-3">Classification</th>
              <th className="px-4 py-3">Risk</th>
              <th className="px-4 py-3">Enforcement</th>
              <th className="px-4 py-3 text-right">Hits</th>
              <th className="px-4 py-3 text-right">Unauth 2xx</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {isLoading && (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-slate-400 text-center">
                  Loading inventory...
                </td>
              </tr>
            )}
            {data?.items.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-slate-400 text-center">
                  No endpoints discovered for this filter.
                </td>
              </tr>
            )}
            {data?.items.map((ep) => (
              <tr key={ep.id} className="hover:bg-slate-800/40">
                <td className="px-4 py-3 font-mono text-xs">
                  <Link
                    href={`/endpoints/${ep.id}`}
                    className="text-indigo-300 hover:text-indigo-200 hover:underline"
                  >
                    <span className="font-bold mr-2 text-slate-200">{ep.method}</span>
                    {ep.path_template}
                  </Link>
                </td>
                <td className="px-4 py-3">
                  <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-xs text-slate-300">
                    {serviceNameById.get(ep.service_id) ?? "unknown"}
                  </span>
                </td>
                <td className="px-4 py-3">
                  <ClassificationBadge value={ep.classification} />
                </td>
                <td className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <span className="font-bold tabular-nums">{ep.risk_score}</span>
                    <SeverityBadge value={ep.severity} />
                  </div>
                </td>
                <td className="px-4 py-3">
                  <EnforcementBadge value={ep.enforcement_state} />
                </td>
                <td className="px-4 py-3 text-right tabular-nums">{ep.total_requests}</td>
                <td
                  className={`px-4 py-3 text-right tabular-nums font-semibold ${
                    ep.unauth_2xx_count > 0 ? "text-rose-300" : "text-slate-400"
                  }`}
                >
                  {ep.unauth_2xx_count}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>
          Page {page} of {totalPages} ({data?.meta.total ?? 0} total)
        </span>
        <div className="flex gap-2">
          <button
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
            className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 disabled:opacity-40"
          >
            Previous
          </button>
          <button
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 disabled:opacity-40"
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
    <Suspense fallback={<div className="text-sm text-slate-400">Loading inventory...</div>}>
      <EndpointsContent />
    </Suspense>
  );
}
