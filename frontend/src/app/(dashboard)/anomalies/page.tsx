"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { SeverityBadge } from "@/components/badges";
import { apiFetch } from "@/lib/api-client";
import type { AnomalyItem, AnomalyStatus, PageMeta } from "@/types/api";

interface AnomalyResponse {
  items: AnomalyItem[];
  meta: PageMeta;
}

export default function AnomaliesPage() {
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState<string>("OPEN");
  const [noteById, setNoteById] = useState<Record<string, string>>({});

  const params = new URLSearchParams({ page: "1", page_size: "50" });
  if (statusFilter) params.set("status", statusFilter);

  const { data, isLoading } = useQuery({
    queryKey: ["anomalies", statusFilter],
    queryFn: () => apiFetch<AnomalyResponse>(`/api/proxy/anomalies?${params.toString()}`),
  });

  const updateStatus = useMutation({
    mutationFn: ({ id, status }: { id: string; status: AnomalyStatus }) =>
      apiFetch(`/api/proxy/anomalies/${id}`, {
        method: "PATCH",
        body: JSON.stringify({
          status,
          resolution_notes: noteById[id]?.trim() || undefined,
        }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["anomalies"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  const escalate = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/proxy/anomalies/${id}/escalate`, {
        method: "POST",
        body: JSON.stringify({
          action: "QUARANTINE",
          reason: noteById[id]?.trim() || "Escalated from anomaly triage queue",
          ttl_hours: 24,
        }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["anomalies"] });
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
    },
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Anomaly Triage Queue</h1>
          <p className="text-sm text-slate-400">
            Live detections pushed via PostgreSQL LISTEN/NOTIFY and SSE.
          </p>
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm"
        >
          <option value="">All statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="INVESTIGATING">INVESTIGATING</option>
          <option value="RESOLVED">RESOLVED</option>
          <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
        </select>
      </div>

      <div className="space-y-3">
        {isLoading && <div className="text-sm text-slate-400">Loading anomalies...</div>}
        {data?.items.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400 text-center">
            No anomalies matching this filter.
          </div>
        )}
        {data?.items.map((item) => (
          <div
            key={item.id}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <SeverityBadge value={item.severity} />
                <span className="text-xs font-mono text-slate-400">{item.anomaly_type}</span>
                <span className="text-xs text-slate-500">×{item.occurrence_count}</span>
              </div>
              <div className="flex items-center gap-3 text-xs">
                {item.endpoint_id && (
                  <Link
                    href={`/endpoints/${item.endpoint_id}`}
                    className="text-indigo-300 hover:underline"
                  >
                    Inspect endpoint →
                  </Link>
                )}
                <span className="text-slate-400">{item.status}</span>
              </div>
            </div>
            <div className="font-semibold text-sm">{item.title}</div>
            <p className="text-xs text-slate-400">{item.description}</p>
            <input
              value={noteById[item.id] ?? ""}
              onChange={(e) =>
                setNoteById((prev) => ({ ...prev, [item.id]: e.target.value }))
              }
              placeholder={item.resolution_notes || "Optional triage / resolution note..."}
              className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs"
            />
            <div className="flex flex-wrap gap-2 pt-1">
              {item.endpoint_id && item.status !== "RESOLVED" && (
                <button
                  onClick={() => escalate.mutate(item.id)}
                  className="px-2.5 py-1 rounded-md text-xs font-semibold bg-rose-600/20 border border-rose-500/40 text-rose-200"
                >
                  Escalate to Quarantine
                </button>
              )}
              <button
                onClick={() => updateStatus.mutate({ id: item.id, status: "RESOLVED" })}
                className="px-2.5 py-1 rounded-md text-xs bg-emerald-600/20 border border-emerald-500/40 text-emerald-200"
              >
                Resolve
              </button>
              <button
                onClick={() => updateStatus.mutate({ id: item.id, status: "FALSE_POSITIVE" })}
                className="px-2.5 py-1 rounded-md text-xs bg-slate-800 border border-slate-700 text-slate-300"
              >
                False Positive
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
