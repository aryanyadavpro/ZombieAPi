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
          reason: noteById[id]?.trim() || "Blocked from alerts queue",
          ttl_hours: 24,
        }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["anomalies"] });
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
    },
  });

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-3xl font-bold tracking-tight text-[#111318]">Alerts</h1>
          <p className="text-sm text-[#6B7182]">
            Live warnings whenever something unusual or undocumented shows up.
          </p>
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-full glass-input px-4 py-2 text-xs font-medium"
        >
          <option value="">All alerts</option>
          <option value="OPEN">Open</option>
          <option value="INVESTIGATING">Reviewing</option>
          <option value="RESOLVED">Done</option>
          <option value="FALSE_POSITIVE">Safe / Ignored</option>
        </select>
      </div>

      <div className="space-y-3">
        {isLoading && (
          <div className="py-10 text-center text-sm text-[#6B7182]">Loading alerts...</div>
        )}
        {data?.items.length === 0 && (
          <div className="glass-panel rounded-[26px] p-10 text-sm text-[#6B7182] text-center">
            All clear — no alerts in this view right now.
          </div>
        )}
        {data?.items.map((item) => (
          <div key={item.id} className="glass-panel rounded-[24px] p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <SeverityBadge value={item.severity} />
                <span className="text-xs text-[#7B8192]">Seen ×{item.occurrence_count}</span>
              </div>
              <div className="flex items-center gap-3 text-xs">
                {item.endpoint_id && (
                  <Link
                    href={`/endpoints/${item.endpoint_id}`}
                    className="font-medium text-[#111318] hover:underline"
                  >
                    Open route →
                  </Link>
                )}
                <span className="rounded-full bg-white/80 border border-[#111318]/[0.07] px-2.5 py-0.5 text-[11px] text-[#5F6575]">
                  {item.status.replace("_", " ")}
                </span>
              </div>
            </div>
            <div>
              <div className="font-semibold text-[15px] text-[#111318]">{item.title}</div>
              <p className="text-xs text-[#6B7182] mt-0.5">{item.description}</p>
            </div>
            <input
              value={noteById[item.id] ?? ""}
              onChange={(e) => setNoteById((prev) => ({ ...prev, [item.id]: e.target.value }))}
              placeholder={item.resolution_notes || "Add a short note before closing..."}
              className="w-full rounded-2xl glass-input px-4 py-2 text-xs"
            />
            <div className="flex flex-wrap gap-2">
              {item.endpoint_id && item.status !== "RESOLVED" && (
                <button
                  onClick={() => escalate.mutate(item.id)}
                  className="px-3.5 py-1.5 rounded-full text-xs font-semibold btn-danger-soft"
                >
                  Block route
                </button>
              )}
              <button
                onClick={() => updateStatus.mutate({ id: item.id, status: "RESOLVED" })}
                className="px-3.5 py-1.5 rounded-full text-xs font-semibold btn-mint-soft"
              >
                Mark done
              </button>
              <button
                onClick={() => updateStatus.mutate({ id: item.id, status: "FALSE_POSITIVE" })}
                className="px-3.5 py-1.5 rounded-full text-xs font-medium btn-glass"
              >
                Safe / ignore
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
