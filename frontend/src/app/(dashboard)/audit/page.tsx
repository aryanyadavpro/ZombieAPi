"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { apiFetch } from "@/lib/api-client";
import type { AuditEntry, AuditVerifyResult, PageMeta } from "@/types/api";

interface AuditResponse {
  items: AuditEntry[];
  meta: PageMeta;
}

export default function AuditPage() {
  const [page, setPage] = useState(1);
  const [actionFilter, setActionFilter] = useState("");
  const [selected, setSelected] = useState<AuditEntry | null>(null);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);

  const params = new URLSearchParams({ page: String(page), page_size: "25" });
  if (actionFilter.trim()) params.set("action", actionFilter.trim());

  const { data } = useQuery({
    queryKey: ["audit", page, actionFilter],
    queryFn: () => apiFetch<AuditResponse>(`/api/proxy/audit?${params.toString()}`),
  });

  const verify = useMutation({
    mutationFn: () => apiFetch<AuditVerifyResult>("/api/proxy/audit/verify"),
    onSuccess: (res) => setVerifyResult(res),
  });

  const totalPages = data ? Math.max(1, Math.ceil(data.meta.total / data.meta.page_size)) : 1;

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-3xl font-bold tracking-tight text-[#111318]">Activity Log</h1>
          <p className="text-sm text-[#6B7182]">
            Permanent record of every change made on your platform — nobody can edit or erase it.
          </p>
        </div>
        <button
          onClick={() => verify.mutate()}
          className="px-4 py-2 rounded-full text-xs font-semibold btn-mint-soft"
        >
          Check log integrity
        </button>
      </div>

      <input
        type="search"
        value={actionFilter}
        onChange={(e) => {
          setActionFilter(e.target.value);
          setPage(1);
        }}
        placeholder="Filter action (e.g. policy.applied, auth.login_succeeded)..."
        className="w-full max-w-md rounded-full glass-input px-4 py-2 text-xs"
      />

      {verifyResult && (
        <div
          className={`rounded-2xl border px-4 py-3 text-xs font-semibold ${
            verifyResult.valid
              ? "border-[#BBEAD1] bg-[#E7F7EF] text-[#146340]"
              : "border-[#F5C6CF] bg-[#FDECEF] text-[#A92139]"
          }`}
        >
          {verifyResult.valid
            ? `Verified — all ${verifyResult.checked_count} entries are intact (latest #${verifyResult.last_seq ?? 0}).`
            : `Mismatch found at entry #${verifyResult.broken_at_seq}: ${verifyResult.reason}`}
        </div>
      )}

      <div className="glass-panel rounded-[26px] overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="glass-table-head text-[11px] uppercase tracking-wider">
            <tr>
              <th className="px-5 py-3.5 font-semibold">#</th>
              <th className="px-5 py-3.5 font-semibold">Action</th>
              <th className="px-5 py-3.5 font-semibold">By</th>
              <th className="px-5 py-3.5 font-semibold">Item</th>
              <th className="px-5 py-3.5 font-semibold">Hash</th>
              <th className="px-5 py-3.5 font-semibold text-right">Details</th>
            </tr>
          </thead>
          <tbody className="glass-divider">
            {data?.items.map((row) => (
              <tr key={row.id} className="hover:bg-white/45 transition">
                <td className="px-5 py-3 font-mono tabular-nums text-[#6B7182]">#{row.seq}</td>
                <td className="px-5 py-3 font-semibold text-[#111318]">{row.action}</td>
                <td className="px-5 py-3 text-[#6B7182]">{row.actor_type}</td>
                <td className="px-5 py-3 text-[#4A5060]">{row.target_type}</td>
                <td className="px-5 py-3 font-mono text-[#146340]">
                  {row.entry_hash.slice(0, 14)}…
                </td>
                <td className="px-5 py-3 text-right">
                  <button
                    onClick={() => setSelected(row)}
                    className="font-medium text-[#111318] hover:underline"
                  >
                    View
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="glass-panel rounded-[26px] p-5 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-bold text-[#111318]">
              Entry #{selected.seq} · {selected.action}
            </span>
            <button
              onClick={() => setSelected(null)}
              className="text-[#6B7182] hover:text-[#111318]"
            >
              Close
            </button>
          </div>
          <div className="font-mono text-[#7B8192] break-all">
            prev_hash: {selected.prev_hash}
          </div>
          <div className="font-mono text-[#146340] break-all">
            entry_hash: {selected.entry_hash}
          </div>
          <pre className="rounded-2xl bg-white/80 border border-[#111318]/[0.07] p-4 overflow-x-auto text-[#111318]">
            {JSON.stringify(selected.metadata_json, null, 2)}
          </pre>
        </div>
      )}

      <div className="flex items-center justify-between text-xs text-[#6B7182]">
        <span>
          Page {page} of {totalPages}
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
