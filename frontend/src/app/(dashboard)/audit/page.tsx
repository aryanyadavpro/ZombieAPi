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
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Tamper-Evident Audit Log</h1>
          <p className="text-sm text-slate-400">
            Append-only SHA-256 hash-chained log. UPDATE/DELETE revoked on runtime DB role.
          </p>
        </div>
        <button
          onClick={() => verify.mutate()}
          className="px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-600/20 border border-emerald-500/40 text-emerald-200 hover:bg-emerald-600/30"
        >
          Verify Chain Integrity
        </button>
      </div>

      <input
        type="search"
        value={actionFilter}
        onChange={(e) => {
          setActionFilter(e.target.value);
          setPage(1);
        }}
        placeholder="Filter exact action (e.g. policy.applied, auth.login_succeeded)..."
        className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs"
      />

      {verifyResult && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs font-semibold ${
            verifyResult.valid
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
              : "border-rose-500/40 bg-rose-500/10 text-rose-300"
          }`}
        >
          {verifyResult.valid
            ? `CHAIN VALID — Verified ${verifyResult.checked_count} entries (last seq #${verifyResult.last_seq ?? 0}).`
            : `CHAIN BROKEN at seq #${verifyResult.broken_at_seq}: ${verifyResult.reason}`}
        </div>
      )}

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="border-b border-slate-800 text-slate-400 uppercase">
            <tr>
              <th className="px-4 py-3">Seq</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Actor</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Entry Hash</th>
              <th className="px-4 py-3 text-right">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {data?.items.map((row) => (
              <tr key={row.id}>
                <td className="px-4 py-3 font-mono tabular-nums">#{row.seq}</td>
                <td className="px-4 py-3 font-semibold">{row.action}</td>
                <td className="px-4 py-3 text-slate-400">{row.actor_type}</td>
                <td className="px-4 py-3 text-slate-300">{row.target_type}</td>
                <td className="px-4 py-3 font-mono text-emerald-300">
                  {row.entry_hash.slice(0, 16)}…
                </td>
                <td className="px-4 py-3 text-right">
                  <button
                    onClick={() => setSelected(row)}
                    className="text-indigo-300 hover:underline"
                  >
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-bold">
              Entry #{selected.seq} · {selected.action}
            </span>
            <button
              onClick={() => setSelected(null)}
              className="text-slate-400 hover:text-slate-200"
            >
              Close
            </button>
          </div>
          <div className="font-mono text-slate-400 break-all">
            prev_hash: {selected.prev_hash}
          </div>
          <div className="font-mono text-emerald-300 break-all">
            entry_hash: {selected.entry_hash}
          </div>
          <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 overflow-x-auto text-slate-300">
            {JSON.stringify(selected.metadata_json, null, 2)}
          </pre>
        </div>
      )}

      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>
          Page {page} of {totalPages}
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
