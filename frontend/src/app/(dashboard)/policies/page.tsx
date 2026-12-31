"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { PolicyStatusBadge } from "@/components/badges";
import { ApiError, apiFetch } from "@/lib/api-client";
import type { AllowlistRule, PageMeta, PolicyItem } from "@/types/api";

interface PoliciesResponse {
  items: PolicyItem[];
  meta: PageMeta;
}

const STATUS_TABS = [
  "",
  "PENDING_APPROVAL",
  "ACTIVE",
  "DRY_RUN",
  "ROLLED_BACK",
  "EXPIRED",
  "FAILED",
];

export default function PoliciesPage() {
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState("");
  const [pattern, setPattern] = useState("/api/v2/health");
  const [allowReason, setAllowReason] = useState("Critical liveness probe");
  const [msg, setMsg] = useState<string | null>(null);

  const query = new URLSearchParams({ page: "1", page_size: "50" });
  if (statusFilter) query.set("status", statusFilter);

  const { data: policies } = useQuery({
    queryKey: ["policies", statusFilter],
    queryFn: () => apiFetch<PoliciesResponse>(`/api/proxy/policies?${query.toString()}`),
  });
  const { data: allowlist } = useQuery({
    queryKey: ["allowlist"],
    queryFn: () => apiFetch<AllowlistRule[]>("/api/proxy/allowlist"),
  });

  const approve = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/proxy/policies/${id}/approve`, { method: "POST" }),
    onSuccess: () => {
      setMsg("Policy approved and enforced.");
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Approval failed"),
  });

  const rollback = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/proxy/policies/${id}/rollback`, {
        method: "POST",
        body: JSON.stringify({ reason: "Manual rollback from console" }),
      }),
    onSuccess: () => {
      setMsg("Policy rolled back in Kong.");
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Rollback failed"),
  });

  const reconcile = useMutation({
    mutationFn: () =>
      apiFetch<{ checked: number; drifted: number; errors: number }>(
        "/api/proxy/policies/reconcile",
        { method: "POST" },
      ),
    onSuccess: (r) => setMsg(`Reconciled ${r.checked}: drifted=${r.drifted}, errors=${r.errors}`),
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Reconcile failed"),
  });

  const addAllowlist = useMutation({
    mutationFn: () =>
      apiFetch("/api/proxy/allowlist", {
        method: "POST",
        body: JSON.stringify({ path_pattern: pattern, reason: allowReason }),
      }),
    onSuccess: () => {
      setMsg("Protected allowlist rule added.");
      void queryClient.invalidateQueries({ queryKey: ["allowlist"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Failed to add allowlist rule"),
  });

  const deleteAllowlist = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/proxy/allowlist/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setMsg("Protected allowlist rule removed.");
      void queryClient.invalidateQueries({ queryKey: ["allowlist"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Delete failed"),
  });

  function onAddRule(e: FormEvent) {
    e.preventDefault();
    addAllowlist.mutate();
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Policies &amp; Guardrails</h1>
          <p className="text-sm text-slate-400">
            Approve pending quarantines, roll back active Kong plugins, and protect critical paths.
          </p>
        </div>
        <button
          onClick={() => reconcile.mutate()}
          className="px-3 py-2 rounded-lg text-xs font-semibold bg-indigo-600/20 border border-indigo-500/40 text-indigo-200 hover:bg-indigo-600/30"
        >
          Reconcile Kong Drift
        </button>
      </div>

      {msg && (
        <div className="rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-4 py-2 text-xs text-indigo-200">
          {msg}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        {STATUS_TABS.map((tab) => (
          <button
            key={tab || "ALL"}
            onClick={() => setStatusFilter(tab)}
            className={`px-3 py-1.5 rounded-full text-xs font-semibold border transition ${
              statusFilter === tab
                ? "bg-indigo-600/25 border-indigo-500/50 text-indigo-200"
                : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
            }`}
          >
            {tab || "ALL"}
          </button>
        ))}
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="border-b border-slate-800 text-xs text-slate-400 uppercase">
            <tr>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Sync</th>
              <th className="px-4 py-3">Reason</th>
              <th className="px-4 py-3 text-right">Controls</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-xs">
            {policies?.items.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-slate-400 text-center">
                  No policies matching this status.
                </td>
              </tr>
            )}
            {policies?.items.map((p) => (
              <tr key={p.id}>
                <td className="px-4 py-3 font-semibold">{p.action}</td>
                <td className="px-4 py-3">
                  <PolicyStatusBadge value={p.status} />
                </td>
                <td className="px-4 py-3 text-slate-400">{p.sync_state}</td>
                <td className="px-4 py-3 text-slate-300">{p.reason}</td>
                <td className="px-4 py-3 text-right space-x-2">
                  {p.status === "PENDING_APPROVAL" && (
                    <button
                      onClick={() => approve.mutate(p.id)}
                      className="px-2.5 py-1 rounded bg-emerald-600/20 border border-emerald-500/40 text-emerald-200"
                    >
                      Approve
                    </button>
                  )}
                  {p.status === "ACTIVE" && (
                    <button
                      onClick={() => rollback.mutate(p.id)}
                      className="px-2.5 py-1 rounded bg-slate-800 border border-slate-600 text-slate-200"
                    >
                      Rollback
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <h2 className="text-sm font-semibold">Protected Allowlist (Hard Quarantine Block)</h2>
        <form onSubmit={onAddRule} className="flex flex-wrap gap-2">
          <input
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            placeholder="/api/v2/health"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono w-56"
          />
          <input
            value={allowReason}
            onChange={(e) => setAllowReason(e.target.value)}
            placeholder="Reason..."
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs flex-1 min-w-48"
          />
          <button
            type="submit"
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-emerald-600/20 border border-emerald-500/40 text-emerald-200"
          >
            Add Rule
          </button>
        </form>
        <div className="space-y-1.5 text-xs">
          {allowlist?.map((r) => (
            <div
              key={r.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2"
            >
              <div className="flex items-center gap-3">
                <span className="font-mono text-emerald-300">{r.path_pattern}</span>
                <span className="text-slate-400">{r.reason}</span>
              </div>
              <button
                onClick={() => deleteAllowlist.mutate(r.id)}
                className="px-2 py-1 rounded text-xs bg-rose-600/15 border border-rose-500/30 text-rose-300 hover:bg-rose-600/25"
              >
                Remove
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
