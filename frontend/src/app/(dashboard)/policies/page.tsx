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

const STATUS_TABS: { value: string; label: string }[] = [
  { value: "", label: "All" },
  { value: "PENDING_APPROVAL", label: "Waiting" },
  { value: "ACTIVE", label: "Active" },
  { value: "DRY_RUN", label: "Preview" },
  { value: "ROLLED_BACK", label: "Undone" },
  { value: "EXPIRED", label: "Expired" },
  { value: "FAILED", label: "Failed" },
];

export default function PoliciesPage() {
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState("");
  const [pattern, setPattern] = useState("/api/health");
  const [allowReason, setAllowReason] = useState("Critical health check");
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
      setMsg("Rule approved and applied.");
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Approval failed."),
  });

  const rollback = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/proxy/policies/${id}/rollback`, {
        method: "POST",
        body: JSON.stringify({ reason: "Undone from Safety Rules page" }),
      }),
    onSuccess: () => {
      setMsg("Rule undone in Kong.");
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Undo failed."),
  });

  const reconcile = useMutation({
    mutationFn: () =>
      apiFetch<{ checked: number; drifted: number; errors: number }>(
        "/api/proxy/policies/reconcile",
        { method: "POST" },
      ),
    onSuccess: (r) =>
      setMsg(`Checked ${r.checked} rules · mismatched: ${r.drifted} · errors: ${r.errors}`),
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Sync check failed."),
  });

  const addAllowlist = useMutation({
    mutationFn: () =>
      apiFetch("/api/proxy/allowlist", {
        method: "POST",
        body: JSON.stringify({ path_pattern: pattern, reason: allowReason }),
      }),
    onSuccess: () => {
      setMsg("Protected path added.");
      void queryClient.invalidateQueries({ queryKey: ["allowlist"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Could not add rule."),
  });

  const deleteAllowlist = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/proxy/allowlist/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setMsg("Protected path removed.");
      void queryClient.invalidateQueries({ queryKey: ["allowlist"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Could not remove rule."),
  });

  function onAddRule(e: FormEvent) {
    e.preventDefault();
    addAllowlist.mutate();
  }

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-3xl font-bold tracking-tight text-[#111318]">Safety Rules</h1>
          <p className="text-sm text-[#6B7182]">
            Approve, undo, and protect important routes so nothing critical ever gets blocked.
          </p>
        </div>
        <button
          onClick={() => reconcile.mutate()}
          className="px-4 py-2 rounded-full text-xs font-semibold btn-dark"
        >
          Sync with Kong
        </button>
      </div>

      {msg && (
        <div className="glass-panel rounded-2xl px-4 py-3 text-xs font-medium text-[#1A589E] border border-[#C6DFF9] bg-[#E7F2FE]/80">
          {msg}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        {STATUS_TABS.map((tab) => (
          <button
            key={tab.value || "ALL"}
            onClick={() => setStatusFilter(tab.value)}
            className={`px-4 py-1.5 rounded-full text-xs font-semibold transition ${
              statusFilter === tab.value ? "btn-dark" : "btn-glass"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      <div className="glass-panel rounded-[26px] overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="glass-table-head text-[11px] uppercase tracking-wider">
            <tr>
              <th className="px-5 py-3.5 font-semibold">Action</th>
              <th className="px-5 py-3.5 font-semibold">Status</th>
              <th className="px-5 py-3.5 font-semibold">Gateway Sync</th>
              <th className="px-5 py-3.5 font-semibold">Reason</th>
              <th className="px-5 py-3.5 font-semibold text-right">Controls</th>
            </tr>
          </thead>
          <tbody className="glass-divider text-xs">
            {policies?.items.length === 0 && (
              <tr>
                <td colSpan={5} className="px-5 py-8 text-[#7B8192] text-center">
                  No safety rules in this view yet.
                </td>
              </tr>
            )}
            {policies?.items.map((p) => (
              <tr key={p.id} className="hover:bg-white/45 transition">
                <td className="px-5 py-3.5 font-semibold text-[#111318]">{p.action}</td>
                <td className="px-5 py-3.5">
                  <PolicyStatusBadge value={p.status} />
                </td>
                <td className="px-5 py-3.5 text-[#6B7182]">{p.sync_state}</td>
                <td className="px-5 py-3.5 text-[#4A5060]">{p.reason}</td>
                <td className="px-5 py-3.5 text-right space-x-2">
                  {p.status === "PENDING_APPROVAL" && (
                    <button
                      onClick={() => approve.mutate(p.id)}
                      className="px-3 py-1.5 rounded-full btn-mint-soft text-xs font-semibold"
                    >
                      Approve
                    </button>
                  )}
                  {p.status === "ACTIVE" && (
                    <button
                      onClick={() => rollback.mutate(p.id)}
                      className="px-3 py-1.5 rounded-full btn-glass text-xs font-medium"
                    >
                      Undo
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="glass-panel rounded-[26px] p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-[#111318]">Protected Paths (Never Block)</h2>
          <p className="text-xs text-[#7B8192]">
            Any route matching these patterns is shielded from automatic blocking.
          </p>
        </div>
        <form onSubmit={onAddRule} className="flex flex-wrap gap-2">
          <input
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            placeholder="/api/health"
            className="rounded-full glass-input px-4 py-2 text-xs font-mono w-56"
          />
          <input
            value={allowReason}
            onChange={(e) => setAllowReason(e.target.value)}
            placeholder="Why should it stay protected?"
            className="rounded-full glass-input px-4 py-2 text-xs flex-1 min-w-48"
          />
          <button
            type="submit"
            className="px-4 py-2 rounded-full text-xs font-semibold btn-mint-soft"
          >
            Add path
          </button>
        </form>
        <div className="space-y-2 text-xs">
          {allowlist?.map((r) => (
            <div
              key={r.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#111318]/[0.06] bg-white/70 px-4 py-2.5"
            >
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono font-semibold text-[#146340]">{r.path_pattern}</span>
                <span className="text-[#6B7182]">{r.reason}</span>
              </div>
              <button
                onClick={() => deleteAllowlist.mutate(r.id)}
                className="px-3 py-1 rounded-full text-xs font-medium btn-danger-soft"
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
