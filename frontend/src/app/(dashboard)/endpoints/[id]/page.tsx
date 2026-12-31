"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  ClassificationBadge,
  EnforcementBadge,
  PolicyStatusBadge,
  SeverityBadge,
} from "@/components/badges";
import { ApiError, apiFetch } from "@/lib/api-client";
import type { ApiClassification, EndpointDetailPayload, PolicyAction } from "@/types/api";

export default function EndpointDetailPage() {
  const { id } = useParams<{ id: string }>();
  const queryClient = useQueryClient();
  const [reason, setReason] = useState("Verified risk via drift inspector");
  const [ownerTeam, setOwnerTeam] = useState("");
  const [notes, setNotes] = useState("");
  const [overrideClass, setOverrideClass] = useState<string>("");
  const [feedback, setFeedback] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ["endpoint", id],
    queryFn: () => apiFetch<EndpointDetailPayload>(`/api/proxy/endpoints/${id}`),
  });

  const policyMutation = useMutation({
    mutationFn: (action: PolicyAction) =>
      apiFetch("/api/proxy/policies", {
        method: "POST",
        body: JSON.stringify({
          endpoint_id: id,
          action,
          reason,
          ttl_hours: 24,
        }),
      }),
    onSuccess: () => {
      setFeedback("Policy submitted successfully.");
      void queryClient.invalidateQueries({ queryKey: ["endpoint", id] });
      void queryClient.invalidateQueries({ queryKey: ["policies"] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? err.message : "Action failed.");
    },
  });

  const allowlistMutation = useMutation({
    mutationFn: (version: number) =>
      apiFetch(`/api/proxy/endpoints/${id}/allowlist`, {
        method: "POST",
        body: JSON.stringify({ reason, version }),
      }),
    onSuccess: () => {
      setFeedback("Endpoint added to protected allowlist.");
      void queryClient.invalidateQueries({ queryKey: ["endpoint", id] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? err.message : "Allowlist failed.");
    },
  });

  const updateMetaMutation = useMutation({
    mutationFn: (version: number) => {
      const payload: Record<string, unknown> = { version };
      if (ownerTeam.trim()) payload.owner_team = ownerTeam.trim();
      if (notes.trim()) payload.notes = notes.trim();
      if (overrideClass) payload.classification_override = overrideClass as ApiClassification;
      return apiFetch(`/api/proxy/endpoints/${id}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
    },
    onSuccess: () => {
      setFeedback("Endpoint metadata updated (optimistic lock passed).");
      setOwnerTeam("");
      setNotes("");
      setOverrideClass("");
      void queryClient.invalidateQueries({ queryKey: ["endpoint", id] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? err.message : "Update failed.");
    },
  });

  if (isLoading || !data) {
    return <div className="text-sm text-slate-400">Loading endpoint details...</div>;
  }

  const ep = data.endpoint;
  const spec = data.spec_contract;
  const breakdown = ep.risk_breakdown;
  const statusEntries = Object.entries(ep.observed_status_codes ?? {});

  function onUpdateMeta(e: FormEvent) {
    e.preventDefault();
    updateMetaMutation.mutate(ep.version);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <Link href="/endpoints" className="text-xs text-indigo-300 hover:underline">
            ← Back to API Inventory
          </Link>
          <h1 className="font-mono text-xl font-bold break-all">
            {ep.method} {ep.path_template}
          </h1>
          <div className="flex flex-wrap gap-2">
            <ClassificationBadge value={ep.classification} />
            <SeverityBadge value={ep.severity} />
            <EnforcementBadge value={ep.enforcement_state} />
            <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 border border-slate-700 font-bold tabular-nums">
              Risk {ep.risk_score}/100
            </span>
            <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 border border-slate-700 text-slate-300">
              v{ep.version}
            </span>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <h2 className="text-sm font-semibold">Risk Score Breakdown</h2>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>Lifecycle: +{breakdown.lifecycle ?? 0}</div>
            <div>Auth Exposure: +{breakdown.auth_exposure ?? 0}</div>
            <div>Sensitive Surface: +{breakdown.sensitive_surface ?? 0}</div>
            <div>Contract Drift: +{breakdown.contract_drift ?? 0}</div>
            <div>Traffic / Anomalies: +{breakdown.traffic_anomalies ?? 0}</div>
          </div>
          <ul className="space-y-1 text-xs text-slate-300 pt-2 border-t border-slate-800">
            {(breakdown.reasons ?? []).map((r) => (
              <li key={r}>• {r}</li>
            ))}
          </ul>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <h2 className="text-sm font-semibold">Spec Contract vs Observed Traffic</h2>
          <div className="text-xs space-y-2">
            <div>
              <span className="text-slate-400">OpenAPI match:</span>{" "}
              {spec
                ? spec.is_deprecated
                  ? "Matched (DEPRECATED)"
                  : "Matched (Active)"
                : "NONE (Shadow)"}
            </div>
            <div>
              <span className="text-slate-400">Allowed query keys:</span>{" "}
              {spec?.allowed_query_params.join(", ") || "—"}
            </div>
            <div>
              <span className="text-slate-400">Observed query keys:</span>{" "}
              {ep.observed_query_keys.join(", ") || "—"}
            </div>
            <div>
              <span className="text-slate-400">Total / Auth / Unauth 2xx:</span>{" "}
              <span className="tabular-nums font-semibold">
                {ep.total_requests} / {ep.auth_seen_count} / {ep.unauth_2xx_count}
              </span>
            </div>
            <div>
              <span className="text-slate-400">4xx / 5xx Errors:</span>{" "}
              <span className="tabular-nums">
                {ep.error_4xx_count} / {ep.error_5xx_count}
              </span>
            </div>
            {statusEntries.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {statusEntries.map(([code, cnt]) => (
                  <span
                    key={code}
                    className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 font-mono"
                  >
                    {code}: {cnt}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <h2 className="text-sm font-semibold">Safe Enforcement Actions</h2>
        <input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Required audit reason..."
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
        />
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => policyMutation.mutate("DEPRECATION_HEADERS")}
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-amber-600/20 border border-amber-500/40 text-amber-200 hover:bg-amber-600/30"
          >
            Add Deprecation Headers
          </button>
          <button
            onClick={() => policyMutation.mutate("RATE_LIMIT")}
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-orange-600/20 border border-orange-500/40 text-orange-200 hover:bg-orange-600/30"
          >
            Rate Limit (5/min)
          </button>
          <button
            onClick={() => policyMutation.mutate("QUARANTINE")}
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-rose-600/20 border border-rose-500/40 text-rose-200 hover:bg-rose-600/30"
          >
            Quarantine Endpoint
          </button>
          <button
            onClick={() => allowlistMutation.mutate(ep.version)}
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-emerald-600/20 border border-emerald-500/40 text-emerald-200 hover:bg-emerald-600/30"
          >
            Allowlist (Protect)
          </button>
        </div>
        {feedback && <p className="text-xs text-indigo-300">{feedback}</p>}
      </div>

      <form
        onSubmit={onUpdateMeta}
        className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
      >
        <h2 className="text-sm font-semibold">Metadata &amp; Classification Override</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <input
            value={ownerTeam}
            onChange={(e) => setOwnerTeam(e.target.value)}
            placeholder={`Owner team (current: ${ep.owner_team ?? "unassigned"})`}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
          />
          <select
            value={overrideClass}
            onChange={(e) => setOverrideClass(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
          >
            <option value="">Keep classification ({ep.classification})</option>
            <option value="DOCUMENTED">DOCUMENTED</option>
            <option value="SHADOW">SHADOW</option>
            <option value="DEPRECATED">DEPRECATED</option>
            <option value="ZOMBIE">ZOMBIE</option>
            <option value="ORPHAN">ORPHAN</option>
          </select>
        </div>
        <textarea
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          placeholder={ep.notes || "Add investigation notes..."}
          rows={2}
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs"
        />
        <button
          type="submit"
          className="px-3 py-2 rounded-lg text-xs font-semibold bg-indigo-600/25 border border-indigo-500/40 text-indigo-200 hover:bg-indigo-600/35"
        >
          Save Metadata (Optimistic Lock v{ep.version})
        </button>
      </form>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <h2 className="text-sm font-semibold">Policy History</h2>
        {data.policy_history.length === 0 ? (
          <p className="text-xs text-slate-400">No policies recorded for this endpoint.</p>
        ) : (
          <div className="space-y-2">
            {data.policy_history.map((p) => (
              <div
                key={p.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-2">
                  <span className="font-semibold">{p.action}</span>
                  <PolicyStatusBadge value={p.status} />
                  <span className="text-slate-400">{p.reason}</span>
                </div>
                <span className="text-slate-500">{p.sync_state}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
