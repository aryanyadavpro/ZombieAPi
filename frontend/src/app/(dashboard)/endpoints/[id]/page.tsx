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
  const [reason, setReason] = useState("Reviewed route details");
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
      setFeedback("Safety rule submitted.");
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
      setFeedback("Marked as protected so it won't be blocked.");
      void queryClient.invalidateQueries({ queryKey: ["endpoint", id] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? err.message : "Could not protect route.");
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
      setFeedback("Details saved.");
      setOwnerTeam("");
      setNotes("");
      setOverrideClass("");
      void queryClient.invalidateQueries({ queryKey: ["endpoint", id] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? err.message : "Save failed.");
    },
  });

  if (isLoading || !data) {
    return (
      <div className="py-12 text-center text-sm text-[#6B7182]">Loading route details...</div>
    );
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
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="space-y-2.5">
        <Link
          href="/endpoints"
          className="inline-flex text-xs font-medium text-[#5F6575] hover:text-[#111318]"
        >
          ← Back to API Routes
        </Link>
        <h1 className="font-mono text-2xl font-bold break-all text-[#111318]">
          {ep.method} {ep.path_template}
        </h1>
        <div className="flex flex-wrap items-center gap-2">
          <ClassificationBadge value={ep.classification} />
          <SeverityBadge value={ep.severity} />
          <EnforcementBadge value={ep.enforcement_state} />
          <span className="text-xs px-3 py-0.5 rounded-full bg-white/80 border border-[#111318]/[0.08] font-bold tabular-nums text-[#111318]">
            Score {ep.risk_score}/100
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="glass-panel rounded-[26px] p-6 space-y-4">
          <h2 className="text-sm font-semibold text-[#111318]">Why this score?</h2>
          <div className="grid grid-cols-2 gap-2 text-xs text-[#4A5060]">
            <div className="rounded-xl bg-white/65 border border-[#111318]/[0.05] px-3 py-2">
              Status: <strong className="text-[#111318]">+{breakdown.lifecycle ?? 0}</strong>
            </div>
            <div className="rounded-xl bg-white/65 border border-[#111318]/[0.05] px-3 py-2">
              Login exposure:{" "}
              <strong className="text-[#111318]">+{breakdown.auth_exposure ?? 0}</strong>
            </div>
            <div className="rounded-xl bg-white/65 border border-[#111318]/[0.05] px-3 py-2">
              Sensitive path:{" "}
              <strong className="text-[#111318]">+{breakdown.sensitive_surface ?? 0}</strong>
            </div>
            <div className="rounded-xl bg-white/65 border border-[#111318]/[0.05] px-3 py-2">
              Drift / Alerts:{" "}
              <strong className="text-[#111318]">
                +{(breakdown.contract_drift ?? 0) + (breakdown.traffic_anomalies ?? 0)}
              </strong>
            </div>
          </div>
          <ul className="space-y-1.5 text-xs text-[#5F6575] pt-3 border-t border-[#111318]/[0.06]">
            {(breakdown.reasons ?? []).map((r) => (
              <li key={r}>• {r}</li>
            ))}
          </ul>
        </div>

        <div className="glass-panel rounded-[26px] p-6 space-y-3">
          <h2 className="text-sm font-semibold text-[#111318]">Traffic &amp; Spec Summary</h2>
          <div className="text-xs space-y-2 text-[#4A5060]">
            <div>
              <span className="text-[#8B91A1]">Listed in API spec:</span>{" "}
              <strong className="text-[#111318]">
                {spec ? (spec.is_deprecated ? "Yes (Marked retiring)" : "Yes (Active)") : "No"}
              </strong>
            </div>
            <div>
              <span className="text-[#8B91A1]">Query keys allowed:</span>{" "}
              {spec?.allowed_query_params.join(", ") || "—"}
            </div>
            <div>
              <span className="text-[#8B91A1]">Query keys seen:</span>{" "}
              {ep.observed_query_keys.join(", ") || "—"}
            </div>
            <div>
              <span className="text-[#8B91A1]">Visits (total / logged-in / open 2xx):</span>{" "}
              <strong className="tabular-nums text-[#111318]">
                {ep.total_requests} / {ep.auth_seen_count} / {ep.unauth_2xx_count}
              </strong>
            </div>
            <div>
              <span className="text-[#8B91A1]">Errors (4xx / 5xx):</span>{" "}
              <span className="tabular-nums">
                {ep.error_4xx_count} / {ep.error_5xx_count}
              </span>
            </div>
            {statusEntries.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-2">
                {statusEntries.map(([code, cnt]) => (
                  <span
                    key={code}
                    className="px-2.5 py-1 rounded-full bg-white/80 border border-[#111318]/[0.08] font-mono text-[11px]"
                  >
                    HTTP {code}: {cnt}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="glass-panel rounded-[26px] p-6 space-y-4">
        <h2 className="text-sm font-semibold text-[#111318]">Quick Actions</h2>
        <input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Short note explaining why (saved to Activity Log)..."
          className="w-full rounded-2xl glass-input px-4 py-2.5 text-xs"
        />
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => allowlistMutation.mutate(ep.version)}
            className="px-4 py-2 rounded-full text-xs font-semibold btn-mint-soft"
          >
            Mark as Protected
          </button>
          <button
            onClick={() => policyMutation.mutate("DEPRECATION_HEADERS")}
            className="px-4 py-2 rounded-full text-xs font-semibold btn-amber-soft"
          >
            Add Warning Header
          </button>
          <button
            onClick={() => policyMutation.mutate("RATE_LIMIT")}
            className="px-4 py-2 rounded-full text-xs font-semibold btn-glass"
          >
            Slow Down (5/min)
          </button>
          <button
            onClick={() => policyMutation.mutate("QUARANTINE")}
            className="px-4 py-2 rounded-full text-xs font-semibold btn-danger-soft"
          >
            Block Route
          </button>
        </div>
        {feedback && <p className="text-xs font-medium text-[#1A589E]">{feedback}</p>}
      </div>

      <form onSubmit={onUpdateMeta} className="glass-panel rounded-[26px] p-6 space-y-4">
        <h2 className="text-sm font-semibold text-[#111318]">Edit Notes or Status</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <input
            value={ownerTeam}
            onChange={(e) => setOwnerTeam(e.target.value)}
            placeholder={`Team owner (current: ${ep.owner_team ?? "unassigned"})`}
            className="rounded-2xl glass-input px-4 py-2.5"
          />
          <select
            value={overrideClass}
            onChange={(e) => setOverrideClass(e.target.value)}
            className="rounded-2xl glass-input px-4 py-2.5"
          >
            <option value="">Keep current status</option>
            <option value="DOCUMENTED">Verified (Documented)</option>
            <option value="SHADOW">Undocumented (Shadow)</option>
            <option value="DEPRECATED">Retiring (Deprecated)</option>
            <option value="ZOMBIE">Old &amp; Active (Zombie)</option>
            <option value="ORPHAN">Unused (Orphan)</option>
          </select>
        </div>
        <textarea
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          placeholder={ep.notes || "Write a short note for your team..."}
          rows={2}
          className="w-full rounded-2xl glass-input px-4 py-2.5 text-xs"
        />
        <button
          type="submit"
          className="px-5 py-2 rounded-full text-xs font-semibold btn-dark"
        >
          Save changes
        </button>
      </form>

      <div className="glass-panel rounded-[26px] p-6 space-y-3">
        <h2 className="text-sm font-semibold text-[#111318]">Rule History</h2>
        {data.policy_history.length === 0 ? (
          <p className="text-xs text-[#8B91A1]">No safety rules applied to this route yet.</p>
        ) : (
          <div className="space-y-2">
            {data.policy_history.map((p) => (
              <div
                key={p.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#111318]/[0.06] bg-white/70 px-4 py-2.5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[#111318]">{p.action}</span>
                  <PolicyStatusBadge value={p.status} />
                  <span className="text-[#6B7182]">{p.reason}</span>
                </div>
                <span className="text-[#8B91A1]">{p.sync_state}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
