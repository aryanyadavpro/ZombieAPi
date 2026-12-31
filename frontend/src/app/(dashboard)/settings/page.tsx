"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { ApiError, apiFetch } from "@/lib/api-client";
import type { EnforcementMode, UserPublic, UserRole } from "@/types/api";

interface PlatformSettings {
  enforcement_mode: EnforcementMode;
  auto_quarantine_risk_threshold: number;
  auto_quarantine_max_per_hour: number;
  auto_quarantine_max_traffic_pct: number;
  auto_quarantine_min_hits: number;
  orphan_stale_days: number;
  telemetry_retention_days: number;
}

interface SystemHealth {
  database: string;
  kong_admin: string;
  pending_jobs: number;
}

export default function SettingsPage() {
  const queryClient = useQueryClient();
  const [msg, setMsg] = useState<string | null>(null);
  const [mode, setMode] = useState<EnforcementMode | null>(null);
  const [riskThreshold, setRiskThreshold] = useState<string>("");
  const [maxPerHour, setMaxPerHour] = useState<string>("");
  const [maxTrafficPct, setMaxTrafficPct] = useState<string>("");

  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<UserRole>("VIEWER");

  const { data: settings } = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<PlatformSettings>("/api/proxy/settings"),
  });
  const { data: users } = useQuery({
    queryKey: ["users"],
    queryFn: () => apiFetch<UserPublic[]>("/api/proxy/users"),
    retry: false,
  });
  const { data: health } = useQuery({
    queryKey: ["system-health"],
    queryFn: () => apiFetch<SystemHealth>("/api/proxy/system/health"),
    retry: false,
  });

  const saveSettings = useMutation({
    mutationFn: () => {
      const payload: Record<string, unknown> = {
        enforcement_mode: mode ?? settings?.enforcement_mode,
      };
      if (riskThreshold.trim()) payload.auto_quarantine_risk_threshold = Number(riskThreshold);
      if (maxPerHour.trim()) payload.auto_quarantine_max_per_hour = Number(maxPerHour);
      if (maxTrafficPct.trim()) payload.auto_quarantine_max_traffic_pct = Number(maxTrafficPct);
      return apiFetch("/api/proxy/settings", {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
    },
    onSuccess: () => {
      setMsg("Settings updated and recorded in audit log.");
      setRiskThreshold("");
      setMaxPerHour("");
      setMaxTrafficPct("");
      void queryClient.invalidateQueries({ queryKey: ["settings"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Update failed (ADMIN required)"),
  });

  const createUser = useMutation({
    mutationFn: () =>
      apiFetch<UserPublic>("/api/proxy/users", {
        method: "POST",
        body: JSON.stringify({
          email: newEmail,
          full_name: newName,
          password: newPassword,
          role: newRole,
        }),
      }),
    onSuccess: () => {
      setMsg("User account created and audited.");
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      void queryClient.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Failed to create user"),
  });

  const toggleActive = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) =>
      apiFetch(`/api/proxy/users/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active }),
      }),
    onSuccess: () => {
      setMsg("User status updated.");
      void queryClient.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Update failed"),
  });

  function onSaveSettings(e: FormEvent) {
    e.preventDefault();
    saveSettings.mutate();
  }
  function onCreateUser(e: FormEvent) {
    e.preventDefault();
    createUser.mutate();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Platform Settings &amp; RBAC</h1>
        <p className="text-sm text-slate-400">
          Global enforcement mode, circuit breaker defaults, control-plane health, and users.
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-4 py-2 text-xs text-indigo-200">
          {msg}
        </div>
      )}

      {health && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-slate-400">PostgreSQL</div>
            <div className="text-base font-bold text-emerald-300 uppercase">{health.database}</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-slate-400">Kong Admin API (internal)</div>
            <div
              className={`text-base font-bold uppercase ${
                health.kong_admin === "ok" ? "text-emerald-300" : "text-rose-300"
              }`}
            >
              {health.kong_admin}
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-slate-400">Pending Worker Jobs</div>
            <div className="text-base font-bold tabular-nums">{health.pending_jobs}</div>
          </div>
        </div>
      )}

      <form
        onSubmit={onSaveSettings}
        className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4"
      >
        <h2 className="text-sm font-semibold">Enforcement Mode &amp; Circuit Breakers</h2>
        <select
          value={mode ?? settings?.enforcement_mode ?? "DRY_RUN"}
          onChange={(e) => setMode(e.target.value as EnforcementMode)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
        >
          <option value="DRY_RUN">DRY_RUN (Fail-safe default — zero Kong writes)</option>
          <option value="SEMI_AUTO">SEMI_AUTO (Recommended prod — human approves quarantine)</option>
          <option value="AUTO_ENFORCE">AUTO_ENFORCE (Guardrailed auto-quarantine)</option>
        </select>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-slate-400">
              Risk Threshold (current: {settings?.auto_quarantine_risk_threshold ?? 85})
            </span>
            <input
              type="number"
              min={50}
              max={100}
              placeholder="50-100"
              value={riskThreshold}
              onChange={(e) => setRiskThreshold(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            />
          </label>
          <label className="space-y-1">
            <span className="text-slate-400">
              Max Auto / Hour (current: {settings?.auto_quarantine_max_per_hour ?? 5})
            </span>
            <input
              type="number"
              min={1}
              max={100}
              placeholder="1-100"
              value={maxPerHour}
              onChange={(e) => setMaxPerHour(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            />
          </label>
          <label className="space-y-1">
            <span className="text-slate-400">
              Max Traffic % (current: {settings?.auto_quarantine_max_traffic_pct ?? 20}%)
            </span>
            <input
              type="number"
              min={1}
              max={100}
              placeholder="1-100"
              value={maxTrafficPct}
              onChange={(e) => setMaxTrafficPct(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            />
          </label>
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500"
        >
          Save Settings
        </button>
      </form>

      {users && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <h2 className="text-sm font-semibold">Users &amp; Roles</h2>
          <form onSubmit={onCreateUser} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2 text-xs">
            <input
              type="email"
              required
              placeholder="Email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            />
            <input
              required
              placeholder="Full name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            />
            <input
              type="password"
              required
              minLength={12}
              placeholder="Password (12+ chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            />
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as UserRole)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
            >
              <option value="VIEWER">VIEWER</option>
              <option value="DEVELOPER">DEVELOPER</option>
              <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
              <option value="ADMIN">ADMIN</option>
            </select>
            <button
              type="submit"
              className="rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-200 font-semibold py-2"
            >
              Add User
            </button>
          </form>

          <div className="space-y-2 text-xs">
            {users.map((u) => (
              <div
                key={u.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2"
              >
                <div>
                  <span className="font-semibold">{u.full_name}</span>
                  <span className="text-slate-400 ml-2">{u.email}</span>
                  {!u.is_active && (
                    <span className="ml-2 text-rose-400 font-semibold">(DISABLED)</span>
                  )}
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-indigo-300">{u.role}</span>
                  <button
                    onClick={() => toggleActive.mutate({ id: u.id, is_active: !u.is_active })}
                    className="px-2 py-1 rounded border border-slate-700 bg-slate-900 hover:border-slate-500"
                  >
                    {u.is_active ? "Disable" : "Enable"}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
