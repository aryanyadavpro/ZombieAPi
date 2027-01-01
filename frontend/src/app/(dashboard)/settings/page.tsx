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
      setMsg("Settings saved and logged.");
      setRiskThreshold("");
      setMaxPerHour("");
      setMaxTrafficPct("");
      void queryClient.invalidateQueries({ queryKey: ["settings"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Could not save (Admin required)."),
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
      setMsg("Team member added.");
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      void queryClient.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Could not add user."),
  });

  const toggleActive = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) =>
      apiFetch(`/api/proxy/users/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active }),
      }),
    onSuccess: () => {
      setMsg("Account status updated.");
      void queryClient.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Update failed."),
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
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="space-y-1">
        <h1 className="text-3xl font-bold tracking-tight text-[#111318]">Settings</h1>
        <p className="text-sm text-[#6B7182]">
          Control protection mode, safety limits, system health, and team access.
        </p>
      </div>

      {msg && (
        <div className="glass-panel rounded-2xl px-4 py-3 text-xs font-medium text-[#1A589E] border border-[#C6DFF9] bg-[#E7F2FE]/80">
          {msg}
        </div>
      )}

      {health && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <div className="glass-card rounded-[24px] p-5">
            <div className="text-[#7B8192]">Database</div>
            <div className="text-lg font-bold text-[#146340] uppercase mt-1">{health.database}</div>
          </div>
          <div className="glass-card rounded-[24px] p-5">
            <div className="text-[#7B8192]">Kong Gateway</div>
            <div
              className={`text-lg font-bold uppercase mt-1 ${
                health.kong_admin === "ok" ? "text-[#146340]" : "text-[#A92139]"
              }`}
            >
              {health.kong_admin}
            </div>
          </div>
          <div className="glass-card rounded-[24px] p-5">
            <div className="text-[#7B8192]">Queued Tasks</div>
            <div className="text-lg font-bold tabular-nums text-[#111318] mt-1">
              {health.pending_jobs}
            </div>
          </div>
        </div>
      )}

      <form onSubmit={onSaveSettings} className="glass-panel rounded-[26px] p-6 space-y-4">
        <h2 className="text-sm font-semibold text-[#111318]">Protection Mode &amp; Limits</h2>
        <select
          value={mode ?? settings?.enforcement_mode ?? "DRY_RUN"}
          onChange={(e) => setMode(e.target.value as EnforcementMode)}
          className="rounded-full glass-input px-4 py-2.5 text-sm max-w-full"
        >
          <option value="DRY_RUN">Preview only (DRY_RUN — safest, nothing blocked)</option>
          <option value="SEMI_AUTO">Ask me first (SEMI_AUTO — recommended in production)</option>
          <option value="AUTO_ENFORCE">Automatic (AUTO_ENFORCE — guarded by limits)</option>
        </select>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <label className="space-y-1.5">
            <span className="text-[#6B7182] pl-1">
              Minimum risk score ({settings?.auto_quarantine_risk_threshold ?? 85})
            </span>
            <input
              type="number"
              min={50}
              max={100}
              placeholder="50–100"
              value={riskThreshold}
              onChange={(e) => setRiskThreshold(e.target.value)}
              className="w-full rounded-2xl glass-input px-4 py-2.5"
            />
          </label>
          <label className="space-y-1.5">
            <span className="text-[#6B7182] pl-1">
              Max auto-blocks/hour ({settings?.auto_quarantine_max_per_hour ?? 5})
            </span>
            <input
              type="number"
              min={1}
              max={100}
              placeholder="1–100"
              value={maxPerHour}
              onChange={(e) => setMaxPerHour(e.target.value)}
              className="w-full rounded-2xl glass-input px-4 py-2.5"
            />
          </label>
          <label className="space-y-1.5">
            <span className="text-[#6B7182] pl-1">
              Max traffic share % ({settings?.auto_quarantine_max_traffic_pct ?? 20}%)
            </span>
            <input
              type="number"
              min={1}
              max={100}
              placeholder="1–100"
              value={maxTrafficPct}
              onChange={(e) => setMaxTrafficPct(e.target.value)}
              className="w-full rounded-2xl glass-input px-4 py-2.5"
            />
          </label>
        </div>
        <button type="submit" className="px-5 py-2.5 rounded-full text-xs font-semibold btn-dark">
          Save settings
        </button>
      </form>

      {users && (
        <div className="glass-panel rounded-[26px] p-6 space-y-4">
          <h2 className="text-sm font-semibold text-[#111318]">Team Members</h2>
          <form
            onSubmit={onCreateUser}
            className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 text-xs"
          >
            <input
              type="email"
              required
              placeholder="Email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              className="rounded-2xl glass-input px-3.5 py-2.5"
            />
            <input
              required
              placeholder="Full name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              className="rounded-2xl glass-input px-3.5 py-2.5"
            />
            <input
              type="password"
              required
              minLength={12}
              placeholder="Password (12+ chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="rounded-2xl glass-input px-3.5 py-2.5"
            />
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as UserRole)}
              className="rounded-2xl glass-input px-3.5 py-2.5"
            >
              <option value="VIEWER">Viewer</option>
              <option value="DEVELOPER">Developer</option>
              <option value="SECURITY_ANALYST">Analyst</option>
              <option value="ADMIN">Admin</option>
            </select>
            <button
              type="submit"
              className="rounded-full btn-mint-soft font-semibold py-2.5"
            >
              Add member
            </button>
          </form>

          <div className="space-y-2 text-xs">
            {users.map((u) => (
              <div
                key={u.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#111318]/[0.06] bg-white/70 px-4 py-2.5"
              >
                <div>
                  <span className="font-semibold text-[#111318]">{u.full_name}</span>
                  <span className="text-[#7B8192] ml-2">{u.email}</span>
                  {!u.is_active && (
                    <span className="ml-2 text-[#A92139] font-semibold">(Disabled)</span>
                  )}
                </div>
                <div className="flex items-center gap-3">
                  <span className="px-2.5 py-0.5 rounded-full bg-white/90 border border-[#111318]/[0.08] font-medium text-[#4A5060]">
                    {u.role}
                  </span>
                  <button
                    onClick={() => toggleActive.mutate({ id: u.id, is_active: !u.is_active })}
                    className="px-3 py-1 rounded-full btn-glass font-medium"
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
