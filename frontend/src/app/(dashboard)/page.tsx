"use client";

import { useQuery } from "@tanstack/react-query";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiFetch } from "@/lib/api-client";
import type { OverviewStats } from "@/types/api";

interface TimelinePoint {
  bucket_hour: string;
  request_count: number;
  unauth_2xx_count: number;
  blocked_count: number;
}

const CHART_COLORS: Record<string, string> = {
  DOCUMENTED: "#38bdf8",
  SHADOW: "#f59e0b",
  DEPRECATED: "#fb923c",
  ZOMBIE: "#f43f5e",
  ORPHAN: "#a78bfa",
  ALLOWLISTED: "#34d399",
};

export default function OverviewPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewStats>("/api/proxy/dashboard/overview"),
  });
  const { data: timeline } = useQuery({
    queryKey: ["overview-timeline"],
    queryFn: () => apiFetch<TimelinePoint[]>("/api/proxy/dashboard/timeline"),
  });

  if (isLoading) {
    return <div className="text-sm text-slate-400">Loading security posture...</div>;
  }
  if (error || !data) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
        Unable to load overview metrics. Ensure the inspection engine is reachable.
      </div>
    );
  }

  const chartData = Object.entries(data.by_classification)
    .filter(([k]) => k !== "PROBE_NOISE")
    .map(([name, count]) => ({ name, count }));

  const kpis = [
    { label: "Discovered APIs", value: data.total_endpoints, tone: "text-slate-100" },
    { label: "Shadow APIs", value: data.by_classification.SHADOW, tone: "text-amber-300" },
    { label: "Zombie APIs", value: data.by_classification.ZOMBIE, tone: "text-rose-300" },
    { label: "Critical Risk", value: data.critical_risk_count, tone: "text-rose-400" },
    { label: "Quarantined", value: data.quarantined_count, tone: "text-emerald-300" },
    { label: "Open Anomalies", value: data.open_anomalies_count, tone: "text-orange-300" },
    { label: "Blocked (24h)", value: data.blocked_hits_24h, tone: "text-sky-300" },
    { label: "Probes Filtered", value: data.probes_filtered_24h, tone: "text-slate-300" },
  ];

  const modeBadge =
    data.enforcement_mode === "DRY_RUN"
      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
      : data.enforcement_mode === "SEMI_AUTO"
        ? "bg-sky-500/15 text-sky-300 border-sky-500/30"
        : "bg-rose-500/15 text-rose-300 border-rose-500/30";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Security Posture Overview</h1>
          <p className="text-sm text-slate-400">
            Real-time discovery, classification, and Kong Gateway enforcement summary.
          </p>
        </div>
        <div className={`px-3 py-1.5 rounded-full text-xs font-bold border ${modeBadge}`}>
          MODE: {data.enforcement_mode}
        </div>
      </div>

      {(data.pending_approvals_count > 0 || data.kong_drift_count > 0) && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200 flex flex-wrap gap-4">
          {data.pending_approvals_count > 0 && (
            <span>{data.pending_approvals_count} policy approval(s) waiting in Policies.</span>
          )}
          {data.kong_drift_count > 0 && (
            <span className="text-rose-300 font-semibold">
              {data.kong_drift_count} Kong policy drift alert(s) detected!
            </span>
          )}
        </div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {kpis.map((card) => (
          <div
            key={card.label}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1"
          >
            <div className="text-xs text-slate-400">{card.label}</div>
            <div className={`text-2xl font-bold tabular-nums ${card.tone}`}>{card.value}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Inventory by Classification</h2>
          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "8px",
                    color: "#e2e8f0",
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {chartData.map((entry) => (
                    <Cell key={entry.name} fill={CHART_COLORS[entry.name] ?? "#64748b"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">24h Traffic vs Blocked (UTC)</h2>
          <div className="h-72 w-full">
            {timeline && timeline.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline}>
                  <XAxis dataKey="bucket_hour" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "8px",
                      color: "#e2e8f0",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="request_count"
                    name="Requests"
                    stroke="#38bdf8"
                    fill="#38bdf8"
                    fillOpacity={0.2}
                  />
                  <Area
                    type="monotone"
                    dataKey="unauth_2xx_count"
                    name="Unauth 2xx"
                    stroke="#f59e0b"
                    fill="#f59e0b"
                    fillOpacity={0.2}
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked_count"
                    name="Blocked"
                    stroke="#f43f5e"
                    fill="#f43f5e"
                    fillOpacity={0.25}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-400">
                Hourly traffic rollups will appear once gateway telemetry arrives.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
