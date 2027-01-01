"use client";

import { useQuery } from "@tanstack/react-query";
import {
  ArrowRight,
  BellRing,
  FileCode2,
  Globe,
  History,
  Plus,
  Search,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
} from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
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
import type { OverviewStats, UserPublic } from "@/types/api";

interface TimelinePoint {
  bucket_hour: string;
  request_count: number;
  unauth_2xx_count: number;
  blocked_count: number;
}

const CHART_COLORS: Record<string, string> = {
  Verified: "#7AB8F5",
  Undocumented: "#F5C469",
  Retiring: "#F4A27B",
  "Old & Active": "#F08599",
  Unused: "#B5A4F5",
  Protected: "#6ED0A5",
};

const FRIENDLY_NAMES: Record<string, string> = {
  DOCUMENTED: "Verified",
  SHADOW: "Undocumented",
  DEPRECATED: "Retiring",
  ZOMBIE: "Old & Active",
  ORPHAN: "Unused",
  ALLOWLISTED: "Protected",
};

export default function OverviewPage() {
  const router = useRouter();
  const [quickInput, setQuickInput] = useState("");
  const [greeting, setGreeting] = useState("Welcome back");

  useEffect(() => {
    const hour = new Date().getHours();
    if (hour < 12) setGreeting("Good morning");
    else if (hour < 17) setGreeting("Good afternoon");
    else setGreeting("Good evening");
  }, []);

  const { data: user } = useQuery({
    queryKey: ["me"],
    queryFn: () => apiFetch<UserPublic>("/api/auth/me"),
  });
  const { data, isLoading, error } = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewStats>("/api/proxy/dashboard/overview"),
  });
  const { data: timeline } = useQuery({
    queryKey: ["overview-timeline"],
    queryFn: () => apiFetch<TimelinePoint[]>("/api/proxy/dashboard/timeline"),
  });

  function onQuickSubmit(e: FormEvent) {
    e.preventDefault();
    const val = quickInput.trim();
    if (!val) {
      router.push("/services");
      return;
    }
    if (/^https?:\/\//i.test(val)) {
      router.push("/services");
      return;
    }
    router.push(`/endpoints?q=${encodeURIComponent(val)}`);
  }

  const firstName = user?.full_name?.trim().split(/\s+/)[0] || "Admin";

  if (isLoading) {
    return (
      <div className="max-w-5xl mx-auto py-16 text-center text-sm text-[#6B7182]">
        Loading your workspace...
      </div>
    );
  }
  if (error || !data) {
    return (
      <div className="max-w-2xl mx-auto mt-10 glass-panel rounded-3xl p-6 text-sm text-[#A92139] border border-[#F5C6CF]">
        Unable to load workspace status right now. Make sure the inspection engine is running.
      </div>
    );
  }

  const modeSummary =
    data.enforcement_mode === "DRY_RUN"
      ? "Preview mode (DRY_RUN) — watching safely, nothing is blocked"
      : data.enforcement_mode === "SEMI_AUTO"
        ? "Approval mode (SEMI_AUTO) — you approve before blocking"
        : "Auto-protect mode — guardrails & allowlist are active";

  const chartData = Object.entries(data.by_classification)
    .filter(([k]) => k !== "PROBE_NOISE")
    .map(([key, count]) => ({ name: FRIENDLY_NAMES[key] ?? key, count }));

  const quickCards = [
    {
      href: "/endpoints",
      title: "API Routes",
      subtitle: "All active paths discovered across your sites",
      value: data.total_endpoints,
      unit: "found",
      icon: Globe,
      chipBg: "bg-[#E7F2FE] text-[#1A589E]",
    },
    {
      href: "/endpoints?classification=SHADOW",
      title: "Undocumented",
      subtitle: "Routes not listed in an API spec yet",
      value: data.by_classification.SHADOW,
      unit: "to check",
      icon: TriangleAlert,
      chipBg: "bg-[#FFF5DE] text-[#8F5C06]",
    },
    {
      href: "/endpoints?classification=ZOMBIE",
      title: "Old & Active",
      subtitle: "Retired routes still receiving real traffic",
      value: data.by_classification.ZOMBIE,
      unit: "retired",
      icon: History,
      chipBg: "bg-[#FDECEF] text-[#A92139]",
    },
    {
      href: "/anomalies",
      title: "Open Alerts",
      subtitle: "Unusual activity worth a quick look",
      value: data.open_anomalies_count,
      unit: "open",
      icon: BellRing,
      chipBg: "bg-[#F1EDFE] text-[#5B3CA6]",
    },
  ];

  return (
    <div className="max-w-5xl mx-auto space-y-8 py-4 sm:py-6">
      {/* Calm Centered Hero */}
      <section className="text-center space-y-3 pt-2">
        <h1 className="text-4xl sm:text-[46px] leading-[1.1] tracking-tight">
          <span className="font-normal text-[#808696]">{greeting}, </span>
          <span className="font-bold text-[#111318]">{firstName}</span>
        </h1>
        <p className="text-sm text-[#6B7182] max-w-lg mx-auto leading-relaxed">
          Keep every website and API easy to see, understand, and protect — all in one calm
          workspace without noisy jargon.
        </p>
      </section>

      {/* Attention banner (only when something truly needs action) */}
      {(data.pending_approvals_count > 0 || data.kong_drift_count > 0) && (
        <Link
          href="/policies"
          className="max-w-2xl mx-auto flex flex-wrap items-center justify-center gap-3 rounded-full bg-[#FFF5DE]/90 border border-[#F4DDA3] px-5 py-2.5 text-xs font-medium text-[#8F5C06] shadow-sm hover:bg-[#FFF5DE] transition"
        >
          {data.pending_approvals_count > 0 && (
            <span>{data.pending_approvals_count} safety rule(s) waiting for your approval</span>
          )}
          {data.kong_drift_count > 0 && (
            <span className="text-[#A92139] font-semibold">
              {data.kong_drift_count} gateway rule mismatch(es) detected
            </span>
          )}
          <span className="underline">Review →</span>
        </Link>
      )}

      {/* Central Floating Glass Command Card */}
      <form
        onSubmit={onQuickSubmit}
        className="max-w-2xl mx-auto glass-panel-strong rounded-[26px] p-3 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 px-3 pt-1 text-xs text-[#5F6575]">
          <span className="inline-flex items-center gap-1.5 font-medium text-[#3D4250]">
            <Sparkles className="h-3.5 w-3.5 text-[#5B5CE6]" />
            {modeSummary}
          </span>
          <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#6B7182]">
            <ShieldCheck className="h-3.5 w-3.5 text-[#199962]" />
            Kong Gateway connected
          </span>
        </div>

        <div className="rounded-2xl bg-white/80 border border-[#111318]/[0.06] px-4 py-4 space-y-4">
          <div className="flex items-center gap-3">
            <Search className="h-4 w-4 text-[#8B91A1] shrink-0" />
            <input
              type="text"
              value={quickInput}
              onChange={(e) => setQuickInput(e.target.value)}
              placeholder='Search a route like "/api/health" or press Enter to connect a website'
              className="w-full bg-transparent text-sm text-[#111318] placeholder:text-[#989EAD] focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="flex flex-wrap items-center gap-2">
              <Link
                href="/services"
                className="inline-flex items-center gap-1.5 rounded-full btn-dark px-4 py-2 text-xs font-semibold"
              >
                <Plus className="h-3.5 w-3.5" />
                Add Website
              </Link>
              <Link
                href="/specs"
                className="inline-flex items-center gap-1.5 rounded-full btn-glass px-3.5 py-2 text-xs font-medium"
              >
                <FileCode2 className="h-3.5 w-3.5" />
                API Catalog
              </Link>
              <Link
                href="/policies"
                className="inline-flex items-center gap-1.5 rounded-full btn-glass px-3.5 py-2 text-xs font-medium"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Safety Rules
              </Link>
            </div>

            <button
              type="submit"
              aria-label="Search routes"
              className="h-9 w-9 rounded-full btn-dark flex items-center justify-center shrink-0"
            >
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </form>

      {/* 4 Calm Feature Summary Cards */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {quickCards.map(({ href, title, subtitle, value, unit, icon: Icon, chipBg }) => (
          <Link
            key={title}
            href={href}
            className="glass-card rounded-[24px] p-5 flex flex-col justify-between gap-4 hover:-translate-y-0.5"
          >
            <div className="flex items-start justify-between gap-2">
              <div className={`h-10 w-10 rounded-xl flex items-center justify-center ${chipBg}`}>
                <Icon className="h-4.5 w-4.5" />
              </div>
              <div className="text-right">
                <div className="text-2xl font-bold tabular-nums leading-none text-[#111318]">
                  {value}
                </div>
                <div className="text-[10px] font-medium text-[#8B91A1] mt-1">{unit}</div>
              </div>
            </div>
            <div>
              <div className="text-[15px] font-semibold text-[#111318]">{title}</div>
              <p className="text-xs text-[#6B7182] mt-1 leading-snug">{subtitle}</p>
            </div>
          </Link>
        ))}
      </section>

      {/* Quiet Secondary Row — Simple Visual Summary */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
        <div className="glass-panel rounded-[26px] p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[#111318]">Routes by Status</h2>
              <p className="text-xs text-[#7B8192]">
                {data.probes_filtered_24h} bot scans filtered out in the last 24h
              </p>
            </div>
            <span className="rounded-full bg-white/75 border border-[#111318]/[0.07] px-3 py-1 text-[11px] font-semibold text-[#4A5060]">
              {data.quarantined_count} blocked
            </span>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <XAxis
                  dataKey="name"
                  stroke="#8B91A1"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  stroke="#8B91A1"
                  fontSize={11}
                  allowDecimals={false}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  cursor={{ fill: "rgba(17, 19, 24, 0.04)" }}
                  contentStyle={{
                    backgroundColor: "rgba(255,255,255,0.92)",
                    border: "1px solid rgba(17,19,24,0.08)",
                    borderRadius: "14px",
                    color: "#111318",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" radius={[10, 10, 4, 4]}>
                  {chartData.map((entry) => (
                    <Cell key={entry.name} fill={CHART_COLORS[entry.name] ?? "#C9D0E0"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-panel rounded-[26px] p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[#111318]">Recent Activity (24h)</h2>
              <p className="text-xs text-[#7B8192]">
                Requests seen vs blocked by your safety rules
              </p>
            </div>
            <span className="rounded-full bg-white/75 border border-[#111318]/[0.07] px-3 py-1 text-[11px] font-semibold text-[#4A5060]">
              {data.blocked_hits_24h} blocked hits
            </span>
          </div>
          <div className="h-60 w-full">
            {timeline && timeline.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline}>
                  <XAxis
                    dataKey="bucket_hour"
                    stroke="#8B91A1"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    stroke="#8B91A1"
                    fontSize={11}
                    allowDecimals={false}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "rgba(255,255,255,0.92)",
                      border: "1px solid rgba(17,19,24,0.08)",
                      borderRadius: "14px",
                      color: "#111318",
                      fontSize: "12px",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="request_count"
                    name="All Requests"
                    stroke="#6CA8F2"
                    strokeWidth={2}
                    fill="#7AB8F5"
                    fillOpacity={0.22}
                  />
                  <Area
                    type="monotone"
                    dataKey="unauth_2xx_count"
                    name="Open (No Login)"
                    stroke="#E5B04D"
                    strokeWidth={2}
                    fill="#F5C469"
                    fillOpacity={0.22}
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked_count"
                    name="Blocked"
                    stroke="#E06C82"
                    strokeWidth={2}
                    fill="#F08599"
                    fillOpacity={0.22}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-[#8B91A1] text-center px-6">
                Traffic trends will appear here automatically as requests flow through Kong.
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
