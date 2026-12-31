"use client";

import type { ApiClassification, EnforcementState, PolicyStatus, RiskSeverity } from "@/types/api";

const CLASS_STYLES: Record<ApiClassification, string> = {
  DOCUMENTED: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  SHADOW: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  DEPRECATED: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  ZOMBIE: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  ORPHAN: "bg-violet-500/15 text-violet-300 border-violet-500/30",
  PROBE_NOISE: "bg-slate-500/20 text-slate-300 border-slate-500/30",
  ALLOWLISTED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

const SEV_STYLES: Record<RiskSeverity, string> = {
  LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  MEDIUM: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  HIGH: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/30",
};

const ENF_STYLES: Record<EnforcementState, string> = {
  MONITOR: "bg-slate-700/60 text-slate-200 border-slate-600",
  DEPRECATION_HEADERS: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  RATE_LIMITED: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  IP_RESTRICTED: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
  QUARANTINED: "bg-rose-500/20 text-rose-200 border-rose-500/40",
  ALLOWLISTED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

const POLICY_STYLES: Record<PolicyStatus, string> = {
  PENDING_APPROVAL: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  ACTIVE: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  DRY_RUN: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  FAILED: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  ROLLED_BACK: "bg-slate-600/40 text-slate-300 border-slate-500/40",
  EXPIRED: "bg-violet-500/15 text-violet-300 border-violet-500/30",
};

export function ClassificationBadge({ value }: { value: ApiClassification }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold border ${CLASS_STYLES[value]}`}>
      {value}
    </span>
  );
}

export function SeverityBadge({ value }: { value: RiskSeverity }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold border ${SEV_STYLES[value]}`}>
      {value}
    </span>
  );
}

export function EnforcementBadge({ value }: { value: EnforcementState }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium border ${ENF_STYLES[value]}`}>
      {value}
    </span>
  );
}

export function PolicyStatusBadge({ value }: { value: PolicyStatus }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold border ${POLICY_STYLES[value]}`}>
      {value}
    </span>
  );
}
