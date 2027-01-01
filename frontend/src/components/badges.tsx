"use client";

import type { ApiClassification, EnforcementState, PolicyStatus, RiskSeverity } from "@/types/api";

const CLASS_STYLES: Record<ApiClassification, string> = {
  DOCUMENTED: "bg-[#E7F2FE] text-[#1A589E] border-[#C6DFF9]",
  SHADOW: "bg-[#FFF5DE] text-[#8F5C06] border-[#F4DDA3]",
  DEPRECATED: "bg-[#FFF0E5] text-[#A24B12] border-[#F5D3B8]",
  ZOMBIE: "bg-[#FDECEF] text-[#A92139] border-[#F5C6CF]",
  ORPHAN: "bg-[#F1EDFE] text-[#5B3CA6] border-[#DBD0FA]",
  PROBE_NOISE: "bg-[#F1F2F7] text-[#5E6474] border-[#E0E3EC]",
  ALLOWLISTED: "bg-[#E7F7EF] text-[#146340] border-[#BBEAD1]",
};

const CLASS_LABELS: Record<ApiClassification, string> = {
  DOCUMENTED: "Verified",
  SHADOW: "Undocumented",
  DEPRECATED: "Retiring",
  ZOMBIE: "Old & Active",
  ORPHAN: "Unused",
  PROBE_NOISE: "Bot Noise",
  ALLOWLISTED: "Protected",
};

const SEV_STYLES: Record<RiskSeverity, string> = {
  LOW: "bg-[#E7F7EF] text-[#146340] border-[#BBEAD1]",
  MEDIUM: "bg-[#E7F2FE] text-[#1A589E] border-[#C6DFF9]",
  HIGH: "bg-[#FFF5DE] text-[#8F5C06] border-[#F4DDA3]",
  CRITICAL: "bg-[#FDECEF] text-[#A92139] border-[#F5C6CF]",
};

const ENF_STYLES: Record<EnforcementState, string> = {
  MONITOR: "bg-[#F1F2F7] text-[#4E5464] border-[#DFE2EC]",
  DEPRECATION_HEADERS: "bg-[#FFF5DE] text-[#8F5C06] border-[#F4DDA3]",
  RATE_LIMITED: "bg-[#FFF0E5] text-[#A24B12] border-[#F5D3B8]",
  IP_RESTRICTED: "bg-[#F1EDFE] text-[#5B3CA6] border-[#DBD0FA]",
  QUARANTINED: "bg-[#FDECEF] text-[#A92139] border-[#F5C6CF]",
  ALLOWLISTED: "bg-[#E7F7EF] text-[#146340] border-[#BBEAD1]",
};

const ENF_LABELS: Record<EnforcementState, string> = {
  MONITOR: "Watching",
  DEPRECATION_HEADERS: "Warned",
  RATE_LIMITED: "Slowed",
  IP_RESTRICTED: "Restricted",
  QUARANTINED: "Blocked",
  ALLOWLISTED: "Safe",
};

const POLICY_STYLES: Record<PolicyStatus, string> = {
  PENDING_APPROVAL: "bg-[#FFF5DE] text-[#8F5C06] border-[#F4DDA3]",
  ACTIVE: "bg-[#E7F7EF] text-[#146340] border-[#BBEAD1]",
  DRY_RUN: "bg-[#E7F2FE] text-[#1A589E] border-[#C6DFF9]",
  FAILED: "bg-[#FDECEF] text-[#A92139] border-[#F5C6CF]",
  ROLLED_BACK: "bg-[#F1F2F7] text-[#5E6474] border-[#DFE2EC]",
  EXPIRED: "bg-[#F1EDFE] text-[#5B3CA6] border-[#DBD0FA]",
};

const POLICY_LABELS: Record<PolicyStatus, string> = {
  PENDING_APPROVAL: "Waiting",
  ACTIVE: "Active",
  DRY_RUN: "Preview",
  FAILED: "Failed",
  ROLLED_BACK: "Undone",
  EXPIRED: "Expired",
};

export function ClassificationBadge({ value }: { value: ApiClassification }) {
  return (
    <span
      title={value}
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${CLASS_STYLES[value]}`}
    >
      {CLASS_LABELS[value]}
    </span>
  );
}

export function SeverityBadge({ value }: { value: RiskSeverity }) {
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${SEV_STYLES[value]}`}
    >
      {value.charAt(0) + value.slice(1).toLowerCase()}
    </span>
  );
}

export function EnforcementBadge({ value }: { value: EnforcementState }) {
  return (
    <span
      title={value}
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-medium border whitespace-nowrap ${ENF_STYLES[value]}`}
    >
      {ENF_LABELS[value]}
    </span>
  );
}

export function PolicyStatusBadge({ value }: { value: PolicyStatus }) {
  return (
    <span
      title={value}
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${POLICY_STYLES[value]}`}
    >
      {POLICY_LABELS[value]}
    </span>
  );
}
