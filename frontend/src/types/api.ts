export type UserRole = "ADMIN" | "SECURITY_ANALYST" | "DEVELOPER" | "VIEWER";
export type ApiClassification =
  | "DOCUMENTED"
  | "SHADOW"
  | "DEPRECATED"
  | "ZOMBIE"
  | "ORPHAN"
  | "PROBE_NOISE"
  | "ALLOWLISTED";
export type RiskSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type EnforcementState =
  | "MONITOR"
  | "DEPRECATION_HEADERS"
  | "RATE_LIMITED"
  | "IP_RESTRICTED"
  | "QUARANTINED"
  | "ALLOWLISTED";
export type EnforcementMode = "DRY_RUN" | "SEMI_AUTO" | "AUTO_ENFORCE";
export type PolicyAction =
  | "MONITOR"
  | "DEPRECATION_HEADERS"
  | "RATE_LIMIT"
  | "IP_ALLOWLIST"
  | "QUARANTINE";
export type PolicyStatus =
  | "PENDING_APPROVAL"
  | "ACTIVE"
  | "DRY_RUN"
  | "FAILED"
  | "ROLLED_BACK"
  | "EXPIRED";
export type AnomalyStatus = "OPEN" | "INVESTIGATING" | "RESOLVED" | "FALSE_POSITIVE";

export interface PageMeta {
  page: number;
  page_size: number;
  total: number;
}

export interface UserPublic {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  owner_team: string | null;
  is_active: boolean;
  created_at: string;
}

export interface OverviewStats {
  enforcement_mode: EnforcementMode;
  total_services: number;
  total_endpoints: number;
  by_classification: Record<ApiClassification, number>;
  critical_risk_count: number;
  quarantined_count: number;
  open_anomalies_count: number;
  blocked_hits_24h: number;
  probes_filtered_24h: number;
  pending_approvals_count: number;
  kong_drift_count: number;
}

export interface EndpointSummary {
  id: string;
  service_id: string;
  method: string;
  path_template: string;
  classification: ApiClassification;
  risk_score: number;
  severity: RiskSeverity;
  enforcement_state: EnforcementState;
  is_allowlisted: boolean;
  total_requests: number;
  unauth_2xx_count: number;
  first_seen_at: string;
  last_seen_at: string;
  sunset_at: string | null;
  owner_team: string | null;
  version: number;
}

export interface EndpointDetailPayload {
  endpoint: EndpointSummary & {
    classification_override: ApiClassification | null;
    risk_breakdown: {
      lifecycle?: number;
      auth_exposure?: number;
      sensitive_surface?: number;
      contract_drift?: number;
      traffic_anomalies?: number;
      reasons?: string[];
    };
    allowlist_reason: string | null;
    auth_seen_count: number;
    error_4xx_count: number;
    error_5xx_count: number;
    observed_query_keys: string[];
    observed_status_codes: Record<string, number>;
    notes: string | null;
  };
  spec_contract: {
    method: string;
    path_template: string;
    is_deprecated: boolean;
    sunset_at: string | null;
    requires_auth: boolean;
    is_public: boolean;
    allowed_query_params: string[];
    expected_statuses: number[];
  } | null;
  policy_history: {
    id: string;
    action: PolicyAction;
    status: PolicyStatus;
    sync_state: string;
    reason: string;
    triggered_by: string;
    created_at: string;
  }[];
}

export interface AnomalyItem {
  id: string;
  endpoint_id: string | null;
  service_id: string;
  anomaly_type: string;
  severity: RiskSeverity;
  status: AnomalyStatus;
  title: string;
  description: string;
  evidence: Record<string, unknown>;
  occurrence_count: number;
  first_detected_at: string;
  last_detected_at: string;
  resolution_notes: string | null;
}

export interface PolicyItem {
  id: string;
  endpoint_id: string;
  action: PolicyAction;
  status: PolicyStatus;
  sync_state: string;
  reason: string;
  triggered_by: string;
  expires_at: string | null;
  applied_at: string | null;
  rolled_back_at: string | null;
  created_at: string;
}

export interface AllowlistRule {
  id: string;
  service_id: string | null;
  method: string | null;
  path_pattern: string;
  reason: string;
  created_at: string;
}

export interface SpecItem {
  id: string;
  service_id: string;
  version: string;
  title: string;
  spec_format: string;
  spec_sha256: string;
  default_sunset_at: string | null;
  is_active: boolean;
  created_at: string;
}

export interface ServiceItem {
  id: string;
  kong_service_id?: string | null;
  name: string;
  host: string;
  environment: string;
  owner_team: string | null;
  is_active: boolean;
  is_kong_active?: boolean;
}

export interface AuditEntry {
  seq: number;
  id: string;
  actor_user_id: string | null;
  actor_type: string;
  action: string;
  target_type: string;
  target_id: string | null;
  request_id: string | null;
  metadata_json: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  checked_count: number;
  last_seq: number | null;
  last_hash: string | null;
  broken_at_seq: number | null;
  reason: string | null;
}
