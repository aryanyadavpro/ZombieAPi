"""Pure explainable 0-100 API endpoint risk scoring model."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.db.models.enums import ApiClassification, RiskSeverity

_HIGH_SENSITIVITY_RE = re.compile(
    r"(admin|debug|internal|export|dump|reset|secret|token|key|bulk)", re.IGNORECASE
)
_MEDIUM_SENSITIVITY_RE = re.compile(
    r"(payment|billing|user|users|order|orders|pii|account|profile|auth|invoice)", re.IGNORECASE
)

_LIFECYCLE_SCORES: dict[ApiClassification, int] = {
    ApiClassification.ZOMBIE: 35,
    ApiClassification.SHADOW: 30,
    ApiClassification.DEPRECATED: 18,
    ApiClassification.ORPHAN: 10,
    ApiClassification.DOCUMENTED: 0,
    ApiClassification.PROBE_NOISE: 0,
    ApiClassification.ALLOWLISTED: 0,
}


@dataclass(frozen=True)
class RiskInput:
    """Inputs contributing to the 5-dimension risk score."""

    classification: ApiClassification
    path_template: str
    unauth_2xx_count: int = 0
    is_public: bool = False
    has_weak_auth_or_no_tls: bool = False
    unknown_auth_requirement: bool = False
    undocumented_method_2xx: bool = False
    undocumented_query_keys: bool = False
    has_open_high_or_crit_anomaly: bool = False
    reactivated_after_dormancy: bool = False
    has_traffic_spike: bool = False


@dataclass(frozen=True)
class RiskResult:
    """Calculated score, severity band, and explainable factor breakdown."""

    score: int
    severity: RiskSeverity
    breakdown: dict[str, Any]


def score_to_severity(score: int) -> RiskSeverity:
    """Map numeric risk score (0-100) to canonical severity band."""
    if score >= 80:
        return RiskSeverity.CRITICAL
    if score >= 55:
        return RiskSeverity.HIGH
    if score >= 30:
        return RiskSeverity.MEDIUM
    return RiskSeverity.LOW


def calculate_risk_score(data: RiskInput) -> RiskResult:
    """Compute bounded additive 0-100 risk score with structured explanation."""
    if data.classification in {ApiClassification.ALLOWLISTED, ApiClassification.PROBE_NOISE}:
        return RiskResult(
            score=0,
            severity=RiskSeverity.LOW,
            breakdown={
                "lifecycle": 0,
                "auth_exposure": 0,
                "sensitive_surface": 0,
                "contract_drift": 0,
                "traffic_anomalies": 0,
                "reasons": [f"Exempt classification: {data.classification.value}"],
            },
        )

    reasons: list[str] = []

    lifecycle = _LIFECYCLE_SCORES[data.classification]
    if lifecycle:
        reasons.append(f"Classification {data.classification.value} (+{lifecycle})")

    auth_exposure = 0
    if data.unauth_2xx_count > 0 and not data.is_public:
        auth_exposure = 25
        reasons.append("Unauthenticated 2xx response observed on non-public route (+25)")
    elif data.has_weak_auth_or_no_tls and not data.is_public:
        auth_exposure = 15
        reasons.append("Weak authentication scheme or non-TLS traffic (+15)")
    elif data.unknown_auth_requirement and not data.is_public:
        auth_exposure = 10
        reasons.append("Authentication requirement not documented in spec (+10)")

    sensitive_surface = 0
    if _HIGH_SENSITIVITY_RE.search(data.path_template):
        sensitive_surface = 15
        reasons.append("High-sensitivity route keyword detected (+15)")
    elif _MEDIUM_SENSITIVITY_RE.search(data.path_template):
        sensitive_surface = 10
        reasons.append("Medium-sensitivity domain route detected (+10)")

    contract_drift = 0
    if data.undocumented_method_2xx:
        contract_drift += 7
        reasons.append("Undocumented HTTP method returning 2xx (+7)")
    if data.undocumented_query_keys:
        contract_drift += 3
        reasons.append("Undocumented query parameter key(s) observed (+3)")
    contract_drift = min(10, contract_drift)

    traffic_anomalies = 0
    if data.has_open_high_or_crit_anomaly:
        traffic_anomalies += 10
        reasons.append("Open HIGH/CRITICAL anomaly (+10)")
    if data.reactivated_after_dormancy:
        traffic_anomalies += 8
        reasons.append("Reactivated after >=7 days dormancy (+8)")
    if data.has_traffic_spike:
        traffic_anomalies += 5
        reasons.append("Active traffic spike above baseline (+5)")
    traffic_anomalies = min(15, traffic_anomalies)

    total = min(
        100, lifecycle + auth_exposure + sensitive_surface + contract_drift + traffic_anomalies
    )
    return RiskResult(
        score=total,
        severity=score_to_severity(total),
        breakdown={
            "lifecycle": lifecycle,
            "auth_exposure": auth_exposure,
            "sensitive_surface": sensitive_surface,
            "contract_drift": contract_drift,
            "traffic_anomalies": traffic_anomalies,
            "reasons": reasons,
        },
    )
