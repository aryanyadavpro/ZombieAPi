"""Unit tests for endpoint classification, risk scoring, spec importer, and anomalies."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.db.models.enums import AnomalyType, ApiClassification, RiskSeverity
from app.services.anomaly_detector import (
    EndpointAnomalyContext,
    evaluate_endpoint_anomalies,
    evaluate_probe_storm,
)
from app.services.classifier import ClassificationInput, classify_endpoint
from app.services.risk_scorer import RiskInput, calculate_risk_score
from app.services.spec_importer import SpecValidationError, parse_openapi_bytes


def test_classifier_all_states() -> None:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    assert (
        classify_endpoint(
            ClassificationInput(
                has_spec_match=False,
                is_deprecated=False,
                sunset_at=None,
                is_allowlisted=True,
                is_probe=False,
                total_requests=10,
                last_seen_at=now,
                now=now,
            )
        )
        == ApiClassification.ALLOWLISTED
    )
    assert (
        classify_endpoint(
            ClassificationInput(
                has_spec_match=False,
                is_deprecated=False,
                sunset_at=None,
                is_allowlisted=False,
                is_probe=True,
                total_requests=1,
                last_seen_at=now,
                now=now,
            )
        )
        == ApiClassification.PROBE_NOISE
    )
    assert (
        classify_endpoint(
            ClassificationInput(
                has_spec_match=False,
                is_deprecated=False,
                sunset_at=None,
                is_allowlisted=False,
                is_probe=False,
                total_requests=5,
                last_seen_at=now,
                now=now,
            )
        )
        == ApiClassification.SHADOW
    )
    assert (
        classify_endpoint(
            ClassificationInput(
                has_spec_match=True,
                is_deprecated=True,
                sunset_at=now + timedelta(days=30),
                is_allowlisted=False,
                is_probe=False,
                total_requests=5,
                last_seen_at=now,
                now=now,
            )
        )
        == ApiClassification.DEPRECATED
    )
    assert (
        classify_endpoint(
            ClassificationInput(
                has_spec_match=True,
                is_deprecated=True,
                sunset_at=now - timedelta(days=1),
                is_allowlisted=False,
                is_probe=False,
                total_requests=5,
                last_seen_at=now,
                now=now,
            )
        )
        == ApiClassification.ZOMBIE
    )
    assert (
        classify_endpoint(
            ClassificationInput(
                has_spec_match=True,
                is_deprecated=False,
                sunset_at=None,
                is_allowlisted=False,
                is_probe=False,
                total_requests=2,
                last_seen_at=now - timedelta(days=120),
                now=now,
            )
        )
        == ApiClassification.ORPHAN
    )
    assert (
        classify_endpoint(
            ClassificationInput(
                has_spec_match=True,
                is_deprecated=False,
                sunset_at=None,
                is_allowlisted=False,
                is_probe=False,
                total_requests=20,
                last_seen_at=now,
                now=now,
            )
        )
        == ApiClassification.DOCUMENTED
    )


def test_risk_score_worked_zombie_example_equals_80_critical() -> None:
    res = calculate_risk_score(
        RiskInput(
            classification=ApiClassification.ZOMBIE,
            path_template="/api/v1/orders/{id}",
            unauth_2xx_count=4,
            is_public=False,
            has_open_high_or_crit_anomaly=True,
        )
    )
    assert res.score == 80
    assert res.severity == RiskSeverity.CRITICAL
    assert res.breakdown["lifecycle"] == 35
    assert res.breakdown["auth_exposure"] == 25
    assert res.breakdown["sensitive_surface"] == 10
    assert res.breakdown["traffic_anomalies"] == 10


def test_risk_score_capped_at_100_and_exempt_is_zero() -> None:
    high = calculate_risk_score(
        RiskInput(
            classification=ApiClassification.ZOMBIE,
            path_template="/api/v1/admin/export",
            unauth_2xx_count=10,
            undocumented_method_2xx=True,
            undocumented_query_keys=True,
            has_open_high_or_crit_anomaly=True,
            reactivated_after_dormancy=True,
            has_traffic_spike=True,
        )
    )
    assert high.score == 100
    exempt = calculate_risk_score(
        RiskInput(classification=ApiClassification.ALLOWLISTED, path_template="/api/v2/health")
    )
    assert exempt.score == 0
    assert exempt.severity == RiskSeverity.LOW


def test_spec_importer_parses_deprecated_sunset_and_blocks_yaml_bomb() -> None:
    yaml_spec = b"""
openapi: 3.1.0
info:
  title: Sample
  version: "1.0"
paths:
  /api/v1/orders/{id}:
    get:
      deprecated: true
      x-sunset: "2025-01-01T00:00:00Z"
      security:
        - bearerAuth: []
      parameters:
        - name: limit
          in: query
      responses:
        "200":
          description: ok
"""
    parsed = parse_openapi_bytes(yaml_spec, filename="sample.yaml")
    assert len(parsed.operations) == 1
    op = parsed.operations[0]
    assert op.is_deprecated is True
    assert op.sunset_at is not None
    assert op.requires_auth is True
    assert op.allowed_query_params == ("limit",)

    bomb = b"a: &a [1, 2]\n" + b"".join(f"b{i}: *a\n".encode() for i in range(60))
    with pytest.raises(SpecValidationError, match="alias"):
        parse_openapi_bytes(bomb, filename="bomb.yaml")


def test_anomaly_detector_rules() -> None:
    import uuid

    ctx = EndpointAnomalyContext(
        endpoint_id=uuid.uuid4(),
        service_id=uuid.uuid4(),
        method="GET",
        path_template="/api/v1/orders/{id}",
        classification=ApiClassification.ZOMBIE,
        total_requests=10,
        unauth_2xx_count=3,
        is_public=False,
        is_sensitive=False,
        has_method_drift=True,
        undocumented_query_keys=("dump",),
        reactivated_after_dormancy=False,
        recent_5m_requests=50,
        baseline_hourly_avg=10.0,
        baseline_hourly_std=2.0,
        recent_5m_auth_failures=0,
        double_encoded_seen=True,
        blocked_only=False,
    )
    types = {c.anomaly_type for c in evaluate_endpoint_anomalies(ctx)}
    assert AnomalyType.ZOMBIE_REACTIVATION in types
    assert AnomalyType.UNAUTH_2XX_ACCESS in types
    assert AnomalyType.SPEC_METHOD_DRIFT in types
    assert AnomalyType.SPEC_PARAM_DRIFT in types
    assert AnomalyType.TRAFFIC_SPIKE in types
    assert AnomalyType.DOUBLE_ENCODING_ATTEMPT in types

    storm = evaluate_probe_storm(service_id=uuid.uuid4(), service_name="demo", recent_5m_probes=75)
    assert storm is not None
    assert storm.anomaly_type == AnomalyType.PROBE_STORM
