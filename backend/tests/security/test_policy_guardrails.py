"""Security & guardrail tests for policy engine, allowlist, regex builder & circuit breakers."""

from __future__ import annotations

import pytest

from app.db.models.enums import ApiClassification, PolicyAction
from app.services.kong_client import build_anchored_kong_regex, build_kong_plugin_spec
from app.services.policy_engine import (
    PolicyGuardrailError,
    check_auto_quarantine_guardrails,
    pattern_matches_endpoint,
    validate_allowlist_pattern,
)


def test_anchored_kong_regex_and_plugins() -> None:
    assert build_anchored_kong_regex("/api/v1/orders/{id}") == "~/api/v1/orders/[0-9]+/?$"
    name, cfg = build_kong_plugin_spec(
        action=PolicyAction.QUARANTINE,
        classification=ApiClassification.ZOMBIE,
        policy_short_id="abcd1234",
    )
    assert name == "request-termination"
    assert cfg["status_code"] == 410
    assert "abcd1234" in cfg["body"]

    name_s, cfg_s = build_kong_plugin_spec(
        action=PolicyAction.QUARANTINE,
        classification=ApiClassification.SHADOW,
        policy_short_id="efgh5678",
    )
    assert name_s == "request-termination"
    assert cfg_s["status_code"] == 403


def test_allowlist_blocks_auto_quarantine_and_redos_patterns() -> None:
    pat = validate_allowlist_pattern("/api/v2/health*")
    assert pattern_matches_endpoint(pat, "/api/v2/health") is True
    assert pattern_matches_endpoint(pat, "/api/v1/orders/42") is False

    with pytest.raises(PolicyGuardrailError):
        validate_allowlist_pattern("/api/(a+)+$")

    blocked = check_auto_quarantine_guardrails(
        classification=ApiClassification.ZOMBIE,
        risk_score=95,
        total_requests=50,
        is_allowlisted=True,
        quarantined_last_hour=0,
        traffic_pct_if_quarantined=1.0,
        risk_threshold=85,
        min_hits=5,
        max_per_hour=5,
        max_traffic_pct=20.0,
    )
    assert blocked.allowed is False
    assert "allowlist" in blocked.reason


def test_circuit_breakers_stop_quarantine_storm() -> None:
    hourly = check_auto_quarantine_guardrails(
        classification=ApiClassification.SHADOW,
        risk_score=90,
        total_requests=20,
        is_allowlisted=False,
        quarantined_last_hour=5,
        traffic_pct_if_quarantined=2.0,
        risk_threshold=85,
        min_hits=5,
        max_per_hour=5,
        max_traffic_pct=20.0,
    )
    assert hourly.allowed is False
    assert hourly.reason == "circuit_breaker_hourly_cap_reached"

    pct = check_auto_quarantine_guardrails(
        classification=ApiClassification.ZOMBIE,
        risk_score=90,
        total_requests=50,
        is_allowlisted=False,
        quarantined_last_hour=0,
        traffic_pct_if_quarantined=35.0,
        risk_threshold=85,
        min_hits=5,
        max_per_hour=5,
        max_traffic_pct=20.0,
    )
    assert pct.allowed is False
    assert pct.reason == "circuit_breaker_traffic_pct_exceeded"

    ok = check_auto_quarantine_guardrails(
        classification=ApiClassification.ZOMBIE,
        risk_score=90,
        total_requests=10,
        is_allowlisted=False,
        quarantined_last_hour=1,
        traffic_pct_if_quarantined=5.0,
        risk_threshold=85,
        min_hits=5,
        max_per_hour=5,
        max_traffic_pct=20.0,
    )
    assert ok.allowed is True
