"""Unit tests for canonical path normalizer & anti-poisoning guards."""

from __future__ import annotations

from app.services.normalizer import MAX_NORMALIZED_LENGTH, normalize_path


def test_collapses_ids_uuids_objectids_dates_emails_tokens() -> None:
    assert normalize_path("/api/v1/orders/42").normalized_path == "/api/v1/orders/{id}"
    assert (
        normalize_path("/api/v1/users/550e8400-e293-41d4-a716-446655440000").normalized_path
        == "/api/v1/users/{uuid}"
    )
    assert (
        normalize_path("/api/v1/docs/507f1f77bcf86cd799439011").normalized_path
        == "/api/v1/docs/{object_id}"
    )
    assert normalize_path("/api/v1/reports/2026-12-31").normalized_path == "/api/v1/reports/{date}"
    assert (
        normalize_path("/api/v1/users/alice@example.org").normalized_path == "/api/v1/users/{email}"
    )
    assert (
        normalize_path("/api/v1/reset/AbCdEf1234567890GhIjKlMnOpQr").normalized_path
        == "/api/v1/reset/{token}"
    )


def test_preserves_api_version_segments() -> None:
    assert normalize_path("/api/v1/orders/42").normalized_path == "/api/v1/orders/{id}"
    assert normalize_path("/api/v2/orders/42").normalized_path == "/api/v2/orders/{id}"
    assert normalize_path("/api/v0/legacy").normalized_path == "/api/v0/legacy"


def test_spec_first_template_matching() -> None:
    res = normalize_path(
        "/api/v2/orders/42",
        spec_templates=["/api/v2/orders/{order_id}", "/api/v2/orders/summary"],
    )
    assert res.normalized_path == "/api/v2/orders/{order_id}"
    assert res.matched_spec_template == "/api/v2/orders/{order_id}"

    exact = normalize_path(
        "/api/v2/orders/summary",
        spec_templates=["/api/v2/orders/{order_id}", "/api/v2/orders/summary"],
    )
    assert exact.normalized_path == "/api/v2/orders/summary"


def test_query_keys_extracted_values_discarded() -> None:
    res = normalize_path("/api/internal/export-users?dump=secret_val&token=abc123")
    assert res.query_param_keys == ("dump", "token")
    assert "secret_val" not in res.normalized_path
    assert "abc123" not in res.raw_path_sanitized


def test_double_encoding_detected() -> None:
    res = normalize_path("/api/v1/%252e%252e/admin")
    assert res.double_encoded_flag is True


def test_probe_noise_filtered() -> None:
    assert normalize_path("/.env", status_code=404).is_probe is True
    assert normalize_path("/wp-login.php", status_code=404).is_probe is True
    assert normalize_path("/.env", status_code=200).is_probe is False


def test_path_length_cap_enforced() -> None:
    huge = "/" + "/".join(["segment"] * 100)
    res = normalize_path(huge)
    assert len(res.normalized_path) <= MAX_NORMALIZED_LENGTH
