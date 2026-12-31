"""Background worker: SKIP LOCKED job runner, sweeps, reconciliation, and retention."""

from __future__ import annotations

import asyncio
import os
import signal
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.config import get_settings
from app.core.redaction import redact_structlog_event
from app.db.models.entities import (
    Anomaly,
    ApiEndpoint,
    ApiService,
    EndpointMetricHourly,
    JobQueue,
    KongPolicy,
    PlatformSetting,
    RefreshToken,
    SpecOperation,
    TelemetryEvent,
)
from app.db.models.enums import (
    AnomalyStatus,
    ApiClassification,
    JobStatus,
    PolicyAction,
    PolicyStatus,
    PolicyTrigger,
    RiskSeverity,
)
from app.db.session import dispose_engine, get_session_factory
from app.services.anomaly_detector import (
    EndpointAnomalyContext,
    evaluate_endpoint_anomalies,
    evaluate_probe_storm,
    is_dormancy_reactivation,
    upsert_anomaly,
)
from app.services.classifier import ClassificationInput, classify_endpoint
from app.services.kong_client import KongAdminClient
from app.services.policy_engine import (
    PolicyGuardrailError,
    create_and_apply_policy,
    is_endpoint_protected,
    rollback_policy,
)
from app.services.reconciler import reconcile_kong_policies
from app.services.risk_scorer import RiskInput, calculate_risk_score
from app.services.telemetry_ingest import emit_dashboard_event

logger = structlog.get_logger(__name__)
WORKER_ID = f"worker-{os.getpid()}"


def _configure_logging() -> None:
    structlog.configure(
        processors=[
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.add_log_level,
            redact_structlog_event,
            structlog.processors.JSONRenderer(),
        ]
    )


async def run_classification_sweep() -> None:
    """Classify discovered endpoints, recompute risk scores, and upsert anomalies."""
    settings = get_settings()
    factory = get_session_factory()
    now = datetime.now(UTC)
    five_min_ago = now - timedelta(minutes=5)

    async with factory() as session:
        orphan_setting = await session.get(PlatformSetting, "orphan_stale_days")
        orphan_days = (
            int(orphan_setting.value.get("value", settings.orphan_stale_days))
            if orphan_setting and isinstance(orphan_setting.value, dict)
            else settings.orphan_stale_days
        )

        ep_res = await session.execute(select(ApiEndpoint))
        endpoints = list(ep_res.scalars().all())
        new_anomalies = 0

        for ep in endpoints:
            spec_res = await session.execute(
                select(SpecOperation)
                .where(
                    SpecOperation.service_id == ep.service_id,
                    SpecOperation.method == ep.method,
                    SpecOperation.path_template == ep.path_template,
                )
                .limit(1)
            )
            spec_op = spec_res.scalar_one_or_none()
            ep.matched_spec_operation_id = spec_op.id if spec_op else None

            # Check if path exists under a different method (method drift)
            method_drift = False
            if spec_op is None:
                alt_res = await session.execute(
                    select(SpecOperation.id)
                    .where(
                        SpecOperation.service_id == ep.service_id,
                        SpecOperation.path_template == ep.path_template,
                    )
                    .limit(1)
                )
                method_drift = alt_res.scalar_one_or_none() is not None

            protected, _ = await is_endpoint_protected(session, ep)
            classification = classify_endpoint(
                ClassificationInput(
                    has_spec_match=spec_op is not None,
                    is_deprecated=spec_op.is_deprecated if spec_op else False,
                    sunset_at=ep.sunset_at or (spec_op.sunset_at if spec_op else None),
                    is_allowlisted=protected,
                    is_probe=False,
                    total_requests=ep.total_requests,
                    last_seen_at=ep.last_seen_at,
                    classification_override=ep.classification_override,
                    orphan_stale_days=orphan_days,
                    now=now,
                )
            )
            ep.classification = classification
            if spec_op and spec_op.sunset_at and ep.sunset_at is None:
                ep.sunset_at = spec_op.sunset_at

            allowed_params = set(spec_op.allowed_query_params) if spec_op else set()
            undoc_keys = (
                tuple(sorted(set(ep.observed_query_keys) - allowed_params))
                if spec_op is not None
                else ()
            )

            # Query recent 5m telemetry counters
            recent_res = await session.execute(
                select(
                    func.count(TelemetryEvent.id),
                    func.count(TelemetryEvent.id).filter(
                        TelemetryEvent.status_code.in_([401, 403])
                    ),
                    func.bool_or(TelemetryEvent.double_encoded_flag),
                    func.bool_or(~TelemetryEvent.is_tls),
                ).where(
                    TelemetryEvent.endpoint_id == ep.id,
                    TelemetryEvent.observed_at >= five_min_ago,
                )
            )
            recent_row = recent_res.one()
            recent_total = int(recent_row[0]) if isinstance(recent_row[0], int) else 0
            recent_auth_fail = int(recent_row[1]) if isinstance(recent_row[1], int) else 0
            double_enc = bool(recent_row[2])
            non_tls = bool(recent_row[3])

            dormant_reactivated = is_dormancy_reactivation(
                ep.last_active_before_dormancy_at, ep.last_seen_at
            )
            is_public = spec_op.is_public if spec_op else False
            is_sensitive = any(
                kw in ep.path_template.lower()
                for kw in ("admin", "debug", "internal", "export", "dump", "reset", "secret")
            )

            candidates = evaluate_endpoint_anomalies(
                EndpointAnomalyContext(
                    endpoint_id=ep.id,
                    service_id=ep.service_id,
                    method=ep.method,
                    path_template=ep.path_template,
                    classification=classification,
                    total_requests=ep.total_requests,
                    unauth_2xx_count=ep.unauth_2xx_count,
                    is_public=is_public,
                    is_sensitive=is_sensitive,
                    has_method_drift=method_drift,
                    undocumented_query_keys=undoc_keys,
                    reactivated_after_dormancy=dormant_reactivated,
                    recent_5m_requests=recent_total,
                    baseline_hourly_avg=max(1.0, ep.total_requests / 24.0),
                    baseline_hourly_std=max(1.0, (ep.total_requests / 24.0) ** 0.5),
                    recent_5m_auth_failures=recent_auth_fail,
                    double_encoded_seen=bool(double_enc),
                    blocked_only=False,
                )
            )

            has_high_crit = False
            for cand in candidates:
                _, created = await upsert_anomaly(
                    session, service_id=ep.service_id, endpoint_id=ep.id, candidate=cand
                )
                if created:
                    new_anomalies += 1
                if cand.severity in {RiskSeverity.HIGH, RiskSeverity.CRITICAL}:
                    has_high_crit = True

            if not has_high_crit:
                open_res = await session.execute(
                    select(func.count(Anomaly.id)).where(
                        Anomaly.endpoint_id == ep.id,
                        Anomaly.status.in_([AnomalyStatus.OPEN, AnomalyStatus.INVESTIGATING]),
                        Anomaly.severity.in_([RiskSeverity.HIGH, RiskSeverity.CRITICAL]),
                    )
                )
                has_high_crit = int(open_res.scalar_one() or 0) > 0

            risk = calculate_risk_score(
                RiskInput(
                    classification=classification,
                    path_template=ep.path_template,
                    unauth_2xx_count=ep.unauth_2xx_count,
                    is_public=is_public,
                    has_weak_auth_or_no_tls=bool(non_tls),
                    unknown_auth_requirement=spec_op is None,
                    undocumented_method_2xx=method_drift and ep.total_requests > ep.error_4xx_count,
                    undocumented_query_keys=bool(undoc_keys),
                    has_open_high_or_crit_anomaly=has_high_crit,
                    reactivated_after_dormancy=dormant_reactivated,
                    has_traffic_spike=any(
                        c.anomaly_type.value == "TRAFFIC_SPIKE" for c in candidates
                    ),
                )
            )
            ep.risk_score = risk.score
            ep.risk_breakdown = risk.breakdown
            ep.severity = risk.severity

        # Check probe storms per service
        svc_res = await session.execute(select(ApiService))
        for svc in svc_res.scalars().all():
            probe_res = await session.execute(
                select(func.count(TelemetryEvent.id)).where(
                    TelemetryEvent.service_id == svc.id,
                    TelemetryEvent.is_probe.is_(True),
                    TelemetryEvent.observed_at >= five_min_ago,
                )
            )
            storm_cand = evaluate_probe_storm(
                service_id=svc.id,
                service_name=svc.name,
                recent_5m_probes=int(probe_res.scalar_one() or 0),
            )
            if storm_cand:
                _, created = await upsert_anomaly(
                    session, service_id=svc.id, endpoint_id=None, candidate=storm_cand
                )
                if created:
                    new_anomalies += 1

        if new_anomalies > 0:
            await emit_dashboard_event(
                session, {"type": "anomalies_updated", "new_count": new_anomalies}
            )
        await session.commit()


async def run_hourly_rollup() -> int:
    """Aggregate the last 2 hours of telemetry_events into endpoint_metrics_hourly."""
    factory = get_session_factory()
    cutoff = (datetime.now(UTC) - timedelta(hours=2)).replace(minute=0, second=0, microsecond=0)
    upserted = 0
    async with factory() as session:
        bucket_col = func.date_trunc("hour", TelemetryEvent.observed_at).label("bucket_hour")
        res = await session.execute(
            select(
                TelemetryEvent.endpoint_id,
                bucket_col,
                func.count(TelemetryEvent.id),
                func.count(TelemetryEvent.id).filter(
                    TelemetryEvent.auth_present.is_(False),
                    TelemetryEvent.status_code.between(200, 299),
                ),
                func.count(TelemetryEvent.id).filter(TelemetryEvent.status_code.between(200, 299)),
                func.count(TelemetryEvent.id).filter(TelemetryEvent.status_code.between(400, 499)),
                func.count(TelemetryEvent.id).filter(TelemetryEvent.status_code >= 500),
                func.coalesce(func.avg(TelemetryEvent.latency_ms), 0.0),
                func.coalesce(
                    func.percentile_cont(0.95).within_group(TelemetryEvent.latency_ms), 0.0
                ),
                func.count(TelemetryEvent.id).filter(TelemetryEvent.blocked_by_policy.is_(True)),
            )
            .where(
                TelemetryEvent.endpoint_id.is_not(None),
                TelemetryEvent.observed_at >= cutoff,
            )
            .group_by(TelemetryEvent.endpoint_id, bucket_col)
        )
        for row in res.all():
            ep_id = row[0]
            bucket_hour = row[1]
            req_c = int(row[2]) if isinstance(row[2], int) else 0
            unauth_c = int(row[3]) if isinstance(row[3], int) else 0
            c2 = int(row[4]) if isinstance(row[4], int) else 0
            c4 = int(row[5]) if isinstance(row[5], int) else 0
            c5 = int(row[6]) if isinstance(row[6], int) else 0
            avg_l = float(row[7]) if isinstance(row[7], int | float) else 0.0
            p95_l = float(row[8]) if isinstance(row[8], int | float) else 0.0
            blk_c = int(row[9]) if isinstance(row[9], int) else 0
            stmt = (
                pg_insert(EndpointMetricHourly)
                .values(
                    endpoint_id=ep_id,
                    bucket_hour=bucket_hour,
                    request_count=req_c,
                    unauth_2xx_count=unauth_c,
                    status_2xx=c2,
                    status_4xx=c4,
                    status_5xx=c5,
                    avg_latency_ms=avg_l,
                    p95_latency_ms=p95_l,
                    blocked_count=blk_c,
                )
                .on_conflict_do_update(
                    index_elements=["endpoint_id", "bucket_hour"],
                    set_={
                        "request_count": req_c,
                        "unauth_2xx_count": unauth_c,
                        "status_2xx": c2,
                        "status_4xx": c4,
                        "status_5xx": c5,
                        "avg_latency_ms": avg_l,
                        "p95_latency_ms": p95_l,
                        "blocked_count": blk_c,
                    },
                )
            )
            await session.execute(stmt)
            upserted += 1
        await session.commit()
    return upserted


async def run_policy_maintenance(kong_client: KongAdminClient) -> None:
    """Expire temporary policies past TTL and reconcile live Kong state."""
    settings = get_settings()
    factory = get_session_factory()
    now = datetime.now(UTC)

    async with factory() as session:
        # 1. Auto-expire TTL policies
        exp_res = await session.execute(
            select(KongPolicy).where(
                KongPolicy.status == PolicyStatus.ACTIVE,
                KongPolicy.expires_at.is_not(None),
                KongPolicy.expires_at <= now,
            )
        )
        for policy in exp_res.scalars().all():
            ep = await session.get(ApiEndpoint, policy.endpoint_id)
            if ep:
                await rollback_policy(
                    session,
                    kong_client=kong_client,
                    policy=policy,
                    endpoint=ep,
                    reason="policy_ttl_expired",
                    target_status=PolicyStatus.EXPIRED,
                )

        # 2. Evaluate auto-enforcement candidates (gated by mode & circuit breakers)
        cand_res = await session.execute(
            select(ApiEndpoint).where(
                ApiEndpoint.classification.in_(
                    [ApiClassification.ZOMBIE, ApiClassification.SHADOW]
                ),
                ApiEndpoint.risk_score >= settings.auto_quarantine_risk_threshold,
            )
        )
        for ep in cand_res.scalars().all():
            existing_pol = await session.execute(
                select(KongPolicy.id).where(
                    KongPolicy.endpoint_id == ep.id,
                    KongPolicy.status.in_([PolicyStatus.ACTIVE, PolicyStatus.PENDING_APPROVAL]),
                )
            )
            if existing_pol.scalar_one_or_none() is not None:
                continue
            svc = await session.get(ApiService, ep.service_id)
            if svc is None:
                continue
            try:
                await create_and_apply_policy(
                    session,
                    settings=settings,
                    kong_client=kong_client,
                    endpoint=ep,
                    service=svc,
                    action=PolicyAction.QUARANTINE,
                    reason=f"Auto rule: {ep.classification.value} risk={ep.risk_score}",
                    triggered_by=PolicyTrigger.AUTO_RULE,
                )
            except PolicyGuardrailError:
                continue

        # 3. Reconcile desired vs actual Kong plugins
        summary = await reconcile_kong_policies(session, kong_client, auto_heal=True)
        if summary.drifted > 0 or summary.errors > 0:
            logger.warning(
                "kong_reconcile_summary",
                checked=summary.checked,
                drifted=summary.drifted,
                errors=summary.errors,
            )
        await session.commit()


async def run_retention_purge() -> None:
    """Batch-purge expired raw telemetry events and old revoked refresh tokens."""
    settings = get_settings()
    factory = get_session_factory()
    cutoff_telemetry = datetime.now(UTC) - timedelta(days=settings.telemetry_retention_days)
    cutoff_tokens = datetime.now(UTC) - timedelta(days=7)

    async with factory() as session:
        await session.execute(
            delete(TelemetryEvent).where(
                TelemetryEvent.id.in_(
                    select(TelemetryEvent.id)
                    .where(TelemetryEvent.observed_at < cutoff_telemetry)
                    .limit(10_000)
                )
            )
        )
        await session.execute(delete(RefreshToken).where(RefreshToken.expires_at < cutoff_tokens))
        await session.commit()


async def claim_and_run_jobs(kong_client: KongAdminClient) -> int:
    """Claim pending job_queue rows safely with FOR UPDATE SKIP LOCKED."""
    factory = get_session_factory()
    processed = 0
    async with factory() as session:
        res = await session.execute(
            text(
                """
                SELECT id, job_type FROM job_queue
                WHERE status = 'PENDING' AND run_after <= now()
                ORDER BY run_after ASC
                LIMIT 10
                FOR UPDATE SKIP LOCKED
                """
            )
        )
        rows = list(res.all())
        for job_id, job_type in rows:
            job = await session.get(JobQueue, job_id)
            if job is None:
                continue
            job.status = JobStatus.RUNNING
            job.locked_by = WORKER_ID
            job.locked_at = datetime.now(UTC)
            job.attempts += 1
            await session.flush()
            try:
                if job_type == "classify_sweep":
                    await run_classification_sweep()
                elif job_type == "hourly_rollup":
                    await run_hourly_rollup()
                elif job_type == "kong_reconcile":
                    await reconcile_kong_policies(session, kong_client, auto_heal=True)
                elif job_type == "retention_purge":
                    await run_retention_purge()
                job.status = JobStatus.DONE
            except Exception as exc:
                job.last_error = str(exc)[:500]
                job.status = (
                    JobStatus.FAILED if job.attempts >= job.max_attempts else JobStatus.PENDING
                )
            processed += 1
        await session.commit()
    return processed


async def run_worker() -> None:
    """Main worker loop with graceful shutdown."""
    _configure_logging()
    settings = get_settings()
    kong_client = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    stop_event = asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:  # Windows fallback
            pass

    logger.info("worker_started", worker_id=WORKER_ID)
    tick = 0
    try:
        while not stop_event.is_set():
            try:
                await claim_and_run_jobs(kong_client)
                if tick % 15 == 0:
                    await run_classification_sweep()
                if tick % 300 == 0:
                    await run_hourly_rollup()
                if tick % 60 == 0:
                    await run_policy_maintenance(kong_client)
                if tick % 86400 == 0 and tick > 0:
                    await run_retention_purge()
            except Exception as exc:
                logger.error("worker_loop_error", error=str(exc))

            tick += 1
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=1.0)
            except TimeoutError:
                pass
    finally:
        await dispose_engine()
        logger.info("worker_stopped", worker_id=WORKER_ID)


if __name__ == "__main__":
    asyncio.run(run_worker())
