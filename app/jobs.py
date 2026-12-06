"""Queue plumbing: enqueue helper and worker-side execution.

Scope is *never* taken from the job payload. ``run_scan_job`` re-reads the
engagement from the database and re-runs the gate before it does anything else
(design doc 4.3, point 2).
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import replace
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.config import get_settings
from app.db import session_scope
from app.enums import JobState, RunState
from app.killswitch import read_kill_switch
from app.models import Finding, ScanJob, ScanRun
from app.normalise import normalise, normalise_host
from app.pipeline import merge_finding, upsert_asset
from app.scanners import get_scanner
from app.scanners.base import Asset
from app.scope import ScopeViolation, assert_in_scope, load_scope, select_in_scope_hosts

logger = logging.getLogger(__name__)


def get_redis():
    import redis

    return redis.Redis.from_url(get_settings().redis_url)


def get_queue():
    from rq import Queue

    settings = get_settings()
    return Queue(settings.queue_name, connection=get_redis())


def enqueue_job_ids(job_ids: list[uuid.UUID]) -> dict[str, str]:
    """Push jobs to RQ. Returns the rq job id per scan job id."""

    queue = get_queue()
    mapping: dict[str, str] = {}
    for job_id in job_ids:
        rq_job = queue.enqueue(
            "app.jobs.run_scan_job",
            str(job_id),
            job_id=f"scan-{job_id}",
            job_timeout=600,
            result_ttl=3600,
            failure_ttl=86400,
        )
        mapping[str(job_id)] = rq_job.id
    return mapping


def _terminal(state: JobState) -> bool:
    return state in (JobState.SUCCEEDED, JobState.FAILED, JobState.BLOCKED)


def recompute_run_state(session: Session, run: ScanRun, *, now: datetime | None = None) -> RunState:
    """A run is complete only when every job reported success or an explicit
    error, so a partial scan never looks like a clean bill of health (7)."""

    moment = now or datetime.now(timezone.utc)
    jobs = session.execute(select(ScanJob).where(ScanJob.run_id == run.id)).scalars().all()
    states = [job.state for job in jobs]

    if not jobs:
        run.state = RunState.FAILED
        run.error = run.error or "No jobs were created"
        run.finished_at = moment
    elif any(not _terminal(state) for state in states):
        run.state = RunState.RUNNING if run.started_at else RunState.QUEUED
    elif all(state == JobState.BLOCKED for state in states):
        run.state = RunState.BLOCKED
        run.finished_at = moment
    elif all(state == JobState.SUCCEEDED for state in states):
        run.state = RunState.COMPLETE
        run.finished_at = moment
    else:
        run.state = RunState.PARTIAL
        run.finished_at = moment
        failures = [j for j in jobs if j.state in (JobState.FAILED, JobState.BLOCKED)]
        run.error = run.error or "; ".join(
            f"{j.scanner}@{j.host}: {j.error or j.state.value}" for j in failures
        )
    return run.state


def run_scan_job(job_id: str) -> None:
    """RQ entrypoint. Arguments are identifiers only - never scope."""

    with session_scope() as session:
        execute_job(session, uuid.UUID(str(job_id)))


def execute_job(session: Session, job_id: uuid.UUID) -> None:
    now = datetime.now(timezone.utc)
    job = session.get(ScanJob, job_id)
    if job is None:
        logger.warning("scan job %s no longer exists", job_id)
        return
    if _terminal(job.state):
        logger.info("scan job %s already finished as %s", job_id, job.state.value)
        return

    run = session.get(ScanRun, job.run_id)

    switch = read_kill_switch(session)
    if switch.engaged:
        job.state = JobState.FAILED
        job.error = f"KILL_SWITCH: {switch.reason or 'all scanning stopped by operator'}"
        job.finished_at = now
        if run is not None:
            run.state = RunState.CANCELLED
            run.error = job.error
            run.finished_at = now
        append_audit(
            session,
            actor="worker",
            action="scan_job_blocked_kill_switch",
            object_type="scan_job",
            object_id=str(job.id),
            detail={"reason": switch.reason, "scanner": job.scanner, "host": job.host},
            now=now,
        )
        return

    job.state = JobState.RUNNING
    job.started_at = now
    if run is not None and run.state in (RunState.QUEUED, RunState.RUNNING):
        run.state = RunState.RUNNING
        run.started_at = run.started_at or now

    # Enforcement point 2: re-read scope from the database.
    try:
        scope = load_scope(session, job.engagement_id)
        assert_in_scope(scope, job.host, job.port, job.profile, now=now)
    except LookupError as exc:
        job.state = JobState.FAILED
        job.error = f"ENGAGEMENT_MISSING: {exc}"
        job.finished_at = now
        if run is not None:
            recompute_run_state(session, run, now=now)
        return
    except ScopeViolation as violation:
        job.state = JobState.BLOCKED
        job.error = f"{violation.code}: {violation.message}"
        job.finished_at = now
        if run is not None:
            run.state = RunState.BLOCKED
            run.error = job.error
            run.finished_at = now
        append_audit(
            session,
            actor="worker",
            action="scope_violation_blocked",
            object_type="scan_job",
            object_id=str(job.id),
            detail={
                "stage": "worker_pre_scan",
                "scanner": job.scanner,
                "host": job.host,
                "port": job.port,
                "profile": job.profile.value,
                "violation": violation.to_dict(),
                "scope": scope.to_audit_dict(),
            },
            now=now,
        )
        return

    scanner = get_scanner(job.scanner)
    if not scanner.available():
        job.state = JobState.FAILED
        job.error = f"SCANNER_UNAVAILABLE: {job.scanner} is not installed"
        job.finished_at = now
        if run is not None:
            recompute_run_state(session, run, now=now)
        return

    try:
        plan = scanner.preflight(
            Asset(host=job.host, port=job.port, service=job.service), job.profile
        )
        # The rate ceiling is applied at the wrapper, from the engagement.
        plan = replace(plan, max_requests_per_second=scope.max_requests_per_second)
        raw = scanner.run(plan)
        raw_findings = scanner.parse(raw)
    except Exception as exc:  # a scanner crash must not lose the rest of the run
        logger.exception("scanner %s failed on %s", job.scanner, job.host)
        job.state = JobState.FAILED
        job.error = f"SCANNER_ERROR: {type(exc).__name__}: {exc}"
        job.finished_at = now
        if run is not None:
            recompute_run_state(session, run, now=now)
        return

    # Enforcement point 3: never store a result for a host that was not in scope.
    reported_hosts = {normalise_host(f.host) for f in raw_findings if f.host}
    allowed, blocked = select_in_scope_hosts(scope, reported_hosts)
    if blocked:
        append_audit(
            session,
            actor="worker",
            action="scope_violation_blocked",
            object_type="scan_job",
            object_id=str(job.id),
            detail={
                "stage": "post_scan_filter",
                "scanner": job.scanner,
                "discarded_hosts": blocked,
                "kept_hosts": allowed,
            },
            now=now,
        )

    allowed_set = set(allowed)
    stored = 0
    for raw_finding in raw_findings:
        host = normalise_host(raw_finding.host)
        if not host or host not in allowed_set:
            continue
        normalised = normalise(raw_finding, engagement_id=job.engagement_id)
        asset = upsert_asset(
            session,
            engagement_id=job.engagement_id,
            identity=normalised.asset_identity,
            host=normalised.host,
            port=normalised.port,
            service=normalised.service,
            now=now,
        )
        finding, reopened = merge_finding(
            session,
            engagement_id=job.engagement_id,
            run_id=job.run_id,
            asset=asset,
            normalised=normalised,
            now=now,
        )
        stored += 1
        if reopened:
            append_audit(
                session,
                actor="worker",
                action="finding_reopened",
                object_type="finding",
                object_id=str(finding.id),
                detail={"fingerprint": finding.fingerprint, "scanner": job.scanner},
                now=now,
            )

    job.state = JobState.SUCCEEDED
    job.finished_at = now
    job.error = None
    append_audit(
        session,
        actor="worker",
        action="scan_job_completed",
        object_type="scan_job",
        object_id=str(job.id),
        detail={
            "scanner": job.scanner,
            "host": job.host,
            "port": job.port,
            "findings_stored": stored,
            "findings_discarded": sum(1 for f in raw_findings) - stored,
        },
        now=now,
    )

    if run is not None:
        recompute_run_state(session, run, now=now)


def execute_pending_jobs_for_run(session: Session, run_id: uuid.UUID) -> int:
    """Synchronous execution used by ``execution_mode='inline'`` and the demo
    seed. It calls exactly the same worker function as RQ does."""

    job_ids = session.execute(
        select(ScanJob.id).where(ScanJob.run_id == run_id).order_by(ScanJob.enqueued_at)
    ).scalars().all()
    for job_id in job_ids:
        execute_job(session, job_id)
    return len(job_ids)


def findings_for_run(session: Session, run_id: uuid.UUID) -> list[Finding]:
    return (
        session.execute(select(Finding).where(Finding.run_id == run_id))
        .scalars()
        .all()
    )
