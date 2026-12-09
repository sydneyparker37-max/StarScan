"""Queue plumbing: enqueue helper and worker-side execution.

Scope is *never* taken from the job payload. ``run_scan_job`` re-reads the
engagement from the database and re-runs the gate before it does anything else
(design doc 4.3, point 2).
"""

from __future__ import annotations

import logging
import time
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
from app.models import Finding, FindingObservation, ScanJob, ScanRun
from app.normalise import normalise, normalise_host
from app.pipeline import merge_finding, upsert_asset
from app.ratelimit import build_limiter
from app.scanners import get_scanner
from app.scanners.base import Asset
from app.resolution import resolve_addresses
from app.scanners.process import ScannerAborted
from app.scope import (
    ScopeViolation,
    assert_in_scope,
    load_scope,
    pin_resolved_address,
    select_in_scope_hosts,
)

logger = logging.getLogger(__name__)

# The kill switch lives in the database, so a running scanner polls it through a
# cache: this is the longest the runner can be blind to an operator's stop.
KILL_SWITCH_POLL_SECONDS = 2.0


def get_redis():
    import redis

    return redis.Redis.from_url(get_settings().redis_url)


def get_queue():
    from rq import Queue

    settings = get_settings()
    return Queue(settings.queue_name, connection=get_redis())


def enqueue_job_ids(job_ids: list[uuid.UUID]) -> dict[str, str]:
    """Push jobs to RQ. Returns the rq job id per scan job id."""

    settings = get_settings()
    queue = get_queue()
    # RQ kills a job that outlives job_timeout, so the queue's budget has to be
    # the larger of the two: at 600s against a 900s scanner budget the queue
    # killed scans that were still inside their own timeout, leaving the row
    # `running` with nothing behind it.
    job_timeout = max(60, int(settings.scanner_timeout_seconds) + 120)
    mapping: dict[str, str] = {}
    for job_id in job_ids:
        rq_job = queue.enqueue(
            "app.jobs.run_scan_job",
            str(job_id),
            job_id=f"scan-{job_id}",
            job_timeout=job_timeout,
            result_ttl=3600,
            failure_ttl=86400,
        )
        mapping[str(job_id)] = rq_job.id
    return mapping


def _terminal(state: JobState) -> bool:
    return state in (JobState.SUCCEEDED, JobState.FAILED, JobState.BLOCKED)


def kill_switch_probe(interval: float = KILL_SWITCH_POLL_SECONDS):
    """A cheap ``should_abort`` for a scanner that is already running.

    It is called from the process runner's poll loop, so it opens its own short
    session instead of touching the job's: the job's session must not be reused
    while a subprocess is draining. The answer is cached for ``interval`` seconds
    because every read is a database round trip.
    """

    state = {"checked": float("-inf"), "engaged": False}

    def probe() -> bool:
        moment = time.monotonic()
        if moment - state["checked"] < interval:
            return bool(state["engaged"])
        state["checked"] = moment
        with session_scope() as session:
            state["engaged"] = read_kill_switch(session).engaged
        return bool(state["engaged"])

    return probe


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
    stage = "worker_pre_scan"
    try:
        scope = load_scope(session, job.engagement_id)
        assert_in_scope(scope, job.host, job.port, job.profile, now=now)
        # The name check above authorises a name; this authorises an address, and
        # the scan is pinned to it so DNS cannot move it afterwards.
        stage = "worker_resolution"
        addresses = resolve_addresses(job.host, port=job.port)
        pinned = pin_resolved_address(scope, job.host, addresses)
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
                "stage": stage,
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

    # Enforcement point 2b: the switch is re-read while the tool runs, so an
    # operator who engages it mid-scan stops that scan rather than the next one.
    probe = kill_switch_probe()
    # The ceiling belongs to the engagement, not to this job: the limiter is
    # keyed by engagement_id, so every worker shares one bucket and one slot set.
    limiter = build_limiter(job.engagement_id, scope.max_requests_per_second)
    try:
        plan = scanner.preflight(
            Asset(host=job.host, port=job.port, service=job.service), job.profile
        )
        # The address comes from the gate. The rate is this process's share of
        # the engagement ceiling (ceiling // concurrency cap), so a second worker
        # adds capacity without adding traffic. The scanner never resolves the
        # name itself.
        plan = replace(
            plan,
            max_requests_per_second=limiter.ceiling.per_process_rate,
            pinned_address=pinned,
        )
        raw = scanner.run(plan, should_abort=probe, limiter=limiter)
        raw_findings = scanner.parse(raw)
    except ScannerAborted as exc:
        # A partial scan is not a result: store nothing, and close the run as
        # cancelled so it is not mistaken for a scan that found nothing.
        logger.warning("scan job %s interrupted by the kill switch: %s", job.id, exc)
        stopped = datetime.now(timezone.utc)
        job.state = JobState.FAILED
        job.error = f"KILL_SWITCH: {exc}"
        job.finished_at = stopped
        if run is not None:
            run.state = RunState.CANCELLED
            run.error = job.error
            run.finished_at = stopped
        append_audit(
            session,
            actor="worker",
            action="scan_job_aborted_kill_switch",
            object_type="scan_job",
            object_id=str(job.id),
            detail={
                "scanner": job.scanner,
                "host": job.host,
                "port": job.port,
                "detail": str(exc),
            },
            now=stopped,
        )
        return
    except Exception as exc:  # a scanner crash must not lose the rest of the run
        logger.exception("scanner %s failed on %s", job.scanner, job.host)
        failed_at = datetime.now(timezone.utc)
        job.state = JobState.FAILED
        job.error = f"SCANNER_ERROR: {type(exc).__name__}: {exc}"
        job.finished_at = failed_at
        if run is not None:
            recompute_run_state(session, run, now=failed_at)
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

    finished = datetime.now(timezone.utc)
    job.state = JobState.SUCCEEDED
    job.finished_at = finished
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
            "resolved_addresses": list(addresses),
            "pinned_address": pinned,
            "findings_stored": stored,
            "findings_discarded": sum(1 for f in raw_findings) - stored,
            "rate_ceiling": scope.max_requests_per_second,
            "per_process_rate": plan.max_requests_per_second,
            "concurrency_cap": limiter.ceiling.max_concurrent,
        },
        now=finished,
    )

    if run is not None:
        recompute_run_state(session, run, now=finished)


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
    """Findings this run observed, not only the ones it discovered first."""

    return (
        session.execute(
            select(Finding)
            .join(FindingObservation, FindingObservation.finding_id == Finding.id)
            .where(FindingObservation.run_id == run_id)
        )
        .scalars()
        .all()
    )
