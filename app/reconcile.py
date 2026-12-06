"""Bring the database's view of a job back in line with the queue's.

RQ keeps its own record of every job in Redis; ``scan_jobs`` keeps another. The
two agree unless a worker dies at the wrong moment - SIGKILL, OOM, a container
rescheduled mid-scan - which leaves a row saying ``running`` with nothing behind
it. :func:`app.jobs.recompute_run_state` then keeps the run ``running`` for ever:
the dashboard shows a scan that ended hours ago, and the run never closes.

Nothing else compares the two stores, so nothing else notices. This module is
that comparison, and it is safe to run while workers are busy: a job is only
closed out when the queue says it is not live, and a queue that cannot be read
at all concludes nothing.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.enums import JobState
from app.jobs import get_redis, recompute_run_state
from app.models import ScanJob, ScanRun

logger = logging.getLogger(__name__)

ORPHAN_PREFIX = "JOB_ORPHANED"

# RQ statuses that mean a worker still holds the job, or will when it is free.
_LIVE_STATUSES = frozenset({"queued", "started", "deferred", "scheduled"})


@dataclass
class ReconcileReport:
    checked: int = 0
    still_running: int = 0
    unresolved: int = 0
    orphaned: int = 0
    runs_recomputed: int = 0

    def to_dict(self) -> dict:
        return {
            "checked": self.checked,
            "still_running": self.still_running,
            "unresolved": self.unresolved,
            "orphaned": self.orphaned,
            "runs_recomputed": self.runs_recomputed,
        }


def queue_status(job: ScanJob) -> str:
    """The queue's opinion of one job, lower-cased.

    A job id the queue has no record of is a real answer ("gone"). Any other
    failure - Redis unreachable, a corrupt payload - is raised to the caller,
    which treats it as no answer at all rather than as evidence of a dead job.
    """

    from rq.exceptions import NoSuchJobError
    from rq.job import Job as RQJob

    if not job.rq_job_id:
        return "never_enqueued"
    try:
        rq_job = RQJob.fetch(job.rq_job_id, connection=get_redis())
    except NoSuchJobError:
        return "gone"
    status = rq_job.get_status(refresh=True)
    return str(getattr(status, "value", status)).lower()


def _close_out(
    session: Session,
    job: ScanJob,
    *,
    status: str,
    moment: datetime,
    actor: str,
) -> None:
    reason = (
        "the job never reached the queue"
        if status == "never_enqueued"
        else f"the queue reports '{status}'"
    )
    job.state = JobState.FAILED
    job.error = f"{ORPHAN_PREFIX}: {reason}, but no result was recorded"
    job.finished_at = moment
    append_audit(
        session,
        actor=actor,
        action="scan_job_reconciled",
        object_type="scan_job",
        object_id=str(job.id),
        detail={
            "queue_status": status,
            "scanner": job.scanner,
            "host": job.host,
            "port": job.port,
            "started_at": job.started_at.astimezone(timezone.utc).isoformat()
            if job.started_at
            else None,
        },
        now=moment,
    )


def reconcile_stuck_jobs(
    session: Session,
    *,
    actor: str = "worker",
    status_of=None,
    now: datetime | None = None,
) -> ReconcileReport:
    """Close out jobs the queue no longer owns, then settle their runs."""

    moment = now or datetime.now(timezone.utc)
    status_of = status_of or queue_status
    candidates = session.execute(
        select(ScanJob)
        .where(ScanJob.state.in_((JobState.RUNNING, JobState.QUEUED)))
        .order_by(ScanJob.enqueued_at)
    ).scalars().all()

    report = ReconcileReport(checked=len(candidates))
    touched: dict[uuid.UUID, ScanRun] = {}

    for job in candidates:
        if job.state == JobState.QUEUED:
            if job.rq_job_id:
                # The queue owns it: waiting in a queue is not being stuck. Only
                # a `queued` row that never got an id is evidence of a lost
                # enqueue, which is exactly the crash window after the commit.
                continue
            status = "never_enqueued"
        else:
            try:
                status = status_of(job)
            except Exception as exc:
                report.unresolved += 1
                logger.warning("queue status unavailable for scan job %s: %s", job.id, exc)
                continue
            if status in _LIVE_STATUSES:
                report.still_running += 1
                continue

        _close_out(session, job, status=status, moment=moment, actor=actor)
        report.orphaned += 1
        if job.run_id not in touched:
            run = session.get(ScanRun, job.run_id)
            if run is not None:
                touched[job.run_id] = run

    for run in touched.values():
        recompute_run_state(session, run, now=moment)
        report.runs_recomputed += 1

    session.flush()
    return report
