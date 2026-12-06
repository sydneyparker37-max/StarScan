"""Reconciliation: the database must not claim a scan is running when the queue
has no record of it.

A worker killed between taking an RQ job and committing its transaction leaves a
``running`` row with nothing behind it, and the run never closes. These tests
stand in for the queue, because the suite has no Redis, and assert the three
outcomes: a live job is left alone, a job the queue disowns is closed out, and an
unreadable queue concludes nothing.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.enums import (
    EngagementState,
    JobState,
    Profile,
    RunState,
    TargetKind,
    TargetState,
)
from app.jobs import enqueue_job_ids
from app.models import AuditLog, Engagement, EngagementTarget, ScanJob, Target
from app.reconcile import reconcile_stuck_jobs
from app.services import create_run


@pytest.fixture
def engagement(session):
    now = datetime.now(timezone.utc)
    target = Target(
        kind=TargetKind.DOMAIN,
        host="example.com",
        state=TargetState.VERIFIED,
        verified_at=now,
        verification_expires_at=now + timedelta(days=30),
    )
    engagement = Engagement(
        name="Reconcile",
        state=EngagementState.ACTIVE,
        allowed_profiles=["discovery", "tls"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=1),
        max_requests_per_second=2,
        authoriser_name="Ada Byron",
    )
    session.add_all([target, engagement])
    session.flush()
    session.add(EngagementTarget(engagement_id=engagement.id, target_id=target.id))
    session.flush()
    return engagement


@pytest.fixture(autouse=True)
def fake_queue(monkeypatch):
    monkeypatch.setattr(
        "app.services._enqueue",
        lambda job_ids: {str(job_id): f"scan-{job_id}" for job_id in job_ids},
    )


def one_job(session, engagement) -> tuple:
    run = create_run(
        session, engagement=engagement, profile=Profile.DISCOVERY, actor="operator"
    ).run
    job = session.execute(select(ScanJob).where(ScanJob.run_id == run.id)).scalars().one()
    return run, job


def running_job(session, engagement) -> tuple:
    run, job = one_job(session, engagement)
    job.state = JobState.RUNNING
    job.started_at = datetime.now(timezone.utc)
    session.flush()
    return run, job


def test_a_job_the_queue_still_owns_is_left_alone(session, engagement):
    run, job = running_job(session, engagement)

    report = reconcile_stuck_jobs(session, status_of=lambda _job: "started")

    assert report.checked == 1
    assert report.still_running == 1
    assert report.orphaned == 0
    assert job.state == JobState.RUNNING
    assert run.finished_at is None


def test_a_job_the_queue_has_forgotten_is_closed_out(session, engagement):
    run, job = running_job(session, engagement)

    report = reconcile_stuck_jobs(session, status_of=lambda _job: "gone")

    assert report.orphaned == 1
    assert report.runs_recomputed == 1
    assert job.state == JobState.FAILED
    assert job.error.startswith("JOB_ORPHANED")
    assert "gone" in job.error
    assert job.finished_at is not None
    assert run.state == RunState.PARTIAL
    assert run.finished_at is not None

    audit = session.execute(
        select(AuditLog).where(AuditLog.action == "scan_job_reconciled")
    ).scalars().all()
    assert len(audit) == 1
    assert audit[0].detail["queue_status"] == "gone"


def test_a_scan_that_finished_in_the_queue_but_not_in_the_database_is_closed_out(
    session, engagement
):
    """The crash window after the scanner returns, before the commit lands."""

    run, job = running_job(session, engagement)

    report = reconcile_stuck_jobs(session, status_of=lambda _job: "finished")

    assert report.orphaned == 1
    assert "finished" in job.error
    assert job.state == JobState.FAILED


def test_a_job_that_never_reached_the_queue_is_closed_out(session, engagement):
    run, job = one_job(session, engagement)
    job.rq_job_id = None
    session.flush()

    def never_called(_job):  # pragma: no cover - the assertion is the point
        raise AssertionError("the queue was consulted for a job that has no queue id")

    report = reconcile_stuck_jobs(session, status_of=never_called)

    assert report.orphaned == 1
    assert "never reached the queue" in job.error
    assert job.state == JobState.FAILED


def test_an_unreadable_queue_concludes_nothing(session, engagement):
    """Redis down must not be mistaken for "every running scan is dead"."""

    run, job = running_job(session, engagement)

    def broken(_job):
        raise ConnectionError("redis is unreachable")

    report = reconcile_stuck_jobs(session, status_of=broken)

    assert report.unresolved == 1
    assert report.orphaned == 0
    assert job.state == JobState.RUNNING


def test_the_queue_timeout_outlives_the_scanner_budget(monkeypatch, settings):
    """RQ must not kill a scan that is still inside its own timeout."""

    captured: dict = {}

    class RecordingQueue:
        def enqueue(self, *args, **kwargs):
            captured.update(kwargs)

            class RqJob:
                id = "scan-abc"

            return RqJob()

    monkeypatch.setattr("app.jobs.get_queue", lambda: RecordingQueue())
    monkeypatch.setattr(settings, "scanner_timeout_seconds", 900)

    mapping = enqueue_job_ids([uuid.UUID(int=1)])

    assert captured["job_timeout"] > settings.scanner_timeout_seconds
    assert captured["job_id"] == "scan-00000000-0000-0000-0000-000000000001"
    assert mapping["00000000-0000-0000-0000-000000000001"] == "scan-abc"


def test_reconcile_requires_the_operator_token(client):
    assert client.post("/api/admin/reconcile").status_code == 401


def test_the_operator_endpoint_closes_out_what_the_queue_has_lost(
    client, auth, session, engagement, monkeypatch
):
    run, job = running_job(session, engagement)
    monkeypatch.setattr("app.reconcile.queue_status", lambda _job: "gone")

    response = client.post("/api/admin/reconcile", headers=auth)

    assert response.status_code == 200
    assert response.json()["reconcile"]["orphaned"] == 1
    assert job.state == JobState.FAILED
