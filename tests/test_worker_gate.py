"""Enforcement in the worker: the job payload is never trusted."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.enums import (
    Category,
    Confidence,
    EngagementState,
    FindingStatus,
    JobState,
    Profile,
    Severity,
    TargetKind,
    TargetState,
)
from app.jobs import execute_job
from app.models import (
    AuditLog,
    Engagement,
    EngagementTarget,
    Finding,
    ScanJob,
    ScanRun,
    Target,
)
from app.normalise import normalise
from app.pipeline import merge_finding, upsert_asset
from app.scanners.base import RawFinding
from app.scanners.stub import StubScanner
from app.services import create_run


@pytest.fixture
def fixture_rows(session):
    now = datetime.now(timezone.utc)
    target = Target(
        kind=TargetKind.DOMAIN,
        host="example.com",
        state=TargetState.VERIFIED,
        verification_method=None,
        verified_at=now,
        verification_expires_at=now + timedelta(days=30),
    )
    engagement = Engagement(
        name="Worker gate",
        state=EngagementState.ACTIVE,
        allowed_profiles=["discovery", "tls", "web-passive"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=1),
        max_requests_per_second=2,
        authoriser_name="Ada Byron",
    )
    session.add_all([target, engagement])
    session.flush()
    session.add(EngagementTarget(engagement_id=engagement.id, target_id=target.id))
    session.flush()
    return engagement, target


@pytest.fixture(autouse=True)
def fake_queue(monkeypatch):
    monkeypatch.setattr(
        "app.services._enqueue",
        lambda job_ids: {str(job_id): f"rq-{job_id}" for job_id in job_ids},
    )


def enqueue(session, engagement) -> ScanRun:
    result = create_run(session, engagement=engagement, profile=Profile.DISCOVERY, actor="operator")
    return result.run


def jobs_of(session, run) -> list[ScanJob]:
    return session.execute(select(ScanJob).where(ScanJob.run_id == run.id)).scalars().all()


def audit_actions(session) -> list[str]:
    return [
        row.action
        for row in session.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
    ]


def test_worker_refuses_after_the_engagement_is_suspended(session, fixture_rows):
    engagement, _ = fixture_rows
    run = enqueue(session, engagement)
    job = jobs_of(session, run)[0]

    engagement.state = EngagementState.SUSPENDED
    session.flush()

    execute_job(session, job.id)
    session.flush()

    assert job.state == JobState.BLOCKED
    assert "ENGAGEMENT_NOT_ACTIVE" in job.error
    assert run.state.value == "blocked"

    blocked = session.execute(
        select(AuditLog).where(AuditLog.action == "scope_violation_blocked")
    ).scalars().all()
    assert blocked[0].detail["stage"] == "worker_pre_scan"
    assert blocked[0].detail["violation"]["code"] == "ENGAGEMENT_NOT_ACTIVE"


def test_worker_refuses_a_forged_job_payload(session, fixture_rows):
    """A job row pointing at a host nobody verified must not run."""

    engagement, _ = fixture_rows
    run = enqueue(session, engagement)
    original = jobs_of(session, run)[0]

    forged = ScanJob(
        run_id=run.id,
        engagement_id=engagement.id,
        scanner="stub",
        host="victim.example.net",
        port=443,
        profile=Profile.TLS,
        state=JobState.QUEUED,
    )
    session.add(forged)
    session.flush()

    execute_job(session, forged.id)
    session.flush()

    assert forged.state == JobState.BLOCKED
    assert "HOST_NOT_IN_SCOPE" in forged.error

    # The legitimate job is unaffected.
    execute_job(session, original.id)
    assert original.state == JobState.SUCCEEDED


def test_post_scan_filter_discards_off_scope_hosts(session, fixture_rows, monkeypatch):
    """A scanner that follows a redirect and reports a third-party host must not
    get that host stored (design doc 4.3, point 3)."""

    engagement, _ = fixture_rows

    class OffScopeScanner(StubScanner):
        def parse(self, raw):
            findings = super().parse(raw)
            findings.append(
                RawFinding(
                    title="Missing security headers on a redirect target",
                    category=Category.WEB,
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    host="cdn.thirdparty.net",
                    port=443,
                    service="https",
                    locator="/",
                    source_scanner="stub",
                    source_ref="headers",
                    evidence={"note": "off-scope host"},
                )
            )
            return findings

    monkeypatch.setattr("app.jobs.get_scanner", lambda name: OffScopeScanner())

    run = enqueue(session, engagement)
    job = jobs_of(session, run)[0]
    execute_job(session, job.id)
    session.flush()

    titles = [finding.title for finding in session.execute(select(Finding)).scalars().all()]
    assert "Missing security headers on a redirect target" not in titles
    assert job.state == JobState.SUCCEEDED

    post_scan = session.execute(
        select(AuditLog).where(
            AuditLog.action == "scope_violation_blocked",
            AuditLog.detail["stage"].astext == "post_scan_filter",
        )
    ).scalars().all()
    assert post_scan
    assert post_scan[0].detail["discarded_hosts"][0]["host"] == "cdn.thirdparty.net"


def test_kill_switch_stops_a_queued_job(session, fixture_rows):
    from app.killswitch import set_kill_switch

    engagement, _ = fixture_rows
    run = enqueue(session, engagement)
    job = jobs_of(session, run)[0]

    set_kill_switch(session, engaged=True, actor="operator", reason="stop everything")
    session.flush()

    execute_job(session, job.id)
    session.flush()

    assert job.state == JobState.FAILED
    assert "KILL_SWITCH" in job.error
    assert run.state.value == "cancelled"
    assert "scan_job_blocked_kill_switch" in audit_actions(session)


def test_a_job_already_finished_is_not_run_twice(session, fixture_rows):
    engagement, _ = fixture_rows
    run = enqueue(session, engagement)
    job = jobs_of(session, run)[0]
    execute_job(session, job.id)
    session.flush()

    before = len(session.execute(select(Finding)).scalars().all())
    execute_job(session, job.id)
    session.flush()
    after = len(session.execute(select(Finding)).scalars().all())

    assert before == after == 1


def test_two_scanners_merge_into_one_finding(session, fixture_rows):
    engagement, _ = fixture_rows
    now = datetime.now(timezone.utc)
    asset = upsert_asset(
        session,
        engagement_id=engagement.id,
        identity="example.com:443:https",
        host="example.com",
        port=443,
        service="https",
        now=now,
    )

    def raw(scanner: str, source_ref: str) -> RawFinding:
        return RawFinding(
            title="TLS 1.0 enabled",
            category=Category.TLS,
            severity=Severity.MEDIUM,
            confidence=Confidence.TENTATIVE if scanner == "nmap" else Confidence.CERTAIN,
            host="example.com",
            port=443,
            service="https",
            locator="https://example.com/",
            cwe_ids=["CWE-327"],
            source_scanner=scanner,
            source_ref=source_ref,
            evidence={"scanner": scanner},
            remediation={"summary": "Disable TLS 1.0", "verification": "re-run the tls profile"},
        )

    first, reopened = merge_finding(
        session,
        engagement_id=engagement.id,
        run_id=None,
        asset=asset,
        normalised=normalise(raw("testssl", "tls1_0"), engagement_id=engagement.id),
        now=now,
    )
    second, _ = merge_finding(
        session,
        engagement_id=engagement.id,
        run_id=None,
        asset=asset,
        normalised=normalise(raw("nmap", "ssl-enum-ciphers"), engagement_id=engagement.id),
        now=now,
    )

    assert first.id == second.id
    assert not reopened
    assert second.raw["sources"] == ["nmap", "testssl"]
    assert second.confidence == Confidence.CERTAIN  # highest confidence wins
    rows = session.execute(select(Finding)).scalars().all()
    assert len(rows) == 1


def test_a_fixed_finding_reopens_when_it_reappears(session, fixture_rows):
    engagement, _ = fixture_rows
    now = datetime.now(timezone.utc)
    asset = upsert_asset(
        session,
        engagement_id=engagement.id,
        identity="example.com:443:https",
        host="example.com",
        port=443,
        service="https",
        now=now,
    )
    finding_raw = RawFinding(
        title="TLS 1.0 enabled",
        category=Category.TLS,
        severity=Severity.MEDIUM,
        confidence=Confidence.FIRM,
        host="example.com",
        port=443,
        service="https",
        locator="https://example.com/",
        cwe_ids=["CWE-327"],
        source_scanner="testssl",
        source_ref="tls1_0",
    )
    normalised = normalise(finding_raw, engagement_id=engagement.id)
    finding, _ = merge_finding(
        session, engagement_id=engagement.id, run_id=None, asset=asset, normalised=normalised, now=now
    )
    finding.status = FindingStatus.FIXED
    session.flush()

    again, reopened = merge_finding(
        session,
        engagement_id=engagement.id,
        run_id=None,
        asset=asset,
        normalised=normalised,
        now=now + timedelta(days=1),
    )
    assert reopened
    assert again.status == FindingStatus.OPEN
