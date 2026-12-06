"""Run-scoped reporting: a run reports what it saw, and what changed.

``findings.run_id`` is first discovery only, so without observations a finding
that persists disappears from every later run's report. These tests pin the
delta contract: new, persisting, and no longer seen.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.enums import (
    Category,
    Confidence,
    EngagementState,
    Profile,
    RunState,
    Severity,
    TargetKind,
    TargetState,
)
from app.models import (
    Engagement,
    EngagementTarget,
    Finding,
    FindingObservation,
    ScanRun,
    Target,
)
from app.normalise import normalise
from app.pipeline import merge_finding, run_findings, upsert_asset
from app.scanners.base import RawFinding


@pytest.fixture
def run_pair(session):
    now = datetime.now(timezone.utc)
    target = Target(
        kind=TargetKind.DOMAIN,
        host="example.com",
        state=TargetState.VERIFIED,
        verified_at=now,
        verification_expires_at=now + timedelta(days=30),
    )
    engagement = Engagement(
        name="Run deltas",
        state=EngagementState.ACTIVE,
        allowed_profiles=["tls"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=1),
        max_requests_per_second=2,
        authoriser_name="Ada Byron",
    )
    session.add_all([target, engagement])
    session.flush()
    session.add(EngagementTarget(engagement_id=engagement.id, target_id=target.id))
    first = ScanRun(
        engagement_id=engagement.id,
        profile=Profile.TLS,
        requested_by="operator",
        created_at=now - timedelta(hours=2),
    )
    second = ScanRun(
        engagement_id=engagement.id,
        profile=Profile.TLS,
        requested_by="operator",
        created_at=now - timedelta(hours=1),
    )
    session.add_all([first, second])
    session.flush()
    return engagement, first, second


def observe(session, engagement, run, *, title="TLS 1.0 offered", locator="/a"):
    raw = RawFinding(
        title=title,
        category=Category.TLS,
        severity=Severity.LOW,
        confidence=Confidence.FIRM,
        host="example.com",
        source_scanner="testssl",
        port=443,
        service="https",
        locator=locator,
        source_ref=title,
    )
    normalised = normalise(raw, engagement_id=engagement.id)
    asset = upsert_asset(
        session,
        engagement_id=engagement.id,
        identity=normalised.asset_identity,
        host=normalised.host,
        port=normalised.port,
        service=normalised.service,
    )
    finding, _ = merge_finding(
        session,
        engagement_id=engagement.id,
        run_id=run.id,
        asset=asset,
        normalised=normalised,
    )
    return finding


def test_a_repeat_finding_is_reported_against_the_later_run(session, run_pair):
    engagement, first, second = run_pair
    finding = observe(session, engagement, first)
    again = observe(session, engagement, second)

    assert again.id == finding.id
    # First discovery is history and must not be rewritten.
    assert finding.run_id == first.id

    result = run_findings(session, second)
    assert [(row.finding.id, row.delta) for row in result.observed] == [
        (finding.id, "persisting")
    ]
    assert result.baseline_run_id == first.id
    assert result.counts == {"new": 0, "persisting": 1, "fixed": 0}


def test_the_first_run_reports_everything_as_new(session, run_pair):
    engagement, first, _ = run_pair
    finding = observe(session, engagement, first)

    result = run_findings(session, first)
    assert result.baseline_run_id is None
    assert [(row.finding.id, row.delta) for row in result.observed] == [
        (finding.id, "new")
    ]
    assert result.counts == {"new": 1, "persisting": 0, "fixed": 0}


def test_a_finding_the_next_run_did_not_see_is_listed_separately(session, run_pair):
    engagement, first, second = run_pair
    kept = observe(session, engagement, first, title="TLS 1.0 offered", locator="/a")
    gone = observe(session, engagement, first, title="3DES offered", locator="/b")
    observe(session, engagement, second, title="TLS 1.0 offered", locator="/a")

    result = run_findings(session, second)
    assert {row.finding.id for row in result.observed} == {kept.id}
    assert [(row.finding.id, row.delta) for row in result.fixed] == [
        (gone.id, "fixed")
    ]
    assert result.counts == {"new": 0, "persisting": 1, "fixed": 1}

    # Nothing is auto-closed: absence from one scan is not proof of a fix.
    session.refresh(gone)
    assert gone.status.value == "open"


def test_two_scanners_in_one_run_record_one_observation(session, run_pair):
    engagement, first, _ = run_pair
    finding = observe(session, engagement, first)
    observe(session, engagement, first)

    observations = session.execute(
        select(func.count()).select_from(FindingObservation).where(
            FindingObservation.run_id == first.id
        )
    ).scalar_one()
    assert observations == 1

    result = run_findings(session, first)
    assert len(result.observed) == 1
    assert finding.id == result.observed[0].finding.id


def test_a_blocked_run_between_two_real_runs_is_not_the_baseline(session, run_pair):
    engagement, first, second = run_pair
    blocked = ScanRun(
        engagement_id=engagement.id,
        profile=Profile.TLS,
        state=RunState.BLOCKED,
        requested_by="operator",
        error="SCOPE_VIOLATION: engagement not active",
        created_at=first.created_at + timedelta(minutes=30),
    )
    session.add(blocked)
    session.flush()

    finding = observe(session, engagement, first)
    observe(session, engagement, second)

    assert session.execute(
        select(FindingObservation).where(FindingObservation.run_id == blocked.id)
    ).first() is None

    result = run_findings(session, second)
    assert result.baseline_run_id == first.id
    assert [(row.finding.id, row.delta) for row in result.observed] == [
        (finding.id, "persisting")
    ]
    assert result.counts == {"new": 0, "persisting": 1, "fixed": 0}


def test_a_second_run_does_not_change_the_first_runs_report(session, run_pair):
    engagement, first, second = run_pair
    observe(session, engagement, first)
    observe(session, engagement, second)

    first_result = run_findings(session, first)
    assert first_result.counts == {"new": 1, "persisting": 0, "fixed": 0}
    assert first_result.baseline_run_id is None

    # The finding row exists once; it is the observation table that scopes it
    # to each run.
    assert session.execute(select(func.count()).select_from(Finding)).scalar_one() == 1
