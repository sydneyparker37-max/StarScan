"""The client-facing report and its coverage statement.

The point of these tests is the failure mode the report exists to prevent: an
incomplete run presented as a full assessment, or an empty finding list read as
a clean bill of health. The coverage status is therefore derived from job states
and asserted for each of them.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.enums import (
    JobState,
    RunState,
    TargetKind,
    TargetState,
    VerificationMethod,
)
from app.jobs import execute_job
from app.models import ScanJob, Target
from app.report import ABSENCE_NOTE, build_coverage


# --------------------------------------------------------------------------- #
# Unit: the statement is a function of the run's own job states
# --------------------------------------------------------------------------- #


def _job(state, *, scanner="nmap", host="example.com", port=None, error=None):
    return SimpleNamespace(
        scanner=scanner, host=host, port=port, state=state, error=error
    )


def _run(state="complete", profile="discovery"):
    return SimpleNamespace(state=state, profile=profile)


def test_complete_coverage_names_what_ran():
    statement = build_coverage(
        _run(), [_job(JobState.SUCCEEDED), _job(JobState.SUCCEEDED, scanner="testssl", port=443)]
    )

    assert statement.status == "complete"
    assert statement.complete is True
    assert statement.jobs_total == 2
    assert statement.jobs_succeeded == 2
    assert statement.not_tested == ()
    assert "nmap on example.com: completed" in statement.tested
    assert "testssl on example.com:443: completed" in statement.tested
    assert "Complete coverage" in statement.headline


def test_a_failed_check_is_named_as_not_tested_and_never_complete():
    statement = build_coverage(
        _run(state="partial"),
        [
            _job(JobState.SUCCEEDED),
            _job(
                JobState.FAILED,
                scanner="testssl",
                port=443,
                error="SCANNER_UNAVAILABLE: testssl is not installed",
            ),
        ],
    )

    assert statement.status == "partial"
    assert statement.complete is False
    assert statement.jobs_failed == 1
    assert len(statement.not_tested) == 1
    assert "testssl on example.com:443: failed" in statement.not_tested[0]
    assert "SCANNER_UNAVAILABLE" in statement.not_tested[0]
    assert "not a complete assessment" in statement.headline.lower()
    assert "not as clean" in statement.summary


def test_a_refused_run_states_that_nothing_was_sent():
    statement = build_coverage(
        _run(state="blocked"), [_job(JobState.BLOCKED, error="ENGAGEMENT_NOT_ACTIVE: suspended")]
    )

    assert statement.status == "blocked"
    assert statement.tested == ()
    assert statement.jobs_blocked == 1
    assert "refused" in statement.headline.lower()
    assert "no traffic reached the target" in statement.summary


def test_a_run_with_no_jobs_is_not_an_assessment():
    statement = build_coverage(_run(state="failed"), [])

    assert statement.status == "not_run"
    assert statement.jobs_total == 0
    assert statement.tested == ()
    assert statement.not_tested == ()
    assert "nothing was tested" in statement.summary


def test_a_queued_run_is_a_snapshot_not_a_result():
    statement = build_coverage(_run(state="running"), [_job(JobState.RUNNING)])

    assert statement.status == "in_progress"
    assert statement.jobs_pending == 1
    assert statement.complete is False
    assert "snapshot" in statement.headline.lower()


def test_a_cancelled_run_is_partial_and_says_it_was_stopped():
    statement = build_coverage(
        _run(state="cancelled"), [_job(JobState.FAILED, error="KILL_SWITCH: stopped")]
    )

    assert statement.status == "partial"
    assert "stopped" in statement.summary
    assert "not as clean" in statement.summary


def test_profiles_authorised_but_not_run_are_named():
    statement = build_coverage(
        _run(profile="discovery"),
        [_job(JobState.SUCCEEDED)],
        allowed_profiles=["discovery", "tls"],
    )

    assert statement.profiles_covered == ("discovery",)
    assert statement.profiles_not_covered == ("tls",)
    assert statement.to_dict()["profiles_not_covered"] == ["tls"]


def test_the_statement_carries_the_standing_limitations():
    statement = build_coverage(_run(), [_job(JobState.SUCCEEDED)])

    assert ABSENCE_NOTE in statement.limitations
    assert any("does not exploit" in line for line in statement.limitations)
    assert statement.to_dict()["limitations"] == list(statement.limitations)


# --------------------------------------------------------------------------- #
# Integration: the report endpoint and page over a real run
# --------------------------------------------------------------------------- #


@pytest.fixture
def queue(monkeypatch):
    calls: list[list[uuid.UUID]] = []

    def _fake(job_ids):
        calls.append(list(job_ids))
        return {str(job_id): f"rq-{job_id}" for job_id in job_ids}

    monkeypatch.setattr("app.services._enqueue", _fake)
    return calls


def _verified_target(session, host: str = "example.com") -> Target:
    now = datetime.now(timezone.utc)
    target = Target(
        kind=TargetKind.DOMAIN,
        host=host,
        state=TargetState.VERIFIED,
        verification_method=VerificationMethod.DNS_TXT,
        verified_at=now,
        verification_expires_at=now + timedelta(days=30),
    )
    session.add(target)
    session.flush()
    return target


def _engagement(client, auth, target_id, profiles=("discovery",)) -> str:
    now = datetime.now(timezone.utc)
    response = client.post(
        "/api/engagements",
        json={
            "name": "Client report engagement",
            "target_ids": [str(target_id)],
            "allowed_profiles": list(profiles),
            "not_before": now.isoformat(),
            "not_after": (now + timedelta(days=7)).isoformat(),
            "authoriser_name": "Ada Byron",
            "authorisation_ref": "AUTH-2026-009",
            "max_requests_per_second": 3,
        },
        headers=auth,
    )
    assert response.status_code == 201, response.text
    engagement_id = response.json()["engagement"]["id"]
    activated = client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)
    assert activated.status_code == 200, activated.text
    return engagement_id


def _enqueue(client, auth, engagement_id, profile="discovery") -> str:
    response = client.post(
        f"/api/engagements/{engagement_id}/runs",
        json={"profile": profile},
        headers=auth,
    )
    assert response.status_code == 201, response.text
    return response.json()["run"]["id"]


def _execute(session, run_id: str) -> list[ScanJob]:
    jobs = session.execute(
        select(ScanJob).where(ScanJob.run_id == uuid.UUID(run_id))
    ).scalars().all()
    for job in jobs:
        execute_job(session, job.id)
    session.flush()
    return jobs


def test_a_complete_run_reports_full_coverage_and_its_findings(client, auth, session, queue):
    target = _verified_target(session)
    engagement_id = _engagement(client, auth, target.id)
    run_id = _enqueue(client, auth, engagement_id)
    _execute(session, run_id)

    report = client.get(f"/api/runs/{run_id}/report").json()["report"]

    assert report["report_version"].startswith("starscan-report:")
    assert report["coverage"]["status"] == "complete"
    assert report["coverage"]["complete"] is True
    assert report["coverage"]["jobs"] == {
        "total": 1,
        "succeeded": 1,
        "failed": 0,
        "blocked": 0,
        "pending": 0,
    }
    assert report["coverage"]["not_tested"] == []
    assert "nmap on example.com: completed" in report["coverage"]["tested"]

    # The authorisation record travels with the report, so the client can see
    # whose authorisation the work rested on.
    assert report["authorisation"]["verified_hosts"] == ["example.com"]
    assert report["authorisation"]["verification_current"] is True
    assert report["engagement"]["authoriser_name"] == "Ada Byron"
    assert report["engagement"]["authorisation_ref"] == "AUTH-2026-009"
    assert report["engagement"]["max_requests_per_second"] == 3

    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["title"] == "Host responds to discovery"
    assert finding["delta"] == "new"
    assert finding["remediation"]["verification"]
    assert "1 finding reported across 1 completed check" in report["executive_summary"]

    assert ABSENCE_NOTE in report["limitations"]


def test_the_report_page_puts_the_coverage_statement_before_the_findings(
    client, auth, session, queue
):
    target = _verified_target(session)
    engagement_id = _engagement(client, auth, target.id)
    run_id = _enqueue(client, auth, engagement_id)
    _execute(session, run_id)

    page = client.get(f"/runs/{run_id}/report")
    assert page.status_code == 200
    assert "Coverage statement" in page.text
    assert "Complete coverage" in page.text
    assert "What was not tested" in page.text
    assert "How to prove it is fixed" in page.text
    assert page.text.index("Coverage statement") < page.text.index("<h2>Findings</h2>")

    # The internal run page points at the client deliverable.
    run_page = client.get(f"/runs/{run_id}")
    assert f"/runs/{run_id}/report" in run_page.text


def test_a_failed_scanner_makes_the_client_report_openly_partial(
    client, auth, session, queue, monkeypatch
):
    # A deployment missing one of the two tools: nmap still scans, testssl does
    # not, and the report has to say that rather than present a thinner result.
    monkeypatch.setattr(
        "app.scanners.testssl.TestsslScanner.available", lambda self: False
    )
    target = _verified_target(session)
    engagement_id = _engagement(client, auth, target.id, profiles=("tls",))
    run_id = _enqueue(client, auth, engagement_id, profile="tls")
    _execute(session, run_id)

    report = client.get(f"/api/runs/{run_id}/report").json()["report"]

    assert report["coverage"]["status"] == "partial"
    assert report["coverage"]["complete"] is False
    assert report["coverage"]["jobs"]["succeeded"] == 1
    assert report["coverage"]["jobs"]["failed"] == 1
    assert any("testssl" in line for line in report["coverage"]["not_tested"])
    assert "not a complete assessment" in report["executive_summary"]
    assert "not a complete assessment" in report["coverage"]["headline"].lower()

    page = client.get(f"/runs/{run_id}/report")
    assert page.status_code == 200
    assert "Partial coverage" in page.text
    assert "SCANNER_UNAVAILABLE" in page.text


def test_a_blocked_run_report_says_nothing_reached_the_target(
    client, auth, session, queue
):
    target = _verified_target(session)
    engagement_id = _engagement(client, auth, target.id)
    run_id = _enqueue(client, auth, engagement_id)

    # Suspended after enqueue: the worker refuses it, which is exactly the case
    # that must never be presented as an assessment that found nothing.
    suspended = client.post(f"/api/engagements/{engagement_id}/suspend", headers=auth)
    assert suspended.status_code == 200
    _execute(session, run_id)

    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["coverage"]["status"] == "blocked"
    assert report["coverage"]["tested"] == []
    assert "no traffic reached the target" in report["coverage"]["summary"]
    assert report["executive_summary"].startswith("This report is not a complete assessment")

    page = client.get(f"/runs/{run_id}/report")
    assert page.status_code == 200
    assert "Nothing tested" in page.text
    assert "no traffic reached the target" in page.text
