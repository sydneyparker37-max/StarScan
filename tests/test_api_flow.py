"""End-to-end tests over the API and the worker.

Covers the Phase 0 exit criterion (a finding that came through the queue is
rendered) and the Phase 1 one (an out-of-scope attempt is refused at enqueue and
in the worker, and the refusal is in the audit log).
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import dns.resolver
from sqlalchemy import select

from app.audit import append_audit
from app.deps import VerificationTransport
from app.enums import EngagementState, FindingStatus, JobState
from app.jobs import execute_job
from app.models import AuditLog, Engagement, Finding, ScanJob, ScanRun
from app.verify import txt_record_name, txt_record_value


class DbTxt:
    def __init__(self, value: str):
        self.strings = [value.encode()]


class DbResolver:
    """Answers the challenge the database actually issued, for whatever host."""

    def __init__(self, session):
        self.session = session

    def resolve(self, name, rdtype):
        from app.models import Target

        host = name.split("_scanverify.", 1)[1]
        token = self.session.execute(
            select(Target.verification_token).where(Target.host == host)
        ).scalar_one_or_none()
        if not token:
            raise dns.resolver.NXDOMAIN
        return [DbTxt(txt_record_value(token))]


@pytest.fixture
def verifying_client(client, session):
    from app.main import app

    app.dependency_overrides[__import__("app.deps", fromlist=["get_verification_transport"]).get_verification_transport] = (
        lambda: VerificationTransport(resolver=DbResolver(session), client=None)
    )
    yield client


@pytest.fixture
def queue(monkeypatch):
    calls: list[list[uuid.UUID]] = []

    def _fake(job_ids):
        calls.append(list(job_ids))
        return {str(job_id): f"rq-{job_id}" for job_id in job_ids}

    monkeypatch.setattr("app.services._enqueue", _fake)
    return calls


def create_verified_target(client, auth, host: str = "example.com") -> str:
    response = client.post("/api/targets", json={"kind": "domain", "host": host}, headers=auth)
    assert response.status_code == 201, response.text
    target_id = response.json()["target"]["id"]
    verified = client.post(f"/api/targets/{target_id}/verify", headers=auth)
    assert verified.status_code == 200, verified.text
    assert verified.json()["target"]["state"] == "verified"
    return target_id


def create_engagement(
    client,
    auth,
    target_ids,
    profiles=("discovery", "tls"),
    not_before=None,
    not_after=None,
    excluded_hosts=(),
    authoriser_name="Ada Byron",
):
    now = datetime.now(timezone.utc)
    payload = {
        "name": "Example engagement",
        "target_ids": list(target_ids),
        "allowed_profiles": list(profiles),
        "not_before": (not_before or now).isoformat(),
        "not_after": (not_after or now + timedelta(days=7)).isoformat(),
        "authoriser_name": authoriser_name,
        "authorisation_ref": "AUTH-2026-001",
        "excluded_hosts": list(excluded_hosts),
    }
    response = client.post("/api/engagements", json=payload, headers=auth)
    assert response.status_code == 201, response.text
    return response.json()["engagement"]["id"]


def run_jobs_for(session, run_id) -> list[ScanJob]:
    jobs = session.execute(select(ScanJob).where(ScanJob.run_id == uuid.UUID(run_id))).scalars().all()
    for job in jobs:
        execute_job(session, job.id)
    session.flush()
    return jobs


# --------------------------------------------------------------------------- #
# Authentication of the write surface
# --------------------------------------------------------------------------- #


def test_mutations_need_the_operator_token(client):
    response = client.post("/api/targets", json={"kind": "domain", "host": "example.com"})
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "INVALID_OPERATOR_TOKEN"


def test_wrong_operator_token_is_refused(client):
    response = client.post(
        "/api/targets",
        json={"kind": "domain", "host": "example.com"},
        headers={"X-Operator-Token": "nope"},
    )
    assert response.status_code == 401


def test_writes_are_disabled_when_no_token_is_configured(client, monkeypatch):
    from app.config import Settings

    monkeypatch.setattr("app.deps.get_settings", lambda: Settings(operator_api_token=""))
    response = client.post(
        "/api/targets", json={"kind": "domain", "host": "example.com"}, headers={"X-Operator-Token": "x"}
    )
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "WRITES_DISABLED"


# --------------------------------------------------------------------------- #
# Targets and verification
# --------------------------------------------------------------------------- #


def test_target_creation_returns_the_challenge(verifying_client, auth):
    response = verifying_client.post(
        "/api/targets", json={"kind": "domain", "host": "Example.COM."}, headers=auth
    )
    assert response.status_code == 201
    body = response.json()
    assert body["target"]["host"] == "example.com"
    assert body["target"]["state"] == "pending_verification"
    assert body["verification"]["options"][0]["record"] == "_scanverify.example.com"
    assert body["target"]["verified_at"] is None


def test_duplicate_target_is_refused(verifying_client, auth):
    verifying_client.post("/api/targets", json={"kind": "domain", "host": "example.com"}, headers=auth)
    again = verifying_client.post(
        "/api/targets", json={"kind": "domain", "host": "example.com"}, headers=auth
    )
    assert again.status_code == 409
    assert again.json()["detail"]["code"] == "TARGET_EXISTS"


def test_verification_marks_the_target_verified_for_90_days(verifying_client, auth):
    target_id = create_verified_target(verifying_client, auth)
    body = verifying_client.get(f"/api/targets/{target_id}").json()
    assert body["target"]["verification_method"] == "dns_txt"
    expires = datetime.fromisoformat(body["target"]["verification_expires_at"])
    assert expires > datetime.now(timezone.utc) + timedelta(days=80)


def test_ip_target_cannot_be_verified_by_dns(verifying_client, auth):
    response = verifying_client.post(
        "/api/targets", json={"kind": "ip", "host": "10.0.0.5"}, headers=auth
    )
    target_id = response.json()["target"]["id"]
    attempt = verifying_client.post(f"/api/targets/{target_id}/verify", headers=auth)
    assert attempt.status_code == 409
    assert attempt.json()["detail"]["code"] == "MANUAL_APPROVAL_REQUIRED"


def test_manual_approval_needs_a_signed_statement(verifying_client, auth):
    """The old payload - a reference and a name - is not an authorisation."""

    response = verifying_client.post(
        "/api/targets", json={"kind": "cidr", "host": "10.0.0.0/24"}, headers=auth
    )
    target_id = response.json()["target"]["id"]
    attempt = verifying_client.post(
        f"/api/targets/{target_id}/approve",
        json={"authorisation_ref": "SIGNED-DOC-42", "authoriser_name": "Grace Hopper"},
        headers=auth,
    )
    assert attempt.status_code == 422, attempt.text
    assert (
        verifying_client.get(f"/api/targets/{target_id}").json()["target"]["state"]
        == "pending_verification"
    )


def test_manual_approval_records_the_signed_statement(
    verifying_client, auth, session, approval
):
    response = verifying_client.post(
        "/api/targets", json={"kind": "cidr", "host": "10.0.0.0/24"}, headers=auth
    )
    target_id = response.json()["target"]["id"]
    payload = approval(kind="cidr", host="10.0.0.0/24")

    approved = verifying_client.post(
        f"/api/targets/{target_id}/approve", json=payload, headers=auth
    )
    assert approved.status_code == 200, approved.text
    target = approved.json()["target"]
    assert target["state"] == "verified"
    assert target["verification_method"] == "manual"
    # The approving human comes from the signed document, not the request body.
    assert target["approved_by"] == "Grace Hopper"
    assert datetime.fromisoformat(target["verification_expires_at"]) == datetime.fromisoformat(
        payload["expires_at"]
    )

    entries = session.execute(
        select(AuditLog).where(AuditLog.action == "target_manually_approved")
    ).scalars().all()
    assert len(entries) == 1
    assert entries[0].detail["authorisation_ref"] == "SIGNED-DOC-42"
    assert entries[0].detail["approver_name"] == "Grace Hopper"
    assert entries[0].detail["signature_verified"] is True
    assert entries[0].detail["statement_sha256"]
    assert "10.0.0.0/24" in entries[0].detail["statement"]


def test_a_forged_manual_approval_is_refused_and_audited(
    verifying_client, auth, session, approval
):
    response = verifying_client.post(
        "/api/targets", json={"kind": "cidr", "host": "10.0.0.0/24"}, headers=auth
    )
    target_id = response.json()["target"]["id"]
    payload = approval(kind="cidr", host="10.0.0.0/24")
    payload["signature"] = base64.b64encode(b"\x00" * 64).decode()

    attempt = verifying_client.post(
        f"/api/targets/{target_id}/approve", json=payload, headers=auth
    )
    assert attempt.status_code == 403, attempt.text
    assert attempt.json()["detail"]["code"] == "AUTHORISATION_SIGNATURE_INVALID"
    assert (
        verifying_client.get(f"/api/targets/{target_id}").json()["target"]["state"]
        == "pending_verification"
    )

    assert session.execute(
        select(AuditLog).where(AuditLog.action == "target_manually_approved")
    ).scalars().all() == []
    refused = session.execute(
        select(AuditLog).where(AuditLog.action == "target_manual_approval_refused")
    ).scalars().all()
    assert refused[0].detail["code"] == "AUTHORISATION_SIGNATURE_INVALID"


def test_a_document_for_another_range_cannot_approve_this_target(
    verifying_client, auth, approval
):
    response = verifying_client.post(
        "/api/targets", json={"kind": "cidr", "host": "10.1.0.0/24"}, headers=auth
    )
    target_id = response.json()["target"]["id"]
    payload = approval(kind="cidr", host="10.0.0.0/24")

    attempt = verifying_client.post(
        f"/api/targets/{target_id}/approve", json=payload, headers=auth
    )
    assert attempt.status_code == 403, attempt.text
    assert attempt.json()["detail"]["code"] == "AUTHORISATION_SIGNATURE_INVALID"


def test_manual_approval_cannot_extend_past_the_policy_window(
    verifying_client, auth, approval
):
    response = verifying_client.post(
        "/api/targets", json={"kind": "cidr", "host": "10.0.0.0/24"}, headers=auth
    )
    target_id = response.json()["target"]["id"]
    payload = approval(
        kind="cidr",
        host="10.0.0.0/24",
        expires_at=datetime.now(timezone.utc) + timedelta(days=120),
    )

    attempt = verifying_client.post(
        f"/api/targets/{target_id}/approve", json=payload, headers=auth
    )
    assert attempt.status_code == 409, attempt.text
    assert attempt.json()["detail"]["code"] == "AUTHORISATION_TERM_TOO_LONG"


def test_manual_approval_is_not_for_domains(verifying_client, auth, approval):
    target_id = verifying_client.post(
        "/api/targets", json={"kind": "domain", "host": "example.com"}, headers=auth
    ).json()["target"]["id"]

    attempt = verifying_client.post(
        f"/api/targets/{target_id}/approve",
        json=approval(kind="ip", host="10.0.0.5"),
        headers=auth,
    )
    assert attempt.status_code == 409, attempt.text
    assert attempt.json()["detail"]["code"] == "MANUAL_APPROVAL_NOT_APPLICABLE"


def test_a_signed_approval_is_what_lets_the_run_be_enqueued(
    verifying_client, auth, approval, queue
):
    target_id = verifying_client.post(
        "/api/targets", json={"kind": "ip", "host": "10.0.0.5"}, headers=auth
    ).json()["target"]["id"]
    approved = verifying_client.post(
        f"/api/targets/{target_id}/approve",
        json=approval(kind="ip", host="10.0.0.5"),
        headers=auth,
    )
    assert approved.status_code == 200, approved.text

    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)
    created = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    )
    assert created.status_code == 201, created.text
    assert len(created.json()["run"]["jobs"]) == 1


# --------------------------------------------------------------------------- #
# Engagement preconditions
# --------------------------------------------------------------------------- #


def test_engagement_needs_a_named_authoriser(verifying_client, auth):
    target_id = create_verified_target(verifying_client, auth)
    now = datetime.now(timezone.utc)
    response = verifying_client.post(
        "/api/engagements",
        json={
            "name": "No authoriser",
            "target_ids": [target_id],
            "allowed_profiles": ["discovery"],
            "not_before": now.isoformat(),
            "not_after": (now + timedelta(days=1)).isoformat(),
            "authoriser_name": "   ",
        },
        headers=auth,
    )
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "MISSING_AUTHORISER"


def test_activation_requires_a_verified_target(verifying_client, auth):
    response = verifying_client.post(
        "/api/targets", json={"kind": "domain", "host": "pending.example.com"}, headers=auth
    )
    target_id = response.json()["target"]["id"]
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    activation = verifying_client.post(
        f"/api/engagements/{engagement_id}/activate", headers=auth
    )
    assert activation.status_code == 409
    assert activation.json()["detail"]["code"] == "NO_VERIFIED_TARGETS"


# --------------------------------------------------------------------------- #
# Refusal at enqueue
# --------------------------------------------------------------------------- #


def test_out_of_scope_host_is_refused_at_enqueue_and_audited(
    verifying_client, auth, session, queue
):
    good = create_verified_target(verifying_client, auth, "example.com")
    pending = verifying_client.post(
        "/api/targets", json={"kind": "domain", "host": "unverified.example"}, headers=auth
    ).json()["target"]["id"]
    engagement_id = create_engagement(verifying_client, auth, [good, pending])
    assert (
        verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth).status_code
        == 200
    )

    response = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs",
        json={"profile": "discovery"},
        headers=auth,
    )
    assert response.status_code == 403
    detail = response.json()["detail"]
    assert detail["code"] == "HOST_NOT_IN_SCOPE"
    assert detail["violation"]["host"] == "unverified.example"

    # Nothing was created: the enqueue is atomic.
    assert session.execute(select(ScanRun)).scalars().all() == []
    assert session.execute(select(ScanJob)).scalars().all() == []

    entries = session.execute(
        select(AuditLog).where(AuditLog.action == "scope_violation_blocked")
    ).scalars().all()
    assert len(entries) == 1
    assert entries[0].detail["stage"] == "enqueue"
    assert entries[0].detail["violation"]["code"] == "HOST_NOT_IN_SCOPE"


def test_profile_not_allowed_is_refused_at_enqueue(verifying_client, auth, session, queue):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id], profiles=("discovery",))
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)

    response = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "web-active"}, headers=auth
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "PROFILE_NOT_ALLOWED"


def test_enqueue_after_the_window_closed_is_refused(verifying_client, auth, session, queue):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)

    engagement = session.get(Engagement, uuid.UUID(engagement_id))
    engagement.not_after = datetime.now(timezone.utc) - timedelta(minutes=1)
    session.flush()

    response = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "ENGAGEMENT_EXPIRED"


def test_suspended_engagement_is_refused_at_enqueue(verifying_client, auth, queue):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)
    verifying_client.post(f"/api/engagements/{engagement_id}/suspend", headers=auth)

    response = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "ENGAGEMENT_NOT_ACTIVE"


def test_kill_switch_blocks_new_runs(verifying_client, auth, queue):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)
    verifying_client.post(
        "/api/admin/kill-switch",
        json={"engaged": True, "reason": "client asked us to stop"},
        headers=auth,
    )

    response = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    )
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "KILL_SWITCH_ENGAGED"


def test_queue_outage_fails_the_run_loudly(verifying_client, auth, session):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)

    # No monkeypatch here: REDIS_URL points at a port nothing listens on.
    response = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    )
    assert response.status_code == 503
    run = session.execute(select(ScanRun)).scalars().one()
    assert run.state.value == "failed"
    assert "QUEUE_UNAVAILABLE" in (run.error or "")


# --------------------------------------------------------------------------- #
# The happy path: a finding that came through the queue is rendered
# --------------------------------------------------------------------------- #


def test_run_produces_a_finding_and_the_report_renders_it(
    verifying_client, auth, session, queue
):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)

    created = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    )
    assert created.status_code == 201, created.text
    run_id = created.json()["run"]["id"]
    assert queue and len(queue[0]) == 1

    jobs = run_jobs_for(session, run_id)
    assert [job.state for job in jobs] == [JobState.SUCCEEDED]

    run = session.get(ScanRun, uuid.UUID(run_id))
    assert run.state.value == "complete"
    assert run.finished_at is not None

    findings = session.execute(select(Finding)).scalars().all()
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity_effective.value == "info"
    assert finding.remediation["verification"]
    assert finding.raw["sources"] == ["nmap"]

    api_payload = verifying_client.get(f"/api/runs/{run_id}").json()
    assert api_payload["run"]["state"] == "complete"
    assert api_payload["findings"][0]["title"] == finding.title

    page = verifying_client.get(f"/runs/{run_id}")
    assert page.status_code == 200
    assert "Host responds to discovery" in page.text
    assert "succeeded" in page.text

    finding_page = verifying_client.get(f"/findings/{finding.id}")
    assert finding_page.status_code == 200
    assert "How to prove it is fixed" in finding_page.text

    dashboard = verifying_client.get("/")
    assert dashboard.status_code == 200
    assert "Host responds to discovery" in dashboard.text

    audit_page = verifying_client.get("/audit")
    assert audit_page.status_code == 200
    assert "Chain intact" in audit_page.text


def test_a_second_run_reports_the_earlier_finding_as_persisting(
    verifying_client, auth, session, queue
):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)

    first = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    ).json()["run"]["id"]
    run_jobs_for(session, first)
    finding = session.execute(select(Finding)).scalars().one()

    second = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    ).json()["run"]["id"]
    run_jobs_for(session, second)

    session.refresh(finding)
    assert str(finding.run_id) == first

    payload = verifying_client.get(f"/api/runs/{second}").json()
    assert payload["delta"] == {
        "new": 0,
        "persisting": 1,
        "fixed": 0,
        "baseline_run_id": first,
    }
    assert [row["delta"] for row in payload["findings"]] == ["persisting"]
    assert payload["fixed"] == []

    page = verifying_client.get(f"/runs/{second}")
    assert page.status_code == 200
    assert "persisting" in page.text
    assert "No longer seen" in page.text


def test_finding_status_change_is_audited(verifying_client, auth, session, queue):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(verifying_client, auth, [target_id])
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)
    run_id = verifying_client.post(
        f"/api/engagements/{engagement_id}/runs", json={"profile": "discovery"}, headers=auth
    ).json()["run"]["id"]
    run_jobs_for(session, run_id)
    finding = session.execute(select(Finding)).scalars().one()

    response = verifying_client.patch(
        f"/api/findings/{finding.id}",
        json={"status": FindingStatus.ACCEPTED_RISK.value, "note": "compensating control"},
        headers=auth,
    )
    assert response.status_code == 200
    assert response.json()["finding"]["status"] == "accepted_risk"

    entries = session.execute(
        select(AuditLog).where(AuditLog.action == "finding_status_changed")
    ).scalars().all()
    assert entries[0].detail["from"] == "open"
    assert entries[0].detail["to"] == "accepted_risk"


# --------------------------------------------------------------------------- #
# Scope dry-run
# --------------------------------------------------------------------------- #


def test_scope_check_dry_run(verifying_client, auth):
    target_id = create_verified_target(verifying_client, auth)
    engagement_id = create_engagement(
        verifying_client, auth, [target_id], excluded_hosts=("pay.example.com",)
    )
    verifying_client.post(f"/api/engagements/{engagement_id}/activate", headers=auth)

    allowed = verifying_client.post(
        f"/api/engagements/{engagement_id}/scope-check",
        json={"host": "example.com", "port": 443, "profile": "tls"},
    ).json()
    assert allowed["allowed"] is True

    refused = verifying_client.post(
        f"/api/engagements/{engagement_id}/scope-check",
        json={"host": "pay.example.com", "port": 443, "profile": "tls"},
    ).json()
    assert refused["allowed"] is False
    assert refused["violation"]["code"] == "HOST_EXCLUDED"


def test_audit_endpoint_reports_chain_status(verifying_client, auth):
    target_id = create_verified_target(verifying_client, auth)
    payload = verifying_client.get("/api/audit").json()
    assert payload["chain"]["ok"] is True
    actions = [entry["action"] for entry in payload["entries"]]
    assert "target_created" in actions
    assert "target_verification_attempted" in actions
