"""JSON API.

Reads are open to the deployment network (single-operator, self-hosted MVP;
per-user access control is deferred to Phase 6 per design doc 6). Writes require
the operator token and are all audited.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import append_audit, verify_chain
from app.config import get_settings
from app.deps import get_session, get_verification_transport, require_operator
from app.enums import (
    Category,
    EngagementState,
    FindingStatus,
    Profile,
    Severity,
    TargetKind,
    TargetState,
)
from app.models import Asset, Engagement, EngagementTarget, Finding, ScanJob, ScanRun, Target
from app.pipeline import run_findings
from app.report import build_report
from app.scope import ScopeViolation, load_scope
from app.services import (
    NotFound,
    ServiceError,
    activate_engagement,
    approve_target_manually,
    change_finding_status,
    create_engagement,
    create_run,
    create_target,
    run_verification,
    set_engagement_state,
    switch_all_scanning,
)
from app.verify import challenge_for

router = APIRouter()

SessionDep = Annotated[Session, Depends(get_session)]
OperatorDep = Annotated[str, Depends(require_operator)]


# --------------------------------------------------------------------------- #
# Payloads
# --------------------------------------------------------------------------- #


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: TargetKind = TargetKind.DOMAIN
    host: str
    label: str | None = None


class ManualApproval(BaseModel):
    """A signed authorisation document, not a self-declared reference.

    ``signature`` is the authoriser's detached Ed25519 signature over the
    canonical statement for this target and ``expires_at``; the server rebuilds
    that statement itself and verifies the signature against the configured
    public key, so the reference and the name are claims the signature covers.
    """

    model_config = ConfigDict(extra="forbid")
    authorisation_ref: str
    approver_name: str
    expires_at: datetime
    signature: str


class EngagementCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    target_ids: list[uuid.UUID]
    allowed_profiles: list[Profile] = Field(
        default_factory=lambda: [Profile.DISCOVERY, Profile.TLS]
    )
    not_before: datetime | None = None
    not_after: datetime | None = None
    authoriser_name: str
    authoriser_email: str | None = None
    authorisation_ref: str | None = None
    excluded_hosts: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=list)
    max_requests_per_second: int | None = Field(default=None, ge=1, le=50)
    description: str | None = None


class ScopeCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str
    port: int | None = None
    profile: Profile


class RunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Profile


class FindingStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: FindingStatus
    note: str | None = None


class KillSwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engaged: bool
    reason: str | None = None


# --------------------------------------------------------------------------- #
# Serialisers
# --------------------------------------------------------------------------- #


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).isoformat() if value else None


def target_dict(target: Target) -> dict:
    return {
        "id": str(target.id),
        "kind": target.kind.value,
        "host": target.host,
        "label": target.label,
        "state": target.state.value,
        "verification_method": target.verification_method.value
        if target.verification_method
        else None,
        "verified_at": _iso(target.verified_at),
        "verification_expires_at": _iso(target.verification_expires_at),
        "last_checked_at": _iso(target.last_checked_at),
        "failure_reason": target.failure_reason,
        "authorisation_ref": target.authorisation_ref,
        "approved_by": target.approved_by,
        "created_at": _iso(target.created_at),
    }


def engagement_dict(engagement: Engagement, verified_hosts: list[str] | None = None) -> dict:
    return {
        "id": str(engagement.id),
        "name": engagement.name,
        "description": engagement.description,
        "state": engagement.state.value,
        "allowed_profiles": list(engagement.allowed_profiles or []),
        "excluded_hosts": list(engagement.excluded_hosts or []),
        "allowed_ports": list(engagement.allowed_ports or []),
        "not_before": _iso(engagement.not_before),
        "not_after": _iso(engagement.not_after),
        "max_requests_per_second": engagement.max_requests_per_second,
        "authoriser_name": engagement.authoriser_name,
        "authoriser_email": engagement.authoriser_email,
        "authorisation_ref": engagement.authorisation_ref,
        "verified_hosts": verified_hosts or [],
        "created_at": _iso(engagement.created_at),
        "activated_at": _iso(engagement.activated_at),
        "suspended_at": _iso(engagement.suspended_at),
    }


def job_dict(job: ScanJob) -> dict:
    return {
        "id": str(job.id),
        "scanner": job.scanner,
        "host": job.host,
        "port": job.port,
        "profile": job.profile.value,
        "state": job.state.value,
        "error": job.error,
        "started_at": _iso(job.started_at),
        "finished_at": _iso(job.finished_at),
    }


def run_dict(run: ScanRun, jobs: list[ScanJob]) -> dict:
    return {
        "id": str(run.id),
        "engagement_id": str(run.engagement_id),
        "profile": run.profile.value,
        "state": run.state.value,
        "requested_by": run.requested_by,
        "error": run.error,
        "created_at": _iso(run.created_at),
        "started_at": _iso(run.started_at),
        "finished_at": _iso(run.finished_at),
        "jobs": [job_dict(job) for job in jobs],
    }


def finding_dict(finding: Finding, asset: Asset | None = None) -> dict:
    return {
        "id": str(finding.id),
        "fingerprint": finding.fingerprint,
        "engagement_id": str(finding.engagement_id),
        "asset": {
            "id": str(finding.asset_id),
            "host": asset.host if asset else None,
            "port": asset.port if asset else finding.port,
            "service": asset.service if asset else finding.service,
        },
        "first_seen": _iso(finding.first_seen),
        "last_seen": _iso(finding.last_seen),
        "status": finding.status.value,
        "title": finding.title,
        "category": finding.category.value,
        "cve_ids": finding.cve_ids,
        "cwe_ids": finding.cwe_ids,
        "cvss_v3_vector": finding.cvss_v3_vector,
        "cvss_score": float(finding.cvss_score) if finding.cvss_score is not None else None,
        "epss": float(finding.epss) if finding.epss is not None else None,
        "kev": finding.kev,
        "severity_effective": finding.severity_effective.value,
        "confidence": finding.confidence.value,
        "service": finding.service,
        "port": finding.port,
        "locator": finding.locator,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "source_scanner": finding.source_scanner,
        "source_ref": finding.source_ref,
        "raw": finding.raw,
    }


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _engagement_or_404(session: Session, engagement_id: uuid.UUID) -> Engagement:
    engagement = session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Engagement not found"})
    return engagement


def _handle(exc: ServiceError) -> HTTPException:
    if isinstance(exc, NotFound):
        return HTTPException(404, detail={"code": exc.code, "message": exc.message})
    return HTTPException(
        exc.status_code, detail={"code": exc.code, "message": exc.message}
    )


# --------------------------------------------------------------------------- #
# Health
# --------------------------------------------------------------------------- #


@router.get("/health")
def health(session: SessionDep) -> dict:
    from app.killswitch import read_kill_switch

    session.execute(select(func.now())).scalar_one()
    switch = read_kill_switch(session)
    settings = get_settings()
    return {
        "status": "ok",
        "database": "ok",
        "execution_mode": settings.execution_mode,
        "writes_enabled": settings.writes_enabled,
        "kill_switch": {"engaged": switch.engaged, "reason": switch.reason, "by": switch.by},
    }


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #


@router.post("/targets", status_code=status.HTTP_201_CREATED)
def create_target_endpoint(
    payload: TargetCreate, session: SessionDep, actor: OperatorDep
) -> dict:
    try:
        target = create_target(
            session, kind=payload.kind, host=payload.host, label=payload.label, actor=actor
        )
    except ServiceError as exc:
        raise _handle(exc) from exc
    session.commit()
    return {"target": target_dict(target), "verification": challenge_for(target)}


@router.get("/targets")
def list_targets(session: SessionDep) -> dict:
    targets = session.execute(select(Target).order_by(Target.created_at.desc())).scalars().all()
    return {"targets": [target_dict(t) for t in targets]}


@router.get("/targets/{target_id}")
def get_target(target_id: uuid.UUID, session: SessionDep) -> dict:
    target = session.get(Target, target_id)
    if target is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Target not found"})
    return {"target": target_dict(target), "verification": challenge_for(target)}


@router.post("/targets/{target_id}/verify")
def verify_target_endpoint(
    target_id: uuid.UUID,
    session: SessionDep,
    actor: OperatorDep,
    transport=Depends(get_verification_transport),
) -> dict:
    target = session.get(Target, target_id)
    if target is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Target not found"})
    try:
        target, challenge = run_verification(
            session,
            target=target,
            actor=actor,
            resolver=transport.resolver,
            client=transport.client,
        )
    except ServiceError as exc:
        raise _handle(exc) from exc
    session.commit()
    return {"target": target_dict(target), "verification": challenge}


@router.post("/targets/{target_id}/approve")
def approve_target_endpoint(
    target_id: uuid.UUID,
    payload: ManualApproval,
    session: SessionDep,
    actor: OperatorDep,
) -> dict:
    """Explicit, named human approval for hosts that cannot prove control by DNS."""

    target = session.get(Target, target_id)
    if target is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Target not found"})
    try:
        approve_target_manually(
            session,
            target=target,
            actor=actor,
            authorisation_ref=payload.authorisation_ref,
            approver_name=payload.approver_name,
            expires_at=payload.expires_at,
            signature=payload.signature,
        )
    except ServiceError as exc:
        raise _handle(exc) from exc
    session.commit()
    return {"target": target_dict(target)}


# --------------------------------------------------------------------------- #
# Engagements
# --------------------------------------------------------------------------- #


@router.post("/engagements", status_code=status.HTTP_201_CREATED)
def create_engagement_endpoint(
    payload: EngagementCreate, session: SessionDep, actor: OperatorDep
) -> dict:
    now = datetime.now(timezone.utc)
    not_before = payload.not_before or now
    not_after = payload.not_after or (not_before + timedelta(days=14))
    try:
        engagement = create_engagement(
            session,
            name=payload.name,
            target_ids=payload.target_ids,
            allowed_profiles=payload.allowed_profiles,
            not_before=not_before,
            not_after=not_after,
            authoriser_name=payload.authoriser_name,
            authoriser_email=payload.authoriser_email,
            authorisation_ref=payload.authorisation_ref,
            excluded_hosts=payload.excluded_hosts,
            allowed_ports=payload.allowed_ports,
            max_requests_per_second=payload.max_requests_per_second,
            description=payload.description,
            actor=actor,
        )
    except ServiceError as exc:
        raise _handle(exc) from exc
    session.commit()
    return {"engagement": engagement_dict(engagement)}


@router.get("/engagements")
def list_engagements(session: SessionDep) -> dict:
    engagements = session.execute(
        select(Engagement).order_by(Engagement.created_at.desc())
    ).scalars().all()
    return {"engagements": [engagement_dict(e) for e in engagements]}


@router.get("/engagements/{engagement_id}")
def get_engagement(engagement_id: uuid.UUID, session: SessionDep) -> dict:
    engagement = _engagement_or_404(session, engagement_id)
    scope = load_scope(session, engagement.id)
    targets = session.execute(
        select(Target)
        .join(EngagementTarget, EngagementTarget.target_id == Target.id)
        .where(EngagementTarget.engagement_id == engagement.id)
    ).scalars().all()
    runs = session.execute(
        select(ScanRun)
        .where(ScanRun.engagement_id == engagement.id)
        .order_by(ScanRun.created_at.desc())
        .limit(20)
    ).scalars().all()
    findings = session.execute(
        select(Finding, Asset)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.engagement_id == engagement.id)
        .order_by(Finding.last_seen.desc())
        .limit(100)
    ).all()
    return {
        "engagement": engagement_dict(engagement, sorted(scope.verified_hosts)),
        "targets": [target_dict(t) for t in targets],
        "runs": [run_dict(r, []) for r in runs],
        "findings": [finding_dict(f, a) for f, a in findings],
        "expired_hosts": sorted(scope.expired_hosts),
    }


@router.post("/engagements/{engagement_id}/activate")
def activate_engagement_endpoint(
    engagement_id: uuid.UUID, session: SessionDep, actor: OperatorDep
) -> dict:
    engagement = _engagement_or_404(session, engagement_id)
    try:
        activate_engagement(session, engagement=engagement, actor=actor)
    except ServiceError as exc:
        raise _handle(exc) from exc
    session.commit()
    return {"engagement": engagement_dict(engagement)}


@router.post("/engagements/{engagement_id}/suspend")
def suspend_engagement_endpoint(
    engagement_id: uuid.UUID, session: SessionDep, actor: OperatorDep
) -> dict:
    engagement = _engagement_or_404(session, engagement_id)
    set_engagement_state(
        session, engagement=engagement, state=EngagementState.SUSPENDED, actor=actor
    )
    session.commit()
    return {"engagement": engagement_dict(engagement)}


@router.post("/engagements/{engagement_id}/scope-check")
def scope_check(
    engagement_id: uuid.UUID, payload: ScopeCheckRequest, session: SessionDep
) -> dict:
    """Dry-run: what would this engagement actually touch? (design doc 2.1)"""

    engagement = _engagement_or_404(session, engagement_id)
    scope = load_scope(session, engagement.id)
    now = datetime.now(timezone.utc)
    from app.scope import assert_in_scope

    try:
        assert_in_scope(scope, payload.host, payload.port, payload.profile, now=now)
    except ScopeViolation as violation:
        return {
            "allowed": False,
            "host": payload.host,
            "profile": payload.profile.value,
            "violation": violation.to_dict(),
            "engagement": engagement_dict(engagement, sorted(scope.verified_hosts)),
        }
    return {
        "allowed": True,
        "host": payload.host,
        "port": payload.port,
        "profile": payload.profile.value,
        "max_requests_per_second": scope.max_requests_per_second,
        "window": {"not_before": _iso(scope.not_before), "not_after": _iso(scope.not_after)},
    }


# --------------------------------------------------------------------------- #
# Runs
# --------------------------------------------------------------------------- #


@router.post("/engagements/{engagement_id}/runs", status_code=status.HTTP_201_CREATED)
def create_run_endpoint(
    engagement_id: uuid.UUID, payload: RunCreate, session: SessionDep, actor: OperatorDep
) -> dict:
    engagement = _engagement_or_404(session, engagement_id)
    try:
        result = create_run(
            session, engagement=engagement, profile=payload.profile, actor=actor
        )
    except ScopeViolation as violation:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": violation.code,
                "message": violation.message,
                "violation": violation.to_dict(),
            },
        ) from violation
    except ServiceError as exc:
        raise _handle(exc) from exc

    jobs = session.execute(
        select(ScanJob).where(ScanJob.run_id == result.run.id)
    ).scalars().all()
    return {"run": run_dict(result.run, jobs)}


@router.get("/runs/{run_id}")
def get_run(run_id: uuid.UUID, session: SessionDep) -> dict:
    run = session.get(ScanRun, run_id)
    if run is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Run not found"})
    jobs = session.execute(select(ScanJob).where(ScanJob.run_id == run.id)).scalars().all()
    result = run_findings(session, run)
    findings = []
    for row in result.observed:
        payload = finding_dict(row.finding, row.asset)
        payload["delta"] = row.delta
        findings.append(payload)
    return {
        "run": run_dict(run, jobs),
        "findings": findings,
        "fixed": [finding_dict(row.finding, row.asset) for row in result.fixed],
        "delta": {
            **result.counts,
            "baseline_run_id": (
                str(result.baseline_run_id) if result.baseline_run_id else None
            ),
        },
    }


@router.get("/runs/{run_id}/report")
def get_run_report(run_id: uuid.UUID, session: SessionDep) -> dict:
    """The client-facing report, including the coverage statement it must carry."""

    run = session.get(ScanRun, run_id)
    if run is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Run not found"})
    return {"report": build_report(session, run)}


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


@router.get("/findings")
def list_findings(
    session: SessionDep,
    engagement_id: uuid.UUID | None = None,
    severity: Severity | None = None,
    finding_status: FindingStatus | None = Query(default=None, alias="status"),
    category: Category | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> dict:
    query = select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
    if engagement_id:
        query = query.where(Finding.engagement_id == engagement_id)
    if severity:
        query = query.where(Finding.severity_effective == severity)
    if finding_status:
        query = query.where(Finding.status == finding_status)
    if category:
        query = query.where(Finding.category == category)
    rows = session.execute(query.order_by(Finding.last_seen.desc()).limit(limit)).all()
    return {"findings": [finding_dict(f, a) for f, a in rows]}


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, session: SessionDep) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Finding not found"})
    asset = session.get(Asset, finding.asset_id)
    return {"finding": finding_dict(finding, asset)}


@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: uuid.UUID,
    payload: FindingStatusUpdate,
    session: SessionDep,
    actor: OperatorDep,
) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "Finding not found"})
    change_finding_status(
        session, finding=finding, status=payload.status, actor=actor, note=payload.note
    )
    session.commit()
    return {"finding": finding_dict(finding)}


# --------------------------------------------------------------------------- #
# Audit and administration
# --------------------------------------------------------------------------- #


@router.get("/audit")
def list_audit(
    session: SessionDep,
    limit: int = Query(default=100, ge=1, le=1000),
    action: str | None = None,
) -> dict:
    from app.models import AuditLog

    query = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if action:
        query = query.where(AuditLog.action == action)
    rows = session.execute(query).scalars().all()
    chain = verify_chain(session)
    return {
        "chain": {
            "ok": chain.ok,
            "rows_checked": chain.rows_checked,
            "first_bad_id": chain.first_bad_id,
            "reason": chain.reason,
        },
        "entries": [
            {
                "id": row.id,
                "actor": row.actor,
                "action": row.action,
                "object_type": row.object_type,
                "object_id": row.object_id,
                "detail": row.detail,
                "prev_hash": row.prev_hash,
                "hash": row.hash,
                "created_at": _iso(row.created_at),
            }
            for row in rows
        ],
    }


@router.post("/admin/kill-switch")
def kill_switch_endpoint(
    payload: KillSwitchRequest, session: SessionDep, actor: OperatorDep
) -> dict:
    state = switch_all_scanning(
        session, engaged=payload.engaged, actor=actor, reason=payload.reason
    )
    session.commit()
    return {
        "kill_switch": {
            "engaged": state.engaged,
            "reason": state.reason,
            "by": state.by,
            "at": _iso(state.at),
        }
    }


@router.post("/admin/reconcile")
def reconcile_endpoint(session: SessionDep, actor: OperatorDep) -> dict:
    """Close out jobs whose queue entry no longer exists (a worker died mid-scan).

    Reads the queue's own record, so it is safe while workers are busy: a job the
    queue still owns is left alone, and a queue that cannot be read is reported as
    unresolved rather than assumed dead.
    """

    from app.reconcile import reconcile_stuck_jobs

    report = reconcile_stuck_jobs(session, actor=actor)
    session.commit()
    return {"reconcile": report.to_dict(), "by": actor}


@router.get("/summary")
def summary(session: SessionDep) -> dict:
    """What the dashboard needs, from the database rather than memory."""

    from app.models import AuditLog

    counts = dict(
        session.execute(
            select(Finding.severity_effective, func.count()).group_by(Finding.severity_effective)
        ).all()
    )
    latest_run = session.execute(
        select(ScanRun).order_by(ScanRun.created_at.desc()).limit(1)
    ).scalar_one_or_none()
    return {
        "findings_by_severity": {
            (k.value if hasattr(k, "value") else str(k)): int(v) for k, v in counts.items()
        },
        "targets": int(session.execute(select(func.count()).select_from(Target)).scalar_one()),
        "engagements": int(
            session.execute(select(func.count()).select_from(Engagement)).scalar_one()
        ),
        "audit_entries": int(
            session.execute(select(func.count()).select_from(AuditLog)).scalar_one()
        ),
        "latest_run_id": str(latest_run.id) if latest_run else None,
        "latest_run_state": latest_run.state.value if latest_run else None,
    }
