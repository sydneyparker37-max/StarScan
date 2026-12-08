"""Application services: the write paths, each one audited.

The API layer stays thin; everything that changes state and everything that must
be accompanied by an audit row lives here.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.authorisation import (
    AuthorisationError,
    canonical_statement,
    normalise_expiry,
    verify_signed_statement,
)
from app.config import get_settings
from app.enums import (
    EngagementState,
    JobState,
    Profile,
    RunState,
    TargetKind,
    TargetState,
    VerificationMethod,
)
from app.killswitch import KillSwitchState, read_kill_switch
from app.models import Engagement, EngagementTarget, ScanJob, ScanRun, Target
from app.scanners import PROFILE_PORTS, scanners_for_profile
from app.scope import ScopeViolation, assert_in_scope, load_scope, normalise_host
from app.verify import (
    apply_outcome,
    challenge_for,
    generate_token,
    verify_domain,
)


class ServiceError(Exception):
    """A business-rule refusal that maps to a specific HTTP status."""

    status_code = 409

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class NotFound(ServiceError):
    status_code = 404


class KillSwitchEngaged(ServiceError):
    status_code = 409


class AuthorisationRefused(ServiceError):
    """A manual authorisation that did not prove what it claimed."""

    status_code = 403


class QueueUnavailable(ServiceError):
    status_code = 503


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #


def create_target(
    session: Session, *, kind: TargetKind, host: str, label: str | None, actor: str
) -> Target:
    host = normalise_host(host)
    if not host:
        raise ServiceError("INVALID_HOST", "Host is required")
    if kind == TargetKind.DOMAIN and ("/" in host or " " in host):
        raise ServiceError("INVALID_HOST", "Domain must be a bare hostname")
    if kind == TargetKind.CIDR and "/" not in host:
        raise ServiceError("INVALID_HOST", "CIDR targets need a prefix length, e.g. 10.0.0.0/24")

    existing = session.execute(
        select(Target).where(Target.kind == kind, Target.host == host)
    ).scalar_one_or_none()
    if existing is not None:
        raise ServiceError("TARGET_EXISTS", f"{host} is already a target")

    target = Target(
        kind=kind,
        host=host,
        label=label,
        state=TargetState.PENDING_VERIFICATION,
        verification_token=generate_token(),
    )
    session.add(target)
    session.flush()
    append_audit(
        session,
        actor=actor,
        action="target_created",
        object_type="target",
        object_id=str(target.id),
        detail={"kind": kind.value, "host": host, "label": label},
    )
    return target


def run_verification(
    session: Session,
    *,
    target: Target,
    actor: str,
    resolver=None,
    client=None,
    now: datetime | None = None,
) -> tuple[Target, dict]:
    """Verify a domain target, or refuse the attempt for IP/CIDR targets."""

    moment = now or _now()
    if target.kind != TargetKind.DOMAIN:
        raise ServiceError(
            "MANUAL_APPROVAL_REQUIRED",
            "IP and CIDR targets are verified by a signed authorisation statement and an "
            "administrator approval, not by DNS or a hosted file",
        )
    if not target.verification_token:
        target.verification_token = generate_token()

    outcome = verify_domain(
        target.host, target.verification_token, resolver=resolver, client=client, now=moment
    )
    apply_outcome(target, outcome, now=moment)
    append_audit(
        session,
        actor=actor,
        action="target_verification_attempted",
        object_type="target",
        object_id=str(target.id),
        detail={
            "host": target.host,
            "method": outcome.method.value,
            "ok": outcome.ok,
            "detail": outcome.detail,
        },
        now=moment,
    )
    return target, challenge_for(target)


def approve_target_manually(
    session: Session,
    *,
    target: Target,
    actor: str,
    authorisation_ref: str,
    approver_name: str,
    expires_at: datetime,
    signature: str,
    ttl_days: int | None = None,
    now: datetime | None = None,
) -> Target:
    """The explicit human decision that covers hosts with no DNS to prove.

    Everything here is checked rather than recorded: the statement is rebuilt
    from the target, the expiry and the signed identity, the detached signature
    is verified against the authoriser's configured public key, and only then
    does the target become verified. The operator's token cannot substitute for
    that signature, which is the whole point - an operator can no longer approve
    their own range.
    """

    moment = now or _now()
    if target.kind not in (TargetKind.IP, TargetKind.CIDR):
        raise ServiceError(
            "MANUAL_APPROVAL_NOT_APPLICABLE",
            "Only IP and CIDR targets take the manual route; domains prove control by "
            "DNS TXT or a well-known file",
        )
    if not authorisation_ref.strip() or not approver_name.strip() or not signature.strip():
        raise ServiceError(
            "AUTHORISATION_REQUIRED",
            "A manual approval needs the signed statement, its signature and the "
            "authorisation reference it names",
        )

    document_expiry = normalise_expiry(expires_at)
    if document_expiry <= moment:
        raise ServiceError(
            "AUTHORISATION_EXPIRED",
            "The signed authorisation document has already expired",
        )
    ceiling = moment + timedelta(
        days=get_settings().verification_ttl_days if ttl_days is None else ttl_days
    )
    if document_expiry > ceiling:
        raise ServiceError(
            "AUTHORISATION_TERM_TOO_LONG",
            "The signed authorisation may not extend past the verification policy window "
            f"({ceiling.isoformat()})",
        )

    statement = canonical_statement(
        target_kind=target.kind.value,
        host=normalise_host(target.host),
        authorisation_ref=authorisation_ref,
        approver_name=approver_name,
        expires_at=document_expiry,
    )
    try:
        verified = verify_signed_statement(
            statement, signature, get_settings().authorisation_public_key
        )
    except AuthorisationError as exc:
        refused = AuthorisationRefused(exc.code, exc.message) if exc.code in {
            "AUTHORISATION_SIGNATURE_INVALID",
            "AUTHORISATION_STATEMENT_INVALID",
        } else ServiceError(exc.code, exc.message)
        append_audit(
            session,
            actor=actor,
            action="target_manual_approval_refused",
            object_type="target",
            object_id=str(target.id),
            detail={
                "host": target.host,
                "authorisation_ref": authorisation_ref.strip(),
                "approver_name": approver_name.strip(),
                "code": exc.code,
                "reason": exc.message,
            },
            now=moment,
        )
        raise refused from exc

    if verified.host != normalise_host(target.host) or verified.target_kind != target.kind.value:
        raise AuthorisationRefused(
            "AUTHORISATION_TARGET_MISMATCH",
            "The signed statement authorises a different target",
        )

    target.state = TargetState.VERIFIED
    target.verification_method = VerificationMethod.MANUAL
    target.authorisation_ref = verified.authorisation_ref
    target.approved_by = verified.approver_name
    target.authorisation_statement = verified.text
    target.authorisation_signature = signature.strip()
    target.verified_at = moment
    target.verification_expires_at = verified.expires_at
    target.last_checked_at = moment
    target.failure_reason = None
    append_audit(
        session,
        actor=actor,
        action="target_manually_approved",
        object_type="target",
        object_id=str(target.id),
        detail={
            "host": target.host,
            "kind": target.kind.value,
            "authorisation_ref": target.authorisation_ref,
            "approver_name": target.approved_by,
            "expires_at": target.verification_expires_at.isoformat(),
            "statement": verified.text,
            "statement_sha256": verified.digest,
            "signature_verified": True,
        },
        now=moment,
    )
    return target


def recheck_expired_verifications(
    session: Session, *, actor: str, now: datetime | None = None
) -> list[Target]:
    """Expiry is enforced by the gate regardless; this records the state change."""

    moment = now or _now()
    stale = session.execute(
        select(Target).where(
            Target.state == TargetState.VERIFIED,
            Target.verification_expires_at <= moment,
        )
    ).scalars().all()
    for target in stale:
        target.state = TargetState.EXPIRED
        append_audit(
            session,
            actor=actor,
            action="target_verification_expired",
            object_type="target",
            object_id=str(target.id),
            detail={"host": target.host},
            now=moment,
        )
    return stale


# --------------------------------------------------------------------------- #
# Engagements
# --------------------------------------------------------------------------- #


def create_engagement(
    session: Session,
    *,
    name: str,
    target_ids: list[uuid.UUID],
    allowed_profiles: list[Profile],
    not_before: datetime,
    not_after: datetime,
    authoriser_name: str,
    authoriser_email: str | None = None,
    authorisation_ref: str | None = None,
    excluded_hosts: list[str] | None = None,
    allowed_ports: list[int] | None = None,
    max_requests_per_second: int | None = None,
    description: str | None = None,
    actor: str,
) -> Engagement:
    if not_after <= not_before:
        raise ServiceError("INVALID_WINDOW", "not_after must be later than not_before")
    if not allowed_profiles:
        raise ServiceError("NO_PROFILES", "At least one profile must be allowed")
    if not authoriser_name.strip():
        raise ServiceError("MISSING_AUTHORISER", "A named authoriser is required")
    if not target_ids:
        raise ServiceError("NO_TARGETS", "An engagement needs at least one target")

    settings = get_settings()
    rps = max_requests_per_second or settings.default_max_requests_per_second
    if rps < 1 or rps > 50:
        raise ServiceError("INVALID_RATE", "max_requests_per_second must be between 1 and 50")

    targets = session.execute(
        select(Target).where(Target.id.in_(target_ids))
    ).scalars().all()
    if len(targets) != len(set(target_ids)):
        raise ServiceError("UNKNOWN_TARGET", "One or more target ids do not exist")

    engagement = Engagement(
        name=name,
        description=description,
        state=EngagementState.DRAFT,
        allowed_profiles=[p.value for p in allowed_profiles],
        excluded_hosts=[normalise_host(h) for h in (excluded_hosts or []) if h.strip()],
        allowed_ports=sorted(set(allowed_ports or [])),
        not_before=not_before,
        not_after=not_after,
        max_requests_per_second=rps,
        authoriser_name=authoriser_name.strip(),
        authoriser_email=authoriser_email,
        authorisation_ref=authorisation_ref,
    )
    session.add(engagement)
    session.flush()
    for target in targets:
        session.add(EngagementTarget(engagement_id=engagement.id, target_id=target.id))
    session.flush()
    append_audit(
        session,
        actor=actor,
        action="engagement_created",
        object_type="engagement",
        object_id=str(engagement.id),
        detail={
            "name": name,
            "targets": [t.host for t in targets],
            "allowed_profiles": [p.value for p in allowed_profiles],
            "excluded_hosts": engagement.excluded_hosts,
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "authoriser_name": engagement.authoriser_name,
        },
    )
    return engagement


def activate_engagement(
    session: Session, *, engagement: Engagement, actor: str
) -> Engagement:
    """Activation is refused unless every precondition of a lawful scan holds."""

    scope = load_scope(session, engagement.id)
    if not scope.verified_hosts:
        raise ServiceError(
            "NO_VERIFIED_TARGETS",
            "Engagement has no verified targets; verify or approve a target first",
        )
    if not (engagement.authoriser_name or "").strip():
        raise ServiceError("MISSING_AUTHORISER", "A named authoriser is required")

    engagement.state = EngagementState.ACTIVE
    engagement.activated_at = _now()
    engagement.suspended_at = None
    append_audit(
        session,
        actor=actor,
        action="engagement_activated",
        object_type="engagement",
        object_id=str(engagement.id),
        detail={
            "verified_hosts": sorted(scope.verified_hosts),
            "not_after": engagement.not_after.isoformat(),
            "max_requests_per_second": engagement.max_requests_per_second,
        },
    )
    return engagement


def set_engagement_state(
    session: Session, *, engagement: Engagement, state: EngagementState, actor: str
) -> Engagement:
    engagement.state = state
    if state == EngagementState.SUSPENDED:
        engagement.suspended_at = _now()
    append_audit(
        session,
        actor=actor,
        action=f"engagement_{state.value}",
        object_type="engagement",
        object_id=str(engagement.id),
        detail={"state": state.value},
    )
    return engagement


# --------------------------------------------------------------------------- #
# Runs
# --------------------------------------------------------------------------- #


@dataclass
class RunResult:
    run: ScanRun
    job_ids: list[uuid.UUID]


def create_run(
    session: Session,
    *,
    engagement: Engagement,
    profile: Profile,
    actor: str,
    now: datetime | None = None,
) -> RunResult:
    """Enforcement point 1: refuse at enqueue with a clear error, and record it.

    The whole enqueue is atomic - no run, no jobs - so a partly-authorised
    engagement cannot half-scan.
    """

    moment = now or _now()
    settings = get_settings()

    switch = read_kill_switch(session)
    if switch.engaged:
        raise KillSwitchEngaged(
            "KILL_SWITCH_ENGAGED",
            f"All scanning is stopped: {switch.reason or 'kill switch engaged'}",
        )

    scope = load_scope(session, engagement.id)
    targets = session.execute(
        select(Target)
        .join(EngagementTarget, EngagementTarget.target_id == Target.id)
        .where(EngagementTarget.engagement_id == engagement.id)
        .order_by(Target.host)
    ).scalars().all()

    if not targets:
        raise ServiceError("NO_TARGETS", "Engagement has no targets")

    port = PROFILE_PORTS[profile]
    try:
        for target in targets:
            assert_in_scope(scope, target.host, port, profile, now=moment)
    except ScopeViolation as violation:
        append_audit(
            session,
            actor=actor,
            action="scope_violation_blocked",
            object_type="engagement",
            object_id=str(engagement.id),
            detail={
                "stage": "enqueue",
                "profile": profile.value,
                "violation": violation.to_dict(),
            },
            now=moment,
        )
        # Commit the refusal so it survives the raised exception: the audit trail
        # of an attempted out-of-scope scan is the point.
        session.commit()
        raise

    scanners = scanners_for_profile(profile)
    if not scanners:
        # The gate allowed it, but this phase has nothing to run: refuse loudly
        # rather than queue a run that stores nothing and looks like a pass.
        raise ServiceError(
            "PROFILE_HAS_NO_SCANNERS",
            f"No scanner is implemented for the '{profile.value}' profile yet "
            "(Phase 2 implements discovery and tls)",
        )

    run = ScanRun(
        engagement_id=engagement.id,
        profile=profile,
        state=RunState.QUEUED,
        requested_by=actor,
        created_at=moment,
    )
    session.add(run)
    session.flush()

    jobs: list[ScanJob] = []
    for target in targets:
        for scanner in scanners:
            job = ScanJob(
                run_id=run.id,
                engagement_id=engagement.id,
                scanner=scanner.name,
                host=normalise_host(target.host),
                port=port,
                service=profile.value,
                profile=profile,
                state=JobState.QUEUED,
                enqueued_at=moment,
            )
            session.add(job)
            jobs.append(job)
    session.flush()

    append_audit(
        session,
        actor=actor,
        action="scan_enqueued",
        object_type="scan_run",
        object_id=str(run.id),
        detail={
            "engagement_id": str(engagement.id),
            "profile": profile.value,
            "jobs": len(jobs),
            "hosts": [job.host for job in jobs],
            "max_requests_per_second": scope.max_requests_per_second,
            "execution_mode": settings.execution_mode,
        },
        now=moment,
    )
    session.commit()

    job_ids = [job.id for job in jobs]
    if settings.execution_mode == "inline":
        _run_inline(job_ids)
    else:
        try:
            mapping = _enqueue(job_ids)
        except Exception as exc:
            # The run exists but nothing will pick it up: say so loudly rather
            # than leaving a queued run that never progresses.
            session.rollback()
            for job in jobs:
                job.state = JobState.FAILED
                job.error = f"QUEUE_UNAVAILABLE: {type(exc).__name__}"
            run.state = RunState.FAILED
            run.error = f"QUEUE_UNAVAILABLE: {type(exc).__name__}: {exc}"
            run.finished_at = _now()
            session.commit()
            raise QueueUnavailable(
                "QUEUE_UNAVAILABLE", f"Could not enqueue jobs: {type(exc).__name__}: {exc}"
            ) from exc
        for job in jobs:
            job.rq_job_id = mapping.get(str(job.id))
        session.commit()

    return RunResult(run=run, job_ids=job_ids)


def _enqueue(job_ids: list[uuid.UUID]) -> dict[str, str]:
    from app.jobs import enqueue_job_ids

    return enqueue_job_ids(job_ids)


def _run_inline(job_ids: list[uuid.UUID]) -> None:
    import threading

    from app.db import session_scope
    from app.jobs import execute_job

    def _worker(batch: list[uuid.UUID]) -> None:
        for job_id in batch:
            try:
                with session_scope() as session:
                    execute_job(session, job_id)
            except Exception:  # pragma: no cover - background thread
                import logging

                logging.getLogger(__name__).exception("inline job %s failed", job_id)

    thread = threading.Thread(target=_worker, args=(job_ids,), daemon=True)
    thread.start()


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


def change_finding_status(
    session: Session, *, finding, status, actor: str, note: str | None = None
):
    previous = finding.status
    finding.status = status
    append_audit(
        session,
        actor=actor,
        action="finding_status_changed",
        object_type="finding",
        object_id=str(finding.id),
        detail={
            "from": previous.value,
            "to": status.value,
            "fingerprint": finding.fingerprint,
            "note": note,
        },
    )
    return finding


# --------------------------------------------------------------------------- #
# Kill switch
# --------------------------------------------------------------------------- #


def switch_all_scanning(
    session: Session, *, engaged: bool, actor: str, reason: str | None = None
) -> KillSwitchState:
    from app.killswitch import set_kill_switch

    state = set_kill_switch(session, engaged=engaged, actor=actor, reason=reason)
    append_audit(
        session,
        actor=actor,
        action="kill_switch_engaged" if engaged else "kill_switch_released",
        object_type="system",
        object_id="kill_switch",
        detail={"reason": reason},
    )
    return state


def default_engagement_window(days: int = 14) -> tuple[datetime, datetime]:
    now = _now()
    return now, now + timedelta(days=days)
