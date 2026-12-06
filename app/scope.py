"""The scope gate.

This is the security boundary that keeps the product lawful (design doc 2.1,
4.3). It is deliberately a *pure* function over an immutable snapshot so it can
be unit-tested exhaustively without a database, a network or a scanner. The only
thing that touches the database is :func:`load_scope`.

Three enforcement points call into this module:

1. ``services.create_run``  - refuse at enqueue.
2. ``jobs.run_scan_job``    - refuse in the worker, after re-reading the DB.
3. ``jobs.run_scan_job``    - drop post-scan hosts that were never in scope.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from typing import Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import EngagementState, Profile, TargetState
from app.models import Engagement, EngagementTarget, Target


class ScopeViolation(Exception):
    """Raised when a host, port or profile is not authorised.

    ``code`` is stable and machine-readable so the API, the audit log and the
    operator's error message all say the same thing.
    """

    def __init__(self, code: str, message: str, **context: object) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.context = context

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, **self.context}


# Violation codes.
ENGAGEMENT_NOT_ACTIVE = "ENGAGEMENT_NOT_ACTIVE"
ENGAGEMENT_NOT_YET_VALID = "ENGAGEMENT_NOT_YET_VALID"
ENGAGEMENT_EXPIRED = "ENGAGEMENT_EXPIRED"
PROFILE_NOT_ALLOWED = "PROFILE_NOT_ALLOWED"
HOST_NOT_IN_SCOPE = "HOST_NOT_IN_SCOPE"
HOST_EXCLUDED = "HOST_EXCLUDED"
TARGET_VERIFICATION_EXPIRED = "TARGET_VERIFICATION_EXPIRED"
NO_VERIFIED_TARGETS = "NO_VERIFIED_TARGETS"
MISSING_AUTHORISER = "MISSING_AUTHORISER"
PORT_NOT_ALLOWED = "PORT_NOT_ALLOWED"
INVALID_PORT = "INVALID_PORT"
INVALID_HOST = "INVALID_HOST"


@dataclass(frozen=True)
class EngagementScope:
    """Everything the gate needs, and nothing else.

    Built once per enqueue and once per job. Frozen so a caller cannot mutate
    scope mid-flight to widen it.
    """

    engagement_id: uuid.UUID
    state: EngagementState
    not_before: datetime
    not_after: datetime
    allowed_profiles: frozenset[str]
    verified_hosts: frozenset[str]
    excluded_hosts: frozenset[str]
    allowed_ports: frozenset[int] = field(default_factory=frozenset)
    max_requests_per_second: int = 2
    authoriser_name: str | None = None
    authoriser_email: str | None = None
    authorisation_ref: str | None = None
    expired_hosts: frozenset[str] = field(default_factory=frozenset)

    def to_audit_dict(self) -> dict:
        return {
            "engagement_id": str(self.engagement_id),
            "state": str(self.state),
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "allowed_profiles": sorted(self.allowed_profiles),
            "verified_hosts": sorted(self.verified_hosts),
            "excluded_hosts": sorted(self.excluded_hosts),
            "expired_hosts": sorted(self.expired_hosts),
            "allowed_ports": sorted(self.allowed_ports),
            "max_requests_per_second": self.max_requests_per_second,
            "authoriser_name": self.authoriser_name,
        }


def normalise_host(value: str) -> str:
    """Lowercase, strip surrounding whitespace, brackets and any trailing dot."""

    host = (value or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.rstrip(".")


def _is_ip(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _as_network(pattern: str):
    try:
        return ip_network(pattern, strict=False)
    except ValueError:
        return None


def host_matches_pattern(host: str, pattern: str) -> bool:
    """Does ``host`` fall under an authorised ``pattern``?

    - exact match for domains and single IPs
    - ``*.example.com`` matches subdomains only (the apex stays separate)
    - ``10.0.0.0/24`` matches IPs inside it

    A verified ``example.com`` never authorises ``notexample.com``: matching is
    on label boundaries, never string suffixes.
    """

    host = normalise_host(host)
    pattern = normalise_host(pattern)
    if not host or not pattern:
        return False

    if pattern.startswith("*."):
        base = pattern[2:]
        if not base:
            return False
        return host.endswith("." + base)

    if "/" in pattern:
        network = _as_network(pattern)
        if network is None:
            return False
        try:
            return ip_address(host) in network
        except ValueError:
            return False

    return host == pattern


def _matches_with_subdomains(host: str, pattern: str) -> bool:
    """Used for exclusions: excluding a host must also exclude its children."""

    if host_matches_pattern(host, pattern):
        return True
    host_n = normalise_host(host)
    pattern_n = normalise_host(pattern)
    if not pattern_n or "/" in pattern_n or pattern_n.startswith("*."):
        return False
    return host_n.endswith("." + pattern_n)


def _now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now


def _violation_for_host(
    scope: EngagementScope, host: str
) -> ScopeViolation | None:
    """Host-only check, shared by the pre-scan gate and the post-scan filter."""

    host_n = normalise_host(host)
    if not host_n:
        return ScopeViolation(INVALID_HOST, "Empty host", host=host)

    for excluded in scope.excluded_hosts:
        if _matches_with_subdomains(host_n, excluded):
            return ScopeViolation(
                HOST_EXCLUDED,
                f"{host_n} is an excluded host on this engagement",
                host=host_n,
                excluded_pattern=normalise_host(excluded),
            )

    for verified in scope.verified_hosts:
        if host_matches_pattern(host_n, verified):
            return None

    for expired in scope.expired_hosts:
        if host_matches_pattern(host_n, expired):
            return ScopeViolation(
                TARGET_VERIFICATION_EXPIRED,
                f"Verification for {expired} has expired; re-verify before scanning",
                host=host_n,
                target=normalise_host(expired),
            )

    return ScopeViolation(
        HOST_NOT_IN_SCOPE,
        f"{host_n} is not a verified target of this engagement",
        host=host_n,
    )


def assert_in_scope(
    scope: EngagementScope,
    host: str,
    port: int | None,
    profile: Profile | str,
    *,
    now: datetime | None = None,
) -> None:
    """Raise :class:`ScopeViolation` unless this work is authorised.

    Returns ``None`` when allowed. ``port=None`` means a host-level check
    (discovery profiles have no single port).
    """

    moment = _now(now)
    profile_value = profile.value if isinstance(profile, Profile) else str(profile)

    if not scope.verified_hosts:
        raise ScopeViolation(
            NO_VERIFIED_TARGETS,
            "Engagement has no verified targets",
            engagement_id=str(scope.engagement_id),
        )

    if not (scope.authoriser_name or "").strip():
        raise ScopeViolation(
            MISSING_AUTHORISER,
            "Engagement has no named authoriser and cannot be scanned",
            engagement_id=str(scope.engagement_id),
        )

    if scope.state != EngagementState.ACTIVE:
        raise ScopeViolation(
            ENGAGEMENT_NOT_ACTIVE,
            f"Engagement is {scope.state.value}; only active engagements may scan",
            engagement_id=str(scope.engagement_id),
            state=scope.state.value,
        )

    if moment < _now(scope.not_before):
        raise ScopeViolation(
            ENGAGEMENT_NOT_YET_VALID,
            "Engagement window has not opened yet",
            not_before=scope.not_before.isoformat(),
        )

    if moment > _now(scope.not_after):
        raise ScopeViolation(
            ENGAGEMENT_EXPIRED,
            "Engagement authorisation window has closed",
            not_after=scope.not_after.isoformat(),
        )

    if profile_value not in scope.allowed_profiles:
        raise ScopeViolation(
            PROFILE_NOT_ALLOWED,
            f"Profile '{profile_value}' is not allowed on this engagement",
            profile=profile_value,
            allowed_profiles=sorted(scope.allowed_profiles),
        )

    host_violation = _violation_for_host(scope, host)
    if host_violation is not None:
        raise host_violation

    if port is not None:
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ScopeViolation(INVALID_PORT, f"Invalid port {port!r}", port=port)
        if scope.allowed_ports and port not in scope.allowed_ports:
            raise ScopeViolation(
                PORT_NOT_ALLOWED,
                f"Port {port} is not in the engagement's allowed port list",
                port=port,
                allowed_ports=sorted(scope.allowed_ports),
            )


def select_in_scope_hosts(
    scope: EngagementScope, hosts: Iterable[str]
) -> tuple[list[str], list[dict]]:
    """Post-scan filter (design doc 4.3, point 3).

    Anything a scanner reported for a host that was not authorised - a redirect
    target, a discovered subdomain, a third-party dependency - is discarded
    before it is stored, and reported back so the caller can audit it.
    """

    allowed: list[str] = []
    blocked: list[dict] = []
    seen: set[str] = set()

    for host in hosts:
        host_n = normalise_host(host)
        if host_n in seen:
            continue
        seen.add(host_n)
        violation = _violation_for_host(scope, host_n)
        if violation is None:
            allowed.append(host_n)
        else:
            blocked.append(violation.to_dict())

    return allowed, blocked


def load_scope(session: Session, engagement_id: uuid.UUID) -> EngagementScope:
    """Read the engagement and its currently-verified targets into a snapshot."""

    engagement = session.get(Engagement, engagement_id)
    if engagement is None:
        raise LookupError(f"Engagement {engagement_id} not found")

    rows: Sequence[Target] = session.execute(
        select(Target)
        .join(EngagementTarget, EngagementTarget.target_id == Target.id)
        .where(EngagementTarget.engagement_id == engagement_id)
    ).scalars().all()

    now = datetime.now(timezone.utc)
    verified: set[str] = set()
    expired: set[str] = set()
    for target in rows:
        host = normalise_host(target.host)
        if (
            target.state == TargetState.VERIFIED
            and target.verification_expires_at is not None
            and _now(target.verification_expires_at) > now
        ):
            verified.add(host)
        elif target.state in (TargetState.VERIFIED, TargetState.EXPIRED):
            expired.add(host)

    return EngagementScope(
        engagement_id=engagement.id,
        state=engagement.state,
        not_before=engagement.not_before,
        not_after=engagement.not_after,
        allowed_profiles=frozenset(engagement.allowed_profiles or []),
        verified_hosts=frozenset(verified),
        excluded_hosts=frozenset(normalise_host(h) for h in (engagement.excluded_hosts or [])),
        allowed_ports=frozenset(int(p) for p in (engagement.allowed_ports or [])),
        max_requests_per_second=int(engagement.max_requests_per_second),
        authoriser_name=engagement.authoriser_name,
        authoriser_email=engagement.authoriser_email,
        authorisation_ref=engagement.authorisation_ref,
        expired_hosts=frozenset(expired),
    )


def assert_in_scope_by_engagement(
    session: Session,
    engagement_id: uuid.UUID,
    host: str,
    port: int | None,
    profile: Profile | str,
    *,
    now: datetime | None = None,
) -> None:
    """Convenience wrapper matching the signature in the design doc."""

    assert_in_scope(load_scope(session, engagement_id), host, port, profile, now=now)
