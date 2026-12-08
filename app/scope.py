"""The scope gate.

This is the security boundary that keeps the product lawful (design doc 2.1,
4.3). It is deliberately a *pure* function over an immutable snapshot so it can
be unit-tested exhaustively without a database, a network or a scanner. The only
thing that touches the database is :func:`load_scope`.

Three enforcement points call into this module:

1. ``services.create_run``  - refuse at enqueue.
2. ``jobs.run_scan_job``    - refuse in the worker, after re-reading the DB; then
   resolve the host once (``app.resolution``) and check every address it points
   at (:func:`pin_resolved_address`) so a name cannot be re-pointed between the
   check and the scan.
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

from app.authorisation import AuthorisationError, verify_signed_statement
from app.config import get_settings
from app.enums import EngagementState, Profile, TargetState, VerificationMethod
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
DNS_RESOLUTION_FAILED = "DNS_RESOLUTION_FAILED"
DNS_ADDRESS_NOT_IN_SCOPE = "DNS_ADDRESS_NOT_IN_SCOPE"
DNS_UNSAFE_ADDRESS = "DNS_UNSAFE_ADDRESS"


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


def _is_public_unicast(address) -> bool:
    """Globally routable unicast only.

    ``is_global`` alone is not enough: multicast addresses report as global, and
    a name resolving to one must never be scanned on the strength of a hostname.
    """

    return bool(
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_private
    )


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


def pin_resolved_address(
    scope: EngagementScope, host: str, addresses: Iterable[str]
) -> str:
    """Validate where ``host`` resolves and return the address to scan.

    A hostname authorisation is not an address authorisation: between the gate's
    name check and the scanner opening a socket, DNS can point the name anywhere
    (a deliberate rebinding, an expired record, an attacker-controlled zone).
    The worker therefore resolves the name itself and checks every address, then
    hands the scanner that address instead of the name.

    Rules, applied to *every* address the name resolves to:

    - excluded patterns refuse it, exactly as they do for a name;
    - an address inside a verified IP/CIDR target is authorised;
    - when the engagement authorises no address space at all, only a globally
      routable address is accepted - loopback, RFC1918, link-local, CGNAT,
      multicast, unspecified and reserved ranges have to be authorised as a
      CIDR before a hostname may send traffic there;
    - when the engagement *does* authorise address space, an address outside it
      is refused rather than scanned.

    Returns the lowest-sorted checked address so one scan cannot fan out to
    addresses nobody validated. Raises :class:`ScopeViolation` otherwise.
    """

    host_n = normalise_host(host)
    if not host_n:
        raise ScopeViolation(INVALID_HOST, "Empty host", host=host)

    candidates = [str(value).strip() for value in addresses if str(value).strip()]
    if not candidates:
        raise ScopeViolation(
            DNS_RESOLUTION_FAILED,
            f"{host_n} resolved to no addresses; nothing can be authorised",
            host=host_n,
        )

    checked: list[str] = []
    for raw in candidates:
        text = raw.split("%", 1)[0]  # drop an IPv6 zone id
        try:
            address = ip_address(text)
        except ValueError:
            raise ScopeViolation(
                DNS_ADDRESS_NOT_IN_SCOPE,
                f"{host_n} resolved to {raw!r}, which is not an IP address",
                host=host_n,
                address=raw,
            ) from None
        text = str(address)

        violation = _violation_for_host(scope, text)
        if violation is None:
            checked.append(text)
            continue
        if violation.code != HOST_NOT_IN_SCOPE:
            # Excluded or expired range: the address carries its own refusal.
            raise violation

        has_address_space = any(
            _is_ip(normalise_host(pattern)) or "/" in normalise_host(pattern)
            for pattern in scope.verified_hosts
        )
        if has_address_space:
            raise ScopeViolation(
                DNS_ADDRESS_NOT_IN_SCOPE,
                f"{host_n} resolves to {text}, outside the engagement's authorised ranges",
                host=host_n,
                address=text,
            )
        if not _is_public_unicast(address):
            raise ScopeViolation(
                DNS_UNSAFE_ADDRESS,
                f"{host_n} resolves to {text}, which is not a publicly routable address; "
                "authorise the range as a CIDR target to scan internal space",
                host=host_n,
                address=text,
            )
        checked.append(text)

    # A literal must resolve to itself: if the resolver disagrees with the host
    # string, the job is for an address the gate never saw.
    if _is_ip(host_n) and str(ip_address(host_n)) not in checked:
        raise ScopeViolation(
            DNS_ADDRESS_NOT_IN_SCOPE,
            f"{host_n} resolved to {sorted(checked)}, which does not include the host itself",
            host=host_n,
            addresses=sorted(checked),
        )

    return sorted(checked, key=lambda value: (ip_address(value).version, ip_address(value)))[0]


def _manual_proof_expiry(target: Target, host: str) -> datetime | None:
    """Re-verify a manual approval's signed statement; ``None`` means it fails.

    The row is evidence, not authority. Checking the signature again on every
    read is what makes key rotation, an edited record, or a pre-upgrade
    self-asserted approval stop counting instead of being trusted forever.
    """

    statement_text = target.authorisation_statement or ""
    signature = target.authorisation_signature or ""
    if not statement_text or not signature:
        return None
    try:
        statement = verify_signed_statement(
            statement_text, signature, get_settings().authorisation_public_key
        )
    except AuthorisationError:
        return None
    if statement.target_kind != target.kind.value or statement.host != host:
        return None
    return statement.expires_at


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
        expiry = target.verification_expires_at
        if target.verification_method == VerificationMethod.MANUAL:
            expiry = _manual_proof_expiry(target, host)
        if (
            target.state == TargetState.VERIFIED
            and expiry is not None
            and _now(expiry) > now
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
