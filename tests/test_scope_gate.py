"""The scope gate is the thing that keeps the product lawful (design doc 4.3).

Every case that must fail is here, plus the matching cases that must pass, so a
future refactor cannot quietly widen scope.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.enums import EngagementState, Profile
from app.scope import (
    ENGAGEMENT_EXPIRED,
    ENGAGEMENT_NOT_ACTIVE,
    ENGAGEMENT_NOT_YET_VALID,
    HOST_EXCLUDED,
    HOST_NOT_IN_SCOPE,
    INVALID_HOST,
    INVALID_PORT,
    MISSING_AUTHORISER,
    NO_VERIFIED_TARGETS,
    PORT_NOT_ALLOWED,
    PROFILE_NOT_ALLOWED,
    TARGET_VERIFICATION_EXPIRED,
    EngagementScope,
    ScopeViolation,
    assert_in_scope,
    host_matches_pattern,
    load_scope,
    normalise_host,
    select_in_scope_hosts,
)

NOW = datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc)


def make_scope(**overrides) -> EngagementScope:
    defaults = dict(
        engagement_id=uuid.uuid4(),
        state=EngagementState.ACTIVE,
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=30),
        allowed_profiles=frozenset({"discovery", "tls"}),
        verified_hosts=frozenset({"example.com"}),
        excluded_hosts=frozenset(),
        allowed_ports=frozenset(),
        max_requests_per_second=2,
        authoriser_name="Ada Byron",
        authoriser_email="ada@example.com",
        authorisation_ref="AUTH-2026-001",
        expired_hosts=frozenset(),
    )
    defaults.update(overrides)
    return EngagementScope(**defaults)


def code_of(scope: EngagementScope, host: str, port: int | None, profile=Profile.DISCOVERY) -> str:
    with pytest.raises(ScopeViolation) as excinfo:
        assert_in_scope(scope, host, port, profile, now=NOW)
    return excinfo.value.code


# --------------------------------------------------------------------------- #
# Allowed
# --------------------------------------------------------------------------- #


def test_verified_host_is_allowed():
    assert assert_in_scope(make_scope(), "example.com", 443, Profile.TLS, now=NOW) is None


def test_case_and_trailing_dot_are_normalised():
    assert assert_in_scope(make_scope(), "  EXAMPLE.com.  ", 443, Profile.TLS, now=NOW) is None


def test_cidr_target_allows_member_ip():
    scope = make_scope(verified_hosts=frozenset({"10.0.0.0/24"}), allowed_profiles=frozenset({"discovery"}))
    assert assert_in_scope(scope, "10.0.0.5", None, Profile.DISCOVERY, now=NOW) is None


def test_wildcard_entry_allows_subdomain():
    scope = make_scope(verified_hosts=frozenset({"*.example.com"}))
    assert assert_in_scope(scope, "api.example.com", None, Profile.DISCOVERY, now=NOW) is None


def test_port_in_allowlist_is_allowed():
    scope = make_scope(allowed_ports=frozenset({443}), allowed_profiles=frozenset({"tls"}))
    assert assert_in_scope(scope, "example.com", 443, Profile.TLS, now=NOW) is None


# --------------------------------------------------------------------------- #
# Must fail
# --------------------------------------------------------------------------- #


def test_unknown_host_is_refused():
    assert code_of(make_scope(), "evil.example.net", 443) == HOST_NOT_IN_SCOPE


def test_suffix_attack_is_refused():
    """A verified example.com must never authorise notexample.com."""

    assert code_of(make_scope(), "notexample.com", 443) == HOST_NOT_IN_SCOPE


def test_subdomain_needs_its_own_verification_or_wildcard():
    assert code_of(make_scope(), "www.example.com", 443) == HOST_NOT_IN_SCOPE


def test_wildcard_does_not_match_the_apex():
    scope = make_scope(verified_hosts=frozenset({"*.example.com"}))
    assert code_of(scope, "example.com", 443) == HOST_NOT_IN_SCOPE


def test_excluded_host_wins_over_verified_host():
    scope = make_scope(
        verified_hosts=frozenset({"example.com", "payment.example.com"}),
        excluded_hosts=frozenset({"payment.example.com"}),
    )
    assert code_of(scope, "payment.example.com", 443) == HOST_EXCLUDED


def test_exclusion_covers_subdomains():
    scope = make_scope(
        verified_hosts=frozenset({"*.example.com"}), excluded_hosts=frozenset({"cdn.example.com"})
    )
    assert code_of(scope, "static.cdn.example.com", 443) == HOST_EXCLUDED


def test_ip_outside_cidr_is_refused():
    scope = make_scope(verified_hosts=frozenset({"10.0.0.0/24"}))
    assert code_of(scope, "10.0.1.5", None) == HOST_NOT_IN_SCOPE


def test_draft_engagement_is_refused():
    scope = make_scope(state=EngagementState.DRAFT)
    assert code_of(scope, "example.com", 443) == ENGAGEMENT_NOT_ACTIVE


def test_suspended_engagement_is_refused():
    scope = make_scope(state=EngagementState.SUSPENDED)
    assert code_of(scope, "example.com", 443) == ENGAGEMENT_NOT_ACTIVE


def test_expired_window_is_refused():
    scope = make_scope(not_after=NOW - timedelta(seconds=1))
    assert code_of(scope, "example.com", 443) == ENGAGEMENT_EXPIRED


def test_window_not_yet_open_is_refused():
    scope = make_scope(not_before=NOW + timedelta(hours=1))
    assert code_of(scope, "example.com", 443) == ENGAGEMENT_NOT_YET_VALID


def test_profile_not_allowed_is_refused():
    assert code_of(make_scope(), "example.com", 443, Profile.WEB_ACTIVE) == PROFILE_NOT_ALLOWED


def test_missing_authoriser_is_refused():
    scope = make_scope(authoriser_name="  ")
    assert code_of(scope, "example.com", 443) == MISSING_AUTHORISER


def test_no_verified_targets_is_refused():
    scope = make_scope(verified_hosts=frozenset())
    assert code_of(scope, "example.com", 443) == NO_VERIFIED_TARGETS


def test_expired_target_verification_is_refused_with_its_own_code():
    # One live target keeps the engagement scannable, so the gate reaches the
    # per-host checks and can explain precisely why the stale one is refused.
    scope = make_scope(
        verified_hosts=frozenset({"example.com"}),
        expired_hosts=frozenset({"old.example.com"}),
    )
    assert code_of(scope, "old.example.com", 443) == TARGET_VERIFICATION_EXPIRED
    assert code_of(scope, "new.example.com", 443) == HOST_NOT_IN_SCOPE
    assert assert_in_scope(scope, "example.com", 443, Profile.TLS, now=NOW) is None


def test_port_outside_allowlist_is_refused():
    scope = make_scope(allowed_ports=frozenset({443}), allowed_profiles=frozenset({"tls"}))
    assert code_of(scope, "example.com", 22, Profile.TLS) == PORT_NOT_ALLOWED


def test_port_zero_is_refused():
    assert code_of(make_scope(), "example.com", 0) == INVALID_PORT


def test_empty_host_is_refused():
    assert code_of(make_scope(), "   ", 443) == INVALID_HOST


def test_engagement_with_nothing_verified_is_refused_before_any_host_check():
    scope = make_scope(verified_hosts=frozenset())
    assert code_of(scope, "anything.example", 443) == NO_VERIFIED_TARGETS


# --------------------------------------------------------------------------- #
# Post-scan filter (4.3, point 3)
# --------------------------------------------------------------------------- #


def test_post_scan_filter_drops_off_scope_hosts():
    scope = make_scope(verified_hosts=frozenset({"example.com"}))
    allowed, blocked = select_in_scope_hosts(
        scope, ["example.com", "cdn.thirdparty.net", "evil.example.com", "EXAMPLE.com"]
    )
    assert allowed == ["example.com"]
    assert {entry["host"] for entry in blocked} == {"cdn.thirdparty.net", "evil.example.com"}
    assert all("code" in entry for entry in blocked)


def test_post_scan_filter_respects_exclusions():
    scope = make_scope(
        verified_hosts=frozenset({"example.com"}), excluded_hosts=frozenset({"pay.example.com"})
    )
    allowed, blocked = select_in_scope_hosts(scope, ["pay.example.com"])
    assert allowed == []
    assert blocked[0]["code"] == HOST_EXCLUDED


# --------------------------------------------------------------------------- #
# Pattern helpers
# --------------------------------------------------------------------------- #


def test_host_matches_pattern_boundaries():
    assert host_matches_pattern("a.example.com", "*.example.com")
    assert not host_matches_pattern("example.com", "*.example.com")
    assert not host_matches_pattern("badexample.com", "example.com")
    assert host_matches_pattern("10.1.2.3", "10.1.0.0/16")
    assert not host_matches_pattern("10.2.0.1", "10.1.0.0/16")


def test_normalise_host():
    assert normalise_host(" Example.COM. ") == "example.com"
    assert normalise_host("[::1]") == "::1"


# --------------------------------------------------------------------------- #
# Loading a snapshot from the database
# --------------------------------------------------------------------------- #


def test_load_scope_reads_verified_and_expired_targets(session):
    from app.enums import TargetKind, TargetState
    from app.models import Engagement, EngagementTarget, Target

    now = datetime.now(timezone.utc)
    engagement = Engagement(
        name="Load scope",
        state=EngagementState.ACTIVE,
        allowed_profiles=["discovery"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=1),
        authoriser_name="Ada Byron",
    )
    session.add(engagement)
    session.flush()

    fresh = Target(
        kind=TargetKind.DOMAIN,
        host="fresh.example.com",
        state=TargetState.VERIFIED,
        verified_at=now,
        verification_expires_at=now + timedelta(days=10),
    )
    stale = Target(
        kind=TargetKind.DOMAIN,
        host="stale.example.com",
        state=TargetState.VERIFIED,
        verified_at=now - timedelta(days=100),
        verification_expires_at=now - timedelta(days=1),
    )
    session.add_all([fresh, stale])
    session.flush()
    session.add_all(
        [
            EngagementTarget(engagement_id=engagement.id, target_id=fresh.id),
            EngagementTarget(engagement_id=engagement.id, target_id=stale.id),
        ]
    )
    session.flush()

    scope = load_scope(session, engagement.id)
    assert scope.verified_hosts == frozenset({"fresh.example.com"})
    assert scope.expired_hosts == frozenset({"stale.example.com"})
    assert_in_scope(scope, "fresh.example.com", None, Profile.DISCOVERY)
    with pytest.raises(ScopeViolation) as excinfo:
        assert_in_scope(scope, "stale.example.com", None, Profile.DISCOVERY)
    assert excinfo.value.code == TARGET_VERIFICATION_EXPIRED
