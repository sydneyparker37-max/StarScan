"""Resolve-then-scan: the worker checks where a name points, then pins it.

A hostname authorisation is not an address authorisation. These cases prove the
gate refuses a resolution that lands somewhere unauthorised, and that the
address it did approve is the one the scanner is told to contact.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.enums import EngagementState
from app.resolution import resolve_addresses
from app.scope import (
    DNS_ADDRESS_NOT_IN_SCOPE,
    DNS_RESOLUTION_FAILED,
    DNS_UNSAFE_ADDRESS,
    HOST_EXCLUDED,
    EngagementScope,
    ScopeViolation,
    pin_resolved_address,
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


def code_of(scope: EngagementScope, host: str, addresses) -> str:
    with pytest.raises(ScopeViolation) as excinfo:
        pin_resolved_address(scope, host, addresses)
    return excinfo.value.code


# --------------------------------------------------------------------------- #
# Resolution itself
# --------------------------------------------------------------------------- #


def test_resolution_is_normalised_and_de_duplicated():
    addresses = resolve_addresses(
        " Example.COM. ",
        resolver=lambda host, port: ["93.184.216.34", "93.184.216.34 ", " 93.184.216.34"],
    )
    assert addresses == ("93.184.216.34",)


def test_resolution_keeps_ipv4_before_ipv6():
    addresses = resolve_addresses(
        "example.com",
        resolver=lambda host, port: ["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"],
    )
    assert addresses == ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")


def test_a_literal_address_never_touches_the_resolver():
    def broken(host, port):
        raise AssertionError("a literal must not be resolved")

    assert resolve_addresses("::1", resolver=broken) == ("::1",)


def test_a_resolver_failure_is_a_scope_violation():
    def broken(host, port):
        raise OSError("temporary failure in name resolution")

    with pytest.raises(ScopeViolation) as excinfo:
        resolve_addresses("example.com", resolver=broken)
    assert excinfo.value.code == DNS_RESOLUTION_FAILED


def test_an_empty_answer_is_a_scope_violation():
    with pytest.raises(ScopeViolation) as excinfo:
        resolve_addresses("example.com", resolver=lambda host, port: [])
    assert excinfo.value.code == DNS_RESOLUTION_FAILED


def test_a_non_address_answer_does_not_count():
    with pytest.raises(ScopeViolation) as excinfo:
        resolve_addresses("example.com", resolver=lambda host, port: ["not-an-ip"])
    assert excinfo.value.code == DNS_RESOLUTION_FAILED


# --------------------------------------------------------------------------- #
# The address policy
# --------------------------------------------------------------------------- #


def test_a_public_address_is_pinned():
    scope = make_scope()
    pinned = pin_resolved_address(
        scope,
        "example.com",
        ("2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"),
    )
    assert pinned == "93.184.216.34"


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "::1",
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "fe80::1",
    ],
)
def test_internal_and_reserved_space_needs_an_authorised_cidr(address):
    """A verified name resolving to internal space is the rebinding case."""

    assert code_of(make_scope(), "example.com", [address]) == DNS_UNSAFE_ADDRESS


def test_an_authorised_cidr_allows_internal_space():
    scope = make_scope(verified_hosts=frozenset({"example.com", "10.0.0.0/8"}))
    assert pin_resolved_address(scope, "example.com", ["10.1.2.3"]) == "10.1.2.3"


def test_an_authorised_single_address_allows_itself():
    scope = make_scope(verified_hosts=frozenset({"93.184.216.34"}))
    assert pin_resolved_address(scope, "93.184.216.34", ["93.184.216.34"]) == "93.184.216.34"


def test_an_address_outside_the_authorised_ranges_is_refused():
    scope = make_scope(verified_hosts=frozenset({"example.com", "10.0.0.0/8"}))
    assert code_of(scope, "example.com", ["192.168.0.10"]) == DNS_ADDRESS_NOT_IN_SCOPE


def test_one_bad_address_refuses_the_whole_name():
    """A rebinding answer that also lists a good address must not be scanned."""

    scope = make_scope()
    assert code_of(scope, "example.com", ["93.184.216.34", "127.0.0.1"]) == DNS_UNSAFE_ADDRESS


def test_an_excluded_range_refuses_the_address():
    scope = make_scope(
        verified_hosts=frozenset({"example.com", "10.0.0.0/8"}),
        excluded_hosts=frozenset({"10.6.0.0/16"}),
    )
    assert code_of(scope, "example.com", ["10.6.1.1"]) == HOST_EXCLUDED


def test_an_empty_resolution_is_refused():
    assert code_of(make_scope(), "example.com", []) == DNS_RESOLUTION_FAILED


def test_a_literal_must_resolve_to_itself():
    """If the resolver disagrees with the host string, the scan is for a
    different address than the one the gate approved."""

    scope = make_scope(verified_hosts=frozenset({"93.184.216.34"}))
    assert code_of(scope, "93.184.216.34", ["93.184.216.35"]) == DNS_ADDRESS_NOT_IN_SCOPE


def test_an_unparsable_address_is_refused():
    assert code_of(make_scope(), "example.com", ["example.com"]) == DNS_ADDRESS_NOT_IN_SCOPE
