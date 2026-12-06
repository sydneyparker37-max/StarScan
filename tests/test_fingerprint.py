"""Fingerprinting and deduplication rules (design doc 3.2)."""

from __future__ import annotations

import uuid

from app.enums import Category, Confidence, Severity
from app.normalise import (
    asset_identity,
    fingerprint,
    normalise,
    normalise_locator,
    primary_identifier,
)
from app.scanners.base import RawFinding

ENGAGEMENT = uuid.uuid4()


def raw(**overrides) -> RawFinding:
    defaults = dict(
        title="Weak TLS protocol",
        category=Category.TLS,
        severity=Severity.MEDIUM,
        confidence=Confidence.FIRM,
        host="example.com",
        port=443,
        service="https",
        locator="https://example.com/",
        cve_ids=[],
        cwe_ids=["CWE-327"],
        source_scanner="testssl",
        source_ref="tls1_0",
    )
    defaults.update(overrides)
    return RawFinding(**defaults)


def fp(finding: RawFinding) -> str:
    return normalise(finding, engagement_id=ENGAGEMENT).fingerprint


def test_same_issue_from_two_scanners_shares_a_fingerprint():
    a = raw(source_scanner="testssl", source_ref="tls1_0")
    b = raw(source_scanner="nmap", source_ref="ssl-enum-ciphers")
    # Same CWE -> same primary identifier -> same fingerprint.
    assert fp(a) == fp(b)


def test_version_bump_does_not_create_a_new_finding():
    old = raw(category=Category.SCA, locator="openssl 3.0.2", cve_ids=["CVE-2024-1111"], source_scanner="trivy")
    new = raw(category=Category.SCA, locator="openssl 3.0.13", cve_ids=["CVE-2024-1111"], source_scanner="trivy")
    assert fp(old) == fp(new)


def test_query_string_does_not_create_a_new_finding():
    a = raw(locator="https://example.com/login?session=1")
    b = raw(locator="https://example.com/login?session=2")
    assert fp(a) == fp(b)


def test_different_paths_stay_apart():
    a = raw(locator="https://example.com/admin")
    b = raw(locator="https://example.com/login")
    assert fp(a) != fp(b)


def test_two_cves_on_one_host_stay_apart():
    a = raw(cve_ids=["CVE-2024-0001"])
    b = raw(cve_ids=["CVE-2024-0002"])
    assert fp(a) != fp(b)


def test_different_engagements_do_not_collide():
    finding = raw()
    other = uuid.uuid4()
    assert (
        normalise(finding, engagement_id=ENGAGEMENT).fingerprint
        != normalise(finding, engagement_id=other).fingerprint
    )


def test_cname_change_does_not_fork_the_asset():
    assert asset_identity("example.com", 443, "https") == asset_identity("EXAMPLE.com.", 443, "HTTPS")


def test_different_ports_are_different_assets():
    assert asset_identity("example.com", 443, "https") != asset_identity("example.com", 8443, "https")


def test_primary_identifier_precedence():
    assert (
        primary_identifier(
            cve_ids=["cve-2024-9999"], cwe_ids=["CWE-79"], source_scanner="nuclei", source_ref="x"
        )
        == "CVE-2024-9999"
    )
    assert (
        primary_identifier(cve_ids=[], cwe_ids=["CWE-79"], source_scanner="nuclei", source_ref="x")
        == "CWE-79"
    )
    assert (
        primary_identifier(cve_ids=[], cwe_ids=[], source_scanner="nuclei", source_ref="tech-detect")
        == "nuclei:tech-detect"
    )


def test_fingerprint_is_sha256_hex():
    value = fingerprint(
        engagement_id=ENGAGEMENT, category="tls", asset="a:443:https", primary="CWE-327", locator="/"
    )
    assert len(value) == 64
    int(value, 16)


def test_locator_normalisation_strips_versions_for_packages():
    assert normalise_locator(Category.SCA, "Django@4.2.1") == "django"
    assert normalise_locator(Category.CONTAINER, "debian:11") == "debian"
    assert normalise_locator(Category.WEB, "/admin/") == "/admin"
