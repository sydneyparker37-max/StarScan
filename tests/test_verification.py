"""Proof-of-control verification, with fake DNS and HTTP transports."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import dns.resolver
import pytest

from app.enums import TargetKind, TargetState, VerificationMethod
from app.models import Target
from app.verify import (
    WELL_KNOWN_PATH,
    apply_outcome,
    challenge_for,
    txt_record_name,
    txt_record_value,
    verify_dns_txt,
    verify_domain,
    verify_well_known_file,
)

NOW = datetime(2026, 5, 1, 9, 0, tzinfo=timezone.utc)
TOKEN = "abc123token"


class FakeTxt:
    def __init__(self, value: str) -> None:
        self.strings = [value.encode()]


class FakeResolver:
    def __init__(self, mapping: dict[str, str | None]) -> None:
        self.mapping = mapping

    def resolve(self, name, rdtype):
        if name not in self.mapping or self.mapping[name] is None:
            raise dns.resolver.NXDOMAIN
        return [FakeTxt(self.mapping[name])]


class FakeResponse:
    def __init__(self, status_code=200, text="", url=""):
        self.status_code = status_code
        self.text = text
        self.url = url


class FakeClient:
    def __init__(self, responses: dict[str, FakeResponse]):
        self.responses = responses
        self.requested: list[str] = []

    def get(self, url):
        self.requested.append(url)
        response = self.responses.get(url)
        if response is None:
            raise RuntimeError("no fake response for " + url)
        if not response.url:
            response.url = url
        return response

    def close(self):
        pass


def test_txt_record_name_and_value():
    assert txt_record_name("Example.COM.") == "_scanverify.example.com"
    assert txt_record_value(TOKEN) == "scanner-verify=abc123token"


def test_dns_txt_success():
    outcome = verify_dns_txt(
        "example.com", TOKEN, resolver=FakeResolver({"_scanverify.example.com": txt_record_value(TOKEN)}), now=NOW
    )
    assert outcome.ok
    assert outcome.method == VerificationMethod.DNS_TXT


def test_dns_txt_wrong_token():
    outcome = verify_dns_txt(
        "example.com", TOKEN, resolver=FakeResolver({"_scanverify.example.com": "scanner-verify=other"}), now=NOW
    )
    assert not outcome.ok
    assert "does not match" in outcome.detail


def test_dns_txt_missing_record():
    outcome = verify_dns_txt("example.com", TOKEN, resolver=FakeResolver({}), now=NOW)
    assert not outcome.ok
    assert "No TXT record" in outcome.detail


def test_well_known_file_success():
    url = f"https://example.com{WELL_KNOWN_PATH}"
    outcome = verify_well_known_file(
        "example.com", TOKEN, client=FakeClient({url: FakeResponse(200, TOKEN)}), now=NOW
    )
    assert outcome.ok
    assert outcome.method == VerificationMethod.WELL_KNOWN_FILE


def test_well_known_file_wrong_content():
    url = f"https://example.com{WELL_KNOWN_PATH}"
    outcome = verify_well_known_file(
        "example.com", TOKEN, client=FakeClient({url: FakeResponse(200, "nope")}), now=NOW
    )
    assert not outcome.ok


def test_well_known_file_non_200():
    url = f"https://example.com{WELL_KNOWN_PATH}"
    outcome = verify_well_known_file(
        "example.com", TOKEN, client=FakeClient({url: FakeResponse(404, TOKEN)}), now=NOW
    )
    assert not outcome.ok
    assert "HTTP 404" in outcome.detail


def test_well_known_redirect_to_another_host_is_refused():
    """A redirect must not be able to move the proof onto a third party."""

    url = f"https://example.com{WELL_KNOWN_PATH}"
    outcome = verify_well_known_file(
        "example.com",
        TOKEN,
        client=FakeClient({url: FakeResponse(200, TOKEN, url="https://attacker.test/x")}),
        now=NOW,
    )
    assert not outcome.ok
    assert "redirects" in outcome.detail


def test_domain_verification_falls_back_to_file():
    url = f"https://example.com{WELL_KNOWN_PATH}"
    outcome = verify_domain(
        "example.com",
        TOKEN,
        resolver=FakeResolver({}),
        client=FakeClient({url: FakeResponse(200, TOKEN)}),
        now=NOW,
    )
    assert outcome.ok
    assert outcome.method == VerificationMethod.WELL_KNOWN_FILE


def test_domain_verification_reports_both_failures():
    url = f"https://example.com{WELL_KNOWN_PATH}"
    outcome = verify_domain(
        "example.com",
        TOKEN,
        resolver=FakeResolver({}),
        client=FakeClient({url: FakeResponse(500, "")}),
        now=NOW,
    )
    assert not outcome.ok
    assert "TXT" in outcome.detail and "500" in outcome.detail


def test_failed_verification_revokes_a_previously_verified_target():
    target = Target(kind=TargetKind.DOMAIN, host="example.com", verification_token=TOKEN)
    apply_outcome(target, _ok("__main__"), now=NOW)
    assert target.state == TargetState.VERIFIED
    assert target.verification_expires_at == NOW + timedelta(days=90)

    apply_outcome(target, _failed(), now=NOW)
    assert target.state == TargetState.VERIFICATION_FAILED
    assert target.verified_at is None
    assert target.verification_expires_at is None
    assert "missing" in target.failure_reason


def test_challenge_offers_both_domain_mechanisms():
    target = Target(
        kind=TargetKind.DOMAIN,
        host="example.com",
        verification_token=TOKEN,
        state=TargetState.PENDING_VERIFICATION,
    )
    challenge = challenge_for(target)
    methods = {option["method"] for option in challenge["options"]}
    assert methods == {"dns_txt", "well_known_file"}
    assert challenge["options"][0]["value"] == txt_record_value(TOKEN)


def test_challenge_for_ip_requires_manual_approval():
    target = Target(kind=TargetKind.IP, host="10.0.0.5", state=TargetState.PENDING_VERIFICATION)
    challenge = challenge_for(target)
    assert challenge["options"][0]["method"] == "manual"


# helpers ----------------------------------------------------------------


def _ok(detail: str):
    from app.verify import VerificationOutcome

    return VerificationOutcome(True, VerificationMethod.DNS_TXT, detail, NOW)


def _failed():
    from app.verify import VerificationOutcome

    return VerificationOutcome(False, VerificationMethod.DNS_TXT, "TXT record missing", NOW + timedelta(days=1))
