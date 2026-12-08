"""Target verification: proof of control before anything is scanned (4.1).

Two mechanisms for domains, both standard practice:

* DNS TXT: ``_scanverify.<domain> TXT "scanner-verify=<token>"``
* Well-known file: ``https://<domain>/.scan-verification.txt`` containing the
  token.

IPs and CIDR ranges have no DNS to abuse, so they go through a signed
authorisation document plus an explicit, named administrator approval. The
signature is Ed25519 over a canonical statement (see ``app.authorisation``) and
is verified against the authoriser's public key, so the approval is a second
party's decision recorded in the audit log - not a bypass flag, and not a string
the operator can type for themselves.

Every check is injected with its resolver / HTTP client so it can be tested
without touching the network, and so failures are reported rather than thrown.
"""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol

import dns.exception
import dns.resolver
import httpx

from app.config import get_settings
from app.enums import TargetKind, TargetState, VerificationMethod
from app.models import Target

TXT_PREFIX = "_scanverify"
TXT_VALUE_PREFIX = "scanner-verify="
WELL_KNOWN_PATH = "/.scan-verification.txt"


@dataclass(frozen=True)
class VerificationOutcome:
    ok: bool
    method: VerificationMethod
    detail: str
    checked_at: datetime

    @property
    def state(self) -> TargetState:
        return TargetState.VERIFIED if self.ok else TargetState.VERIFICATION_FAILED


class ResolverLike(Protocol):
    def resolve(self, name: str, rdtype: str): ...


class HttpClientLike(Protocol):
    def get(self, url: str): ...


def generate_token() -> str:
    return secrets.token_urlsafe(24)


def txt_record_name(host: str) -> str:
    return f"{TXT_PREFIX}.{host.strip().lower().rstrip('.')}"


def txt_record_value(token: str) -> str:
    return f"{TXT_VALUE_PREFIX}{token}"


def well_known_url(host: str) -> str:
    return f"https://{host.strip().lower().rstrip('.')}{WELL_KNOWN_PATH}"


def _token_matches(candidate: str, token: str) -> bool:
    # Constant-time: a verification token is a bearer secret for a domain.
    return hmac.compare_digest(candidate.strip(), token.strip())


def verify_dns_txt(
    host: str,
    token: str,
    *,
    resolver: ResolverLike | None = None,
    now: datetime | None = None,
) -> VerificationOutcome:
    checked_at = now or datetime.now(timezone.utc)
    name = txt_record_name(host)
    expected = txt_record_value(token)

    try:
        answers = resolver.resolve(name, "TXT") if resolver else dns.resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        return VerificationOutcome(
            False, VerificationMethod.DNS_TXT, f"No TXT record at {name} ({type(exc).__name__})", checked_at
        )
    except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.exception.DNSException) as exc:
        return VerificationOutcome(
            False, VerificationMethod.DNS_TXT, f"DNS lookup for {name} failed ({type(exc).__name__})", checked_at
        )
    except Exception as exc:  # pragma: no cover - defensive
        return VerificationOutcome(
            False, VerificationMethod.DNS_TXT, f"DNS lookup for {name} failed ({type(exc).__name__})", checked_at
        )

    for rdata in answers:
        strings = getattr(rdata, "strings", None)
        if strings:
            value = b"".join(strings).decode("utf-8", errors="replace")
        else:  # pragma: no cover - unusual resolver shim
            value = str(rdata)
        if _token_matches(value, expected):
            return VerificationOutcome(
                True, VerificationMethod.DNS_TXT, f"Found expected TXT record at {name}", checked_at
            )

    return VerificationOutcome(
        False, VerificationMethod.DNS_TXT, f"TXT record at {name} does not match the expected token", checked_at
    )


def verify_well_known_file(
    host: str,
    token: str,
    *,
    client: HttpClientLike | None = None,
    timeout: float | None = None,
    now: datetime | None = None,
) -> VerificationOutcome:
    checked_at = now or datetime.now(timezone.utc)
    url = well_known_url(host)
    settings = get_settings()
    timeout = settings.verify_http_timeout_seconds if timeout is None else timeout

    owns_client = client is None
    http = client or httpx.Client(
        timeout=timeout, follow_redirects=True, headers={"User-Agent": "StarScan/0.1 verification"}
    )
    try:
        response = http.get(url)
        status = getattr(response, "status_code", None)
        final_url = str(getattr(response, "url", url))
        body = (getattr(response, "text", "") or "").strip()

        # A redirect must not be able to move the proof onto someone else's host.
        final_host = httpx.URL(final_url).host
        if final_host and final_host.lower() != host.strip().lower().rstrip("."):
            return VerificationOutcome(
                False,
                VerificationMethod.WELL_KNOWN_FILE,
                f"Verification file redirects to {final_host}, which is not the target",
                checked_at,
            )

        if status != 200:
            return VerificationOutcome(
                False, VerificationMethod.WELL_KNOWN_FILE, f"{url} returned HTTP {status}", checked_at
            )
        if _token_matches(body, token):
            return VerificationOutcome(
                True, VerificationMethod.WELL_KNOWN_FILE, f"Found expected token at {url}", checked_at
            )
        return VerificationOutcome(
            False, VerificationMethod.WELL_KNOWN_FILE, f"{url} does not contain the expected token", checked_at
        )
    except Exception as exc:
        return VerificationOutcome(
            False, VerificationMethod.WELL_KNOWN_FILE, f"Request to {url} failed ({type(exc).__name__})", checked_at
        )
    finally:
        if owns_client:
            http.close()


def verify_domain(
    host: str,
    token: str,
    *,
    resolver: ResolverLike | None = None,
    client: HttpClientLike | None = None,
    now: datetime | None = None,
) -> VerificationOutcome:
    """Try DNS TXT, then the well-known file. Report the combined failure."""

    dns_outcome = verify_dns_txt(host, token, resolver=resolver, now=now)
    if dns_outcome.ok:
        return dns_outcome
    file_outcome = verify_well_known_file(host, token, client=client, now=now)
    if file_outcome.ok:
        return file_outcome
    return VerificationOutcome(
        False,
        VerificationMethod.DNS_TXT,
        f"{dns_outcome.detail}; {file_outcome.detail}",
        file_outcome.checked_at,
    )


def verification_expiry(now: datetime, ttl_days: int | None = None) -> datetime:
    days = get_settings().verification_ttl_days if ttl_days is None else ttl_days
    return now + timedelta(days=days)


def apply_outcome(
    target: Target,
    outcome: VerificationOutcome,
    *,
    now: datetime | None = None,
    ttl_days: int | None = None,
) -> None:
    """Fold a verification result into the target row."""

    moment = now or datetime.now(timezone.utc)
    target.last_checked_at = outcome.checked_at
    if outcome.ok:
        target.state = TargetState.VERIFIED
        target.verification_method = outcome.method
        target.verified_at = moment
        target.verification_expires_at = verification_expiry(moment, ttl_days)
        target.failure_reason = None
    else:
        # Re-checking a previously verified target that no longer proves control
        # must revoke it immediately (4.1): a stale verification after a domain
        # changes hands is exactly the failure mode being prevented.
        target.state = TargetState.VERIFICATION_FAILED
        target.verified_at = None
        target.verification_expires_at = None
        target.failure_reason = outcome.detail


def challenge_for(target: Target) -> dict:
    """The instructions an operator needs to prove control."""

    if target.kind == TargetKind.DOMAIN:
        return {
            "target": target.host,
            "options": [
                {
                    "method": VerificationMethod.DNS_TXT.value,
                    "record": txt_record_name(target.host),
                    "type": "TXT",
                    "value": txt_record_value(target.verification_token or ""),
                },
                {
                    "method": VerificationMethod.WELL_KNOWN_FILE.value,
                    "file": f"https://{target.host}{WELL_KNOWN_PATH}",
                    "contents": target.verification_token or "",
                },
            ],
            "expires_in_days": get_settings().verification_ttl_days,
        }
    return {
        "target": target.host,
        "options": [
            {
                "method": VerificationMethod.MANUAL.value,
                "instructions": (
                    "Ask the authorising party to sign the canonical statement for this "
                    "target (scripts/authorisation.py sign) with their Ed25519 private key, "
                    "then POST that statement's signature, reference, approver and expiry "
                    "to /api/targets/<id>/approve. The deployment holds only their public key."
                ),
            }
        ],
        "expires_in_days": get_settings().verification_ttl_days,
    }
