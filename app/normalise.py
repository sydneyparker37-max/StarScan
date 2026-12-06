"""Normalisation: one finding shape, one stable fingerprint (design doc 3.2).

Everything here is pure so the deduplication contract can be tested without a
database. The rules that matter:

* two scanners reporting the same issue collapse to one finding
* a version bump does not create a new finding
* a query string does not create a new finding
* two genuinely different CVEs on the same host do not collapse
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.enums import Category, Confidence, Severity
from app.scanners.base import RawFinding

_VERSION_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)*(?:[-+~][0-9A-Za-z.\-]+)?")
_SEPARATORS = ("@", "==", "=", ":", " ")


def normalise_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def asset_identity(host: str, port: int | None, service: str | None) -> str:
    """host + port + service, never the DNS name alone: a CNAME change must not
    fork the asset."""

    parts = [normalise_host(host)]
    if port is not None:
        parts.append(str(port))
    if service:
        parts.append(service.strip().lower())
    return ":".join(parts)


def normalise_locator(category: Category, locator: str | None) -> str:
    """Stable across re-scans, but still specific enough to keep issues apart."""

    if not locator:
        return ""

    value = locator.strip()

    if category in (Category.WEB, Category.TLS, Category.NETWORK, Category.CLOUD):
        if "://" in value:
            parts = urlsplit(value)
            path = parts.path or "/"
            netloc = parts.netloc.lower()
            if netloc.startswith("www."):
                netloc = netloc[4:]
            return f"{parts.scheme.lower()}://{netloc}{path}".rstrip("/")
        # A bare path or header name: drop any query/fragment noise.
        value = value.split("?", 1)[0].split("#", 1)[0]
        return value.rstrip("/")

    # Package-ish categories: name lowercased, version excluded entirely so
    # 1.2.3 -> 1.2.4 updates in place rather than reappearing as new.
    value = value.lower()
    for separator in _SEPARATORS:
        if separator in value:
            head = value.split(separator, 1)[0].strip()
            if head:
                value = head
                break
    value = _VERSION_RE.sub("", value).strip()
    return re.sub(r"\s+", " ", value)


def primary_identifier(
    *,
    cve_ids: list[str],
    cwe_ids: list[str],
    source_scanner: str,
    source_ref: str | None,
) -> str:
    if cve_ids:
        return sorted({c.upper() for c in cve_ids})[0]
    if cwe_ids:
        return sorted({c.upper() for c in cwe_ids})[0]
    return f"{source_scanner}:{source_ref or 'unknown'}"


def fingerprint(
    *,
    engagement_id: uuid.UUID | str,
    category: Category | str,
    asset: str,
    primary: str,
    locator: str,
) -> str:
    category_value = category.value if isinstance(category, Category) else str(category)
    material = "|".join(
        [str(engagement_id), category_value, asset, primary, locator]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass
class NormalisedFinding:
    """A finding ready to be written, with its dedupe key."""

    fingerprint: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    host: str
    port: int | None
    service: str | None
    locator: str | None
    asset_identity: str
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_v3_vector: str | None = None
    epss: float | None = None
    kev: bool = False
    evidence: dict = field(default_factory=dict)
    remediation: dict = field(default_factory=dict)
    source_scanner: str = ""
    source_ref: str | None = None
    raw: dict = field(default_factory=dict)


def normalise(
    raw: RawFinding, *, engagement_id: uuid.UUID | str
) -> NormalisedFinding:
    locator = normalise_locator(raw.category, raw.locator)
    asset = asset_identity(raw.host, raw.port, raw.service)
    primary = primary_identifier(
        cve_ids=list(raw.cve_ids),
        cwe_ids=list(raw.cwe_ids),
        source_scanner=raw.source_scanner,
        source_ref=raw.source_ref,
    )
    return NormalisedFinding(
        fingerprint=fingerprint(
            engagement_id=engagement_id,
            category=raw.category,
            asset=asset,
            primary=primary,
            locator=locator,
        ),
        title=raw.title.strip(),
        category=raw.category,
        severity=raw.severity,
        confidence=raw.confidence,
        host=normalise_host(raw.host),
        port=raw.port,
        service=raw.service,
        locator=raw.locator,
        asset_identity=asset,
        cve_ids=sorted({c.upper() for c in raw.cve_ids}),
        cwe_ids=sorted({c.upper() for c in raw.cwe_ids}),
        cvss_score=raw.cvss_score,
        cvss_v3_vector=raw.cvss_v3_vector,
        evidence=raw.evidence,
        remediation=raw.remediation,
        source_scanner=raw.source_scanner,
        source_ref=raw.source_ref,
        raw=raw.raw,
    )
