"""Storage of normalised findings: assets, dedupe/merge, and severity order."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import SEVERITY_ORDER, Confidence, FindingStatus, Severity
from app.models import Asset, Finding
from app.normalise import NormalisedFinding


def _confidence_rank(value: Confidence) -> int:
    return {Confidence.CERTAIN: 2, Confidence.FIRM: 1, Confidence.TENTATIVE: 0}[value]


def _higher_confidence(a: Confidence, b: Confidence) -> Confidence:
    return a if _confidence_rank(a) >= _confidence_rank(b) else b


def _higher_severity(a: Severity, b: Severity) -> Severity:
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b


def upsert_asset(
    session: Session,
    *,
    engagement_id: uuid.UUID,
    identity: str,
    host: str,
    port: int | None,
    service: str | None,
    now: datetime | None = None,
) -> Asset:
    moment = now or datetime.now(timezone.utc)
    asset = session.execute(
        select(Asset).where(
            Asset.engagement_id == engagement_id, Asset.identity == identity
        )
    ).scalar_one_or_none()
    if asset is None:
        asset = Asset(
            engagement_id=engagement_id,
            identity=identity,
            host=host,
            port=port,
            service=service,
            first_seen=moment,
            last_seen=moment,
        )
        session.add(asset)
        session.flush()
    else:
        asset.last_seen = moment
    return asset


def merge_finding(
    session: Session,
    *,
    engagement_id: uuid.UUID,
    run_id: uuid.UUID | None,
    asset: Asset,
    normalised: NormalisedFinding,
    now: datetime | None = None,
) -> tuple[Finding, bool]:
    """Insert, or fold into the existing finding with the same fingerprint.

    Dedupe rule (3.2): one record, unioned CVE lists, highest confidence, both
    scanners recorded in ``raw.sources``.
    """

    moment = now or datetime.now(timezone.utc)
    existing = session.execute(
        select(Finding).where(
            Finding.engagement_id == engagement_id,
            Finding.fingerprint == normalised.fingerprint,
        )
    ).scalar_one_or_none()

    if existing is not None:
        existing.last_seen = moment
        existing.cve_ids = sorted(set(existing.cve_ids or []) | set(normalised.cve_ids))
        existing.cwe_ids = sorted(set(existing.cwe_ids or []) | set(normalised.cwe_ids))
        existing.confidence = _higher_confidence(existing.confidence, normalised.confidence)
        existing.severity_effective = _higher_severity(
            existing.severity_effective, normalised.severity
        )
        if normalised.cvss_score is not None:
            current = float(existing.cvss_score) if existing.cvss_score is not None else -1.0
            if normalised.cvss_score > current:
                existing.cvss_score = Decimal(str(normalised.cvss_score))
                existing.cvss_v3_vector = normalised.cvss_v3_vector or existing.cvss_v3_vector
        if normalised.remediation and not existing.remediation:
            existing.remediation = normalised.remediation
        if not existing.evidence:
            existing.evidence = normalised.evidence

        raw = dict(existing.raw or {})
        sources = set(raw.get("sources") or [])
        sources.add(normalised.source_scanner)
        raw["sources"] = sorted(sources)
        raw.setdefault("first_payload", normalised.raw)
        raw["last_payload"] = normalised.raw
        existing.raw = raw

        reopened = existing.status == FindingStatus.FIXED
        if reopened:
            existing.status = FindingStatus.OPEN
        return existing, reopened

    finding = Finding(
        engagement_id=engagement_id,
        asset_id=asset.id,
        run_id=run_id,
        fingerprint=normalised.fingerprint,
        first_seen=moment,
        last_seen=moment,
        status=FindingStatus.OPEN,
        title=normalised.title,
        category=normalised.category,
        cve_ids=normalised.cve_ids,
        cwe_ids=normalised.cwe_ids,
        cvss_v3_vector=normalised.cvss_v3_vector,
        cvss_score=(
            Decimal(str(normalised.cvss_score)) if normalised.cvss_score is not None else None
        ),
        epss=Decimal(str(normalised.epss)) if normalised.epss is not None else None,
        kev=normalised.kev,
        severity_effective=normalised.severity,
        confidence=normalised.confidence,
        service=normalised.service,
        port=normalised.port,
        locator=normalised.locator,
        evidence=normalised.evidence or {},
        remediation=normalised.remediation or {},
        source_scanner=normalised.source_scanner,
        source_ref=normalised.source_ref,
        raw={"sources": [normalised.source_scanner], "first_payload": normalised.raw},
    )
    session.add(finding)
    session.flush()
    return finding, False
