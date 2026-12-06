"""Storage of normalised findings: assets, dedupe/merge, and severity order."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal

from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.enums import SEVERITY_ORDER, Confidence, FindingStatus, Severity
from app.models import Asset, Finding, FindingObservation, ScanRun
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


def record_observation(
    session: Session,
    *,
    finding: Finding,
    run_id: uuid.UUID | None,
    now: datetime | None = None,
) -> None:
    """Remember that ``finding`` was seen in ``run_id``.

    Two jobs in one run can describe the same issue (nmap and testssl both see
    an open port), so the insert is idempotent rather than an error: the first
    sighting in a run wins.
    """

    if run_id is None:
        return
    session.execute(
        pg_insert(FindingObservation)
        .values(
            id=uuid.uuid4(),
            finding_id=finding.id,
            run_id=run_id,
            observed_at=now or datetime.now(timezone.utc),
        )
        .on_conflict_do_nothing(index_elements=["finding_id", "run_id"])
    )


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

        record_observation(session, finding=existing, run_id=run_id, now=moment)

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
    record_observation(session, finding=finding, run_id=run_id, now=moment)
    return finding, False


@dataclass(frozen=True)
class RunFinding:
    """A finding as one run saw it, with its position in that run's delta."""

    finding: Finding
    asset: Asset
    delta: str  # "new" | "persisting" | "fixed"


@dataclass(frozen=True)
class RunFindings:
    observed: list[RunFinding]
    fixed: list[RunFinding]
    baseline_run_id: uuid.UUID | None

    @property
    def counts(self) -> dict[str, int]:
        return {
            "new": sum(1 for row in self.observed if row.delta == "new"),
            "persisting": sum(1 for row in self.observed if row.delta == "persisting"),
            "fixed": len(self.fixed),
        }


def previous_run(session: Session, run: ScanRun) -> ScanRun | None:
    """The run this one is compared against: the latest earlier run of the same
    engagement *that recorded observations*.

    A run that observed nothing - blocked by the gate, failed to enqueue, every
    job crashed - cannot be a baseline: comparing against it would relabel every
    finding that was already known as new. Ordering is (created_at, id) so two
    runs created in the same microsecond still compare deterministically.
    """

    runs_with_observations = select(FindingObservation.run_id).distinct()
    return session.execute(
        select(ScanRun)
        .where(
            ScanRun.engagement_id == run.engagement_id,
            ScanRun.id != run.id,
            ScanRun.id.in_(runs_with_observations),
            or_(
                ScanRun.created_at < run.created_at,
                and_(
                    ScanRun.created_at == run.created_at,
                    ScanRun.id < run.id,
                ),
            ),
        )
        .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
        .limit(1)
    ).scalar_one_or_none()


def run_findings(session: Session, run: ScanRun) -> RunFindings:
    """Everything this run observed, tagged new or persisting, plus what the
    previous run saw and this one did not.

    "Fixed" here means "not observed in this run": a scanner is not proof of a
    fix, so the finding keeps its own status until remediation is verified.
    """

    observed_rows = session.execute(
        select(Finding, Asset)
        .join(Asset, Asset.id == Finding.asset_id)
        .join(FindingObservation, FindingObservation.finding_id == Finding.id)
        .where(FindingObservation.run_id == run.id)
        .order_by(Finding.last_seen.desc(), Finding.id)
    ).all()

    baseline = previous_run(session, run)
    baseline_ids: set[uuid.UUID] = set()
    if baseline is not None:
        baseline_ids = set(
            session.execute(
                select(FindingObservation.finding_id).where(
                    FindingObservation.run_id == baseline.id
                )
            ).scalars()
        )

    observed_ids = {finding.id for finding, _ in observed_rows}
    observed = [
        RunFinding(
            finding=finding,
            asset=asset,
            delta="persisting" if finding.id in baseline_ids else "new",
        )
        for finding, asset in observed_rows
    ]

    fixed: list[RunFinding] = []
    missing = baseline_ids - observed_ids
    if missing:
        fixed = [
            RunFinding(finding=finding, asset=asset, delta="fixed")
            for finding, asset in session.execute(
                select(Finding, Asset)
                .join(Asset, Asset.id == Finding.asset_id)
                .where(Finding.id.in_(missing))
                .order_by(Finding.last_seen.desc(), Finding.id)
            ).all()
        ]

    return RunFindings(
        observed=observed,
        fixed=fixed,
        baseline_run_id=baseline.id if baseline is not None else None,
    )
