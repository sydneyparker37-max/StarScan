"""Persistence model.

Implements the finding schema from design doc section 3 and the engagement
record from 4.2. `audit_log` is append-only and enforced at the database level
(see the triggers in the initial migration).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from enum import Enum as PyEnum

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeEngine

from app.db import Base
from app.enums import (
    Category,
    Confidence,
    EngagementState,
    FindingStatus,
    JobState,
    Profile,
    RunState,
    Severity,
    TargetKind,
    TargetState,
    VerificationMethod,
)


def enum_col(py_enum: type[PyEnum], name: str) -> TypeEngine:
    """Store enums as short strings with a CHECK constraint.

    Native Postgres enum types are painful to extend in a migration, and the
    vocabularies here are ours to change. Values are stored as their string
    value, which keeps the DB readable without a lookup table.
    """
    from sqlalchemy import Enum as SAEnum

    return SAEnum(
        py_enum,
        name=name,
        native_enum=False,
        length=32,
        create_constraint=True,
        validate_strings=True,
        values_callable=lambda e: [member.value for member in e],
    )


def utcnow() -> datetime:
    from datetime import timezone

    return datetime.now(timezone.utc)


class Target(Base):
    """Something the operator claims to control, and the proof that they do."""

    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    kind: Mapped[TargetKind] = mapped_column(enum_col(TargetKind, "target_kind"))
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    label: Mapped[str | None] = mapped_column(String(255))

    state: Mapped[TargetState] = mapped_column(
        enum_col(TargetState, "target_state"),
        default=TargetState.PENDING_VERIFICATION,
        nullable=False,
    )
    verification_token: Mapped[str | None] = mapped_column(String(128))
    verification_method: Mapped[VerificationMethod | None] = mapped_column(
        enum_col(VerificationMethod, "verification_method"), nullable=True
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failure_reason: Mapped[str | None] = mapped_column(Text)

    # Manual route for IP ranges: signed authorisation document + named admin.
    authorisation_ref: Mapped[str | None] = mapped_column(String(255))
    approved_by: Mapped[str | None] = mapped_column(String(255))
    # The exact signed statement and its detached signature. Kept so the gate
    # can re-verify the proof on every read instead of trusting a boolean.
    authorisation_statement: Mapped[str | None] = mapped_column(Text)
    authorisation_signature: Mapped[str | None] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    engagement_links: Mapped[list["EngagementTarget"]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )

    __table_args__ = (UniqueConstraint("kind", "host", name="uq_targets_kind_host"),)

    @property
    def is_currently_verified(self) -> bool:
        return (
            self.state == TargetState.VERIFIED
            and self.verification_expires_at is not None
            and self.verification_expires_at > utcnow()
        )


class Engagement(Base):
    """The scope record. Everything the scope gate reads lives here."""

    __tablename__ = "engagements"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)

    state: Mapped[EngagementState] = mapped_column(
        enum_col(EngagementState, "engagement_state"),
        default=EngagementState.DRAFT,
        nullable=False,
    )
    allowed_profiles: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), default=list, server_default=text("'{}'"), nullable=False
    )
    excluded_hosts: Mapped[list[str]] = mapped_column(
        ARRAY(String(255)), default=list, server_default=text("'{}'"), nullable=False
    )
    allowed_ports: Mapped[list[int]] = mapped_column(
        ARRAY(Integer), default=list, server_default=text("'{}'"), nullable=False
    )

    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    max_requests_per_second: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2
    )

    authoriser_name: Mapped[str | None] = mapped_column(String(255))
    authoriser_email: Mapped[str | None] = mapped_column(String(255))
    authorisation_ref: Mapped[str | None] = mapped_column(String(255))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    targets: Mapped[list["EngagementTarget"]] = relationship(
        back_populates="engagement", cascade="all, delete-orphan"
    )
    runs: Mapped[list["ScanRun"]] = relationship(back_populates="engagement")


class EngagementTarget(Base):
    __tablename__ = "engagement_targets"

    engagement_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("engagements.id", ondelete="CASCADE"), primary_key=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), primary_key=True
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    engagement: Mapped[Engagement] = relationship(back_populates="targets")
    target: Mapped[Target] = relationship(back_populates="engagement_links")


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False, index=True
    )
    profile: Mapped[Profile] = mapped_column(enum_col(Profile, "profile"))
    state: Mapped[RunState] = mapped_column(
        enum_col(RunState, "run_state"), default=RunState.QUEUED, nullable=False
    )
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    engagement: Mapped[Engagement] = relationship(back_populates="runs")
    jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class ScanJob(Base):
    """One job per (scanner, asset), so a single scanner failure loses nothing."""

    __tablename__ = "scan_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int | None] = mapped_column(Integer)
    service: Mapped[str | None] = mapped_column(String(64))
    profile: Mapped[Profile] = mapped_column(enum_col(Profile, "job_profile"))

    state: Mapped[JobState] = mapped_column(
        enum_col(JobState, "job_state"), default=JobState.QUEUED, nullable=False
    )
    error: Mapped[str | None] = mapped_column(Text)
    rq_job_id: Mapped[str | None] = mapped_column(String(128))
    enqueued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    run: Mapped[ScanRun] = relationship(back_populates="jobs")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False, index=True
    )
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int | None] = mapped_column(Integer)
    service: Mapped[str | None] = mapped_column(String(64))
    # host + port + service: a CNAME change must not fork an asset (3.2).
    identity: Mapped[str] = mapped_column(String(383), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        UniqueConstraint("engagement_id", "identity", name="uq_assets_engagement_identity"),
    )


class Finding(Base):
    """The internal finding schema (design doc 3.1)."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="SET NULL")
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    status: Mapped[FindingStatus] = mapped_column(
        enum_col(FindingStatus, "finding_status"), default=FindingStatus.OPEN, nullable=False
    )

    title: Mapped[str] = mapped_column(String(512), nullable=False)
    category: Mapped[Category] = mapped_column(enum_col(Category, "finding_category"))
    cve_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), default=list, server_default=text("'{}'"), nullable=False
    )
    cwe_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), default=list, server_default=text("'{}'"), nullable=False
    )
    cvss_v3_vector: Mapped[str | None] = mapped_column(String(128))
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    epss: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    severity_effective: Mapped[Severity] = mapped_column(
        enum_col(Severity, "severity_effective"), nullable=False
    )
    confidence: Mapped[Confidence] = mapped_column(
        enum_col(Confidence, "finding_confidence"),
        default=Confidence.TENTATIVE,
        nullable=False,
    )

    service: Mapped[str | None] = mapped_column(String(64))
    port: Mapped[int | None] = mapped_column(Integer)
    locator: Mapped[str | None] = mapped_column(String(512))
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    remediation: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    source_scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ref: Mapped[str | None] = mapped_column(String(255))
    raw: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "engagement_id", "fingerprint", name="uq_findings_engagement_fingerprint"
        ),
        Index("ix_findings_engagement_severity", "engagement_id", "severity_effective"),
    )


class FindingObservation(Base):
    """What one run actually saw.

    ``findings.run_id`` records first discovery only, so a finding that persists
    would vanish from later run reports. Each sighting is stored here, one row
    per (finding, run), which is what makes a per-run delta possible.
    """

    __tablename__ = "finding_observations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        UniqueConstraint(
            "finding_id", "run_id", name="uq_finding_observations_finding_run"
        ),
    )


class AuditLog(Base):
    """Append-only, hash-chained. UPDATE and DELETE are rejected by trigger."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    object_type: Mapped[str] = mapped_column(String(64), nullable=False)
    object_id: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class SystemFlag(Base):
    """Small key/value store for operational switches (the kill switch lives here)."""

    __tablename__ = "system_flags"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_by: Mapped[str | None] = mapped_column(String(255))
