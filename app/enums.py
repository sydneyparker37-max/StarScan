"""Controlled vocabularies shared by the schema, the gate and the report."""

from __future__ import annotations

from enum import Enum


class StrEnum(str, Enum):
    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


class TargetKind(StrEnum):
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"


class TargetState(StrEnum):
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    VERIFICATION_FAILED = "verification_failed"
    EXPIRED = "expired"


class VerificationMethod(StrEnum):
    DNS_TXT = "dns_txt"
    WELL_KNOWN_FILE = "well_known_file"
    MANUAL = "manual"  # signed authorisation document + admin approval (4.1)


class EngagementState(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    EXPIRED = "expired"


class Profile(StrEnum):
    DISCOVERY = "discovery"
    TLS = "tls"
    WEB_PASSIVE = "web-passive"
    WEB_ACTIVE = "web-active"
    SCA = "sca"


class RunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"  # completed, but at least one job errored
    BLOCKED = "blocked"  # refused by the scope gate
    FAILED = "failed"  # could not run at all (no jobs, or the queue is down)
    CANCELLED = "cancelled"


class JobState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"


class FindingStatus(StrEnum):
    OPEN = "open"
    FIXED = "fixed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"
    SUPPRESSED = "suppressed"


class Category(StrEnum):
    NETWORK = "network"
    TLS = "tls"
    WEB = "web"
    SCA = "sca"
    CONTAINER = "container"
    IAC = "iac"
    SECRET = "secret"
    CLOUD = "cloud"
    EMAIL = "email"
    DNS = "dns"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    CERTAIN = "certain"
    FIRM = "firm"
    TENTATIVE = "tentative"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
