"""Scanner interface.

Every scanner - present and future - exposes the same four calls, so adding the
sixth one touches one file (design doc 2.1):

    available() -> bool
    preflight(asset, profile) -> Plan
    run(plan, should_abort=None) -> RawResult
    parse(raw) -> list[RawFinding]

The wrapper is responsible for calling the scope gate *before* it builds a
command line. Phase 0/1 ships only a stub: the job pipeline, the gate and the
queue are proved end to end without sending a packet anywhere.

``should_abort`` carries the operator's stop signal into a tool that is already
running (design doc 4.5). A scanner that ignores it still stops at the next job
boundary; one that honours it stops within a second.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Sequence

from app.enums import Category, Confidence, Profile, Severity
from app.ratelimit import EngagementLimiter


@dataclass(frozen=True)
class Asset:
    host: str
    port: int | None = None
    service: str | None = None


@dataclass(frozen=True)
class Plan:
    """What the wrapper intends to do, expressed so it can be audited and
    refused before anything executes."""

    scanner: str
    host: str
    port: int | None
    profile: Profile
    command: Sequence[str] = field(default_factory=tuple)
    notes: str = ""
    # Applied by the runner from the engagement, never chosen by the scanner.
    max_requests_per_second: int = 2
    # The address the scope gate validated for ``host``. Set by the worker, never
    # by a scanner: a tool must connect to the address that was checked while it
    # keeps ``host`` for SNI and vhost purposes.
    pinned_address: str | None = None


@dataclass
class RawResult:
    scanner: str
    plan: Plan
    payload: object
    stderr: str = ""


@dataclass
class RawFinding:
    """Scanner-native output expressed in the internal vocabulary, before it is
    fingerprinted and stored."""

    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    host: str
    source_scanner: str
    port: int | None = None
    service: str | None = None
    locator: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_v3_vector: str | None = None
    evidence: dict = field(default_factory=dict)
    remediation: dict = field(default_factory=dict)
    source_ref: str | None = None
    raw: dict = field(default_factory=dict)


class Scanner:
    """Base class. Subclasses must be safe to import without the tool installed."""

    name: str = "scanner"
    categories: tuple[Category, ...] = ()
    profiles: tuple[Profile, ...] = ()

    def available(self) -> bool:
        raise NotImplementedError

    def preflight(self, asset: Asset, profile: Profile) -> Plan:
        raise NotImplementedError

    def run(
        self,
        plan: Plan,
        *,
        should_abort: Callable[[], bool] | None = None,
        limiter: EngagementLimiter | None = None,
    ) -> RawResult:
        """Run the tool. ``limiter`` enforces the engagement's ceiling around
        the process; a wrapper that starts no process may ignore it."""

        raise NotImplementedError

    def parse(self, raw: RawResult) -> list[RawFinding]:
        raise NotImplementedError
