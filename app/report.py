"""The client-facing report, and the coverage statement that qualifies it.

A findings list on its own is not a deliverable: it says what was seen, never
what was looked at. The coverage statement is the part a client can rely on, and
it is derived from the run's own jobs rather than written by hand - so a run
whose scans failed, were refused, or never started cannot be presented as a full
assessment, and an empty finding list cannot be read as a clean bill of health.

``build_coverage`` is a pure function over a run and its jobs, which is what
makes every status case testable without a database. ``build_report`` adds the
engagement's authorisation record and the run's findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import Severity
from app.models import Engagement, ScanJob, ScanRun
from app.pipeline import run_findings
from app.scope import load_scope

REPORT_VERSION = "starscan-report:v1"

# Only these profiles have a scanner behind them. The report names them so a
# reader can tell "nothing was found" from "nothing looked".
IMPLEMENTED_PROFILES: tuple[str, ...] = ("discovery", "tls")

ABSENCE_NOTE = (
    "A finding that is absent from this report means the checks that ran did not "
    "observe it. It is not proof that the condition is fixed or absent, and it does "
    "not mean the target has no other weakness."
)

STANDING_LIMITATIONS: tuple[str, ...] = (
    "This is a non-intrusive assessment: it identifies exposed services and TLS "
    "configuration. It does not exploit them, attempt credentials, move laterally or "
    "test people.",
    "There is no vulnerability matching in this phase. An open service is reported as "
    "exposed surface, not as a claim that the software behind it is vulnerable or "
    "unpatched.",
    "Only the profiles listed as covered below were run. Application logic, "
    "authenticated functionality, source code and cloud configuration were outside "
    "this assessment.",
    ABSENCE_NOTE,
)


def _state(value) -> str:
    return getattr(value, "value", str(value))


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).isoformat() if value else None


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    return singular if count == 1 else (plural or singular + "s")


def _job_label(job) -> str:
    host = getattr(job, "host", "") or "unknown host"
    port = getattr(job, "port", None)
    where = f"{host}:{port}" if port else host
    return f"{getattr(job, 'scanner', 'scanner')} on {where}"


@dataclass(frozen=True)
class CoverageStatement:
    """What this run actually tested, in the words the client reads first."""

    status: str  # complete | partial | blocked | not_run | in_progress
    headline: str
    summary: str
    jobs_total: int
    jobs_succeeded: int
    jobs_failed: int
    jobs_blocked: int
    jobs_pending: int
    profiles_covered: tuple[str, ...]
    profiles_not_covered: tuple[str, ...]
    tested: tuple[str, ...]
    not_tested: tuple[str, ...]
    limitations: tuple[str, ...]
    generated_at: datetime

    @property
    def complete(self) -> bool:
        return self.status == "complete"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "complete": self.complete,
            "headline": self.headline,
            "summary": self.summary,
            "generated_at": self.generated_at.isoformat(),
            "jobs": {
                "total": self.jobs_total,
                "succeeded": self.jobs_succeeded,
                "failed": self.jobs_failed,
                "blocked": self.jobs_blocked,
                "pending": self.jobs_pending,
            },
            "profiles_covered": list(self.profiles_covered),
            "profiles_not_covered": list(self.profiles_not_covered),
            "tested": list(self.tested),
            "not_tested": list(self.not_tested),
            "limitations": list(self.limitations),
        }


def build_coverage(
    run: ScanRun,
    jobs: list[ScanJob] | tuple[ScanJob, ...],
    *,
    allowed_profiles: list[str] | tuple[str, ...] = (),
    now: datetime | None = None,
) -> CoverageStatement:
    """Derive the coverage statement from the run and its jobs.

    The status is deliberately conservative: a run is only ``complete`` when every
    job it created succeeded. Anything else - a failed scanner, a refused job, a
    run still in flight - is stated as partial, blocked or in progress, and the
    untested work is listed by name.
    """

    moment = now or datetime.now(timezone.utc)
    jobs = list(jobs)
    states = [_state(job.state) for job in jobs]

    total = len(jobs)
    succeeded = states.count("succeeded")
    failed = states.count("failed")
    blocked = states.count("blocked")
    pending = total - succeeded - failed - blocked

    run_state = _state(run.state)
    profile = _state(run.profile)

    tested = tuple(
        f"{_job_label(job)}: completed"
        for job, state in zip(jobs, states)
        if state == "succeeded"
    )
    not_tested = tuple(
        f"{_job_label(job)}: {state}"
        + (f" - {job.error}" if getattr(job, "error", None) else "")
        for job, state in zip(jobs, states)
        if state != "succeeded"
    )

    if total == 0:
        status = "not_run"
    elif run_state in ("queued", "running") or pending:
        status = "in_progress"
    elif blocked == total:
        status = "blocked"
    elif succeeded == total:
        status = "complete"
    else:
        status = "partial"

    if status == "complete":
        headline = "Complete coverage: every requested check ran to completion."
        summary = (
            f"All {total} requested {_plural(total, 'check')} completed. The findings "
            "below are what those checks observed on the authorised targets during the "
            "authorised window."
        )
    elif status == "partial":
        missed = total - succeeded
        headline = "Partial coverage: this report is not a complete assessment."
        summary = (
            f"{succeeded} of {total} checks completed; {missed} did not. Treat the areas "
            "those checks cover as not tested, not as clean."
        )
        if run_state == "cancelled":
            summary = "The run was stopped before every check completed. " + summary
    elif status == "blocked":
        headline = "Nothing tested: the run was refused before any check ran."
        summary = (
            "The scope gate refused every check in this run, so no traffic reached the "
            "target. No conclusion about the target can be drawn from this report."
        )
    elif status == "not_run":
        headline = "Nothing tested: no checks were created for this run."
        summary = (
            "This run has no scanner jobs, so nothing was tested and there is nothing "
            "to conclude about the target."
        )
    else:
        headline = "In progress: this report is a snapshot, not a final result."
        summary = (
            f"{succeeded} of {total} checks have completed so far. Regenerate the report "
            "when the run finishes; coverage and findings will change."
        )

    covered = (profile,)
    others = tuple(sorted(set(allowed_profiles or ()) - {profile}))

    return CoverageStatement(
        status=status,
        headline=headline,
        summary=summary,
        jobs_total=total,
        jobs_succeeded=succeeded,
        jobs_failed=failed,
        jobs_blocked=blocked,
        jobs_pending=pending,
        profiles_covered=covered,
        profiles_not_covered=others,
        tested=tested,
        not_tested=not_tested,
        limitations=STANDING_LIMITATIONS,
        generated_at=moment,
    )


def _finding_entry(row) -> dict:
    finding = row.finding
    asset = row.asset
    return {
        "id": str(finding.id),
        "title": finding.title,
        "severity": finding.severity_effective.value,
        "category": finding.category.value,
        "confidence": finding.confidence.value,
        "status": finding.status.value,
        "asset": {
            "host": asset.host,
            "port": asset.port,
            "service": asset.service,
        },
        "service": finding.service,
        "port": finding.port,
        "locator": finding.locator,
        "first_seen": _iso(finding.first_seen),
        "last_seen": _iso(finding.last_seen),
        "cve_ids": list(finding.cve_ids or []),
        "cwe_ids": list(finding.cwe_ids or []),
        "cvss_score": (
            float(finding.cvss_score) if finding.cvss_score is not None else None
        ),
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "source_scanner": finding.source_scanner,
        "delta": row.delta,
    }


def build_report(
    session: Session, run: ScanRun, *, now: datetime | None = None
) -> dict:
    """Everything a client report needs, from the database, at one moment."""

    moment = now or datetime.now(timezone.utc)
    engagement = session.get(Engagement, run.engagement_id)
    if engagement is None:
        raise LookupError(f"Engagement {run.engagement_id} not found")

    scope = load_scope(session, run.engagement_id)
    jobs = session.execute(
        select(ScanJob).where(ScanJob.run_id == run.id).order_by(ScanJob.enqueued_at)
    ).scalars().all()
    coverage = build_coverage(
        run, jobs, allowed_profiles=engagement.allowed_profiles or [], now=moment
    )
    result = run_findings(session, run)

    findings = [_finding_entry(row) for row in result.observed]
    fixed = [_finding_entry(row) for row in result.fixed]

    severity_counts = {severity.value: 0 for severity in Severity}
    for entry in findings:
        severity_counts[entry["severity"]] = severity_counts.get(entry["severity"], 0) + 1

    if coverage.complete and not findings:
        executive_summary = (
            "No findings were reported, and every requested check completed. That is a "
            "statement about the checks listed in the coverage statement, not about the "
            "target as a whole."
        )
    elif coverage.complete:
        executive_summary = (
            f"{len(findings)} {_plural(len(findings), 'finding')} reported across "
            f"{coverage.jobs_succeeded} completed "
            f"{_plural(coverage.jobs_succeeded, 'check')}: "
            f"{severity_counts['critical']} critical, {severity_counts['high']} high, "
            f"{severity_counts['medium']} medium, {severity_counts['low']} low and "
            f"{severity_counts['info']} informational."
        )
    else:
        executive_summary = (
            "This report is not a complete assessment of the target: coverage is "
            f"{coverage.status.replace('_', ' ')}, so the absence of a finding is not "
            "evidence that a weakness is absent."
        )

    lapsed = sorted(scope.expired_hosts)
    authorisation_note = None
    if lapsed:
        authorisation_note = (
            "Verification for "
            + ", ".join(lapsed)
            + " has lapsed since this run. This report describes work performed while "
            "the authorisation was valid; re-verify before relying on it for new work."
        )

    return {
        "report_version": REPORT_VERSION,
        "generated_at": moment.astimezone(timezone.utc).isoformat(),
        "executive_summary": executive_summary,
        "engagement": {
            "id": str(engagement.id),
            "name": engagement.name,
            "description": engagement.description,
            "state": engagement.state.value,
            "authoriser_name": engagement.authoriser_name,
            "authoriser_email": engagement.authoriser_email,
            "authorisation_ref": engagement.authorisation_ref,
            "not_before": _iso(engagement.not_before),
            "not_after": _iso(engagement.not_after),
            "allowed_profiles": list(engagement.allowed_profiles or []),
            "excluded_hosts": list(engagement.excluded_hosts or []),
            "allowed_ports": list(engagement.allowed_ports or []),
            "max_requests_per_second": engagement.max_requests_per_second,
        },
        "authorisation": {
            "verified_hosts": sorted(scope.verified_hosts),
            "expired_hosts": lapsed,
            "excluded_hosts": sorted(scope.excluded_hosts),
            "verification_current": not lapsed,
            "note": authorisation_note,
        },
        "run": {
            "id": str(run.id),
            "profile": run.profile.value,
            "state": run.state.value,
            "requested_by": run.requested_by,
            "error": run.error,
            "created_at": _iso(run.created_at),
            "started_at": _iso(run.started_at),
            "finished_at": _iso(run.finished_at),
            "jobs": [
                {
                    "scanner": job.scanner,
                    "host": job.host,
                    "port": job.port,
                    "state": job.state.value,
                    "error": job.error,
                }
                for job in jobs
            ],
        },
        "coverage": coverage.to_dict(),
        "severity_counts": severity_counts,
        "findings": findings,
        "fixed": fixed,
        "delta": {
            **result.counts,
            "baseline_run_id": (
                str(result.baseline_run_id) if result.baseline_run_id else None
            ),
        },
        "limitations": list(STANDING_LIMITATIONS),
    }
