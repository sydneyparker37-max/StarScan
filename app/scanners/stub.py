"""Phase 0 stub scanner.

It exercises the whole path - plan, run, parse, normalise, fingerprint, store,
render - without touching the target. It is explicitly *not* a scanner: Phase 2
adds nmap and testssl.sh behind this same interface.
"""

from __future__ import annotations

from typing import Callable

from app.enums import Category, Confidence, Profile, Severity
from app.ratelimit import EngagementLimiter
from app.scanners.base import Asset, Plan, RawFinding, RawResult, Scanner

STUB_REMEDIATION = {
    "summary": "No action required: this is the Phase 0 plumbing check.",
    "steps": [],
    "patch_available": False,
    "effort": "low",
    "risk_of_change": "low",
    "references": [],
    "verification": (
        "Re-run the same profile: this finding is regenerated whenever the job "
        "pipeline runs, which proves the queue, normaliser and report are wired."
    ),
}


class StubScanner(Scanner):
    name = "stub"
    categories = (Category.NETWORK,)
    profiles = tuple(Profile)

    def available(self) -> bool:
        return True

    def preflight(self, asset: Asset, profile: Profile) -> Plan:
        return Plan(
            scanner=self.name,
            host=asset.host,
            port=asset.port,
            profile=profile,
            command=("/bin/true",),
            notes="Stub scanner: records reachability of the pipeline, not of the host.",
        )

    def run(
        self,
        plan: Plan,
        *,
        should_abort: Callable[[], bool] | None = None,
        limiter: EngagementLimiter | None = None,
    ) -> RawResult:
        # Nothing is sent anywhere, so there is nothing to interrupt and no
        # process to pace.
        return RawResult(
            scanner=self.name,
            plan=plan,
            payload={
                "stub": True,
                "host": plan.host,
                "port": plan.port,
                "profile": plan.profile.value,
            },
        )

    def parse(self, raw: RawResult) -> list[RawFinding]:
        plan = raw.plan
        return [
            RawFinding(
                title="Phase 0 stub finding: scanner pipeline is wired",
                category=Category.NETWORK,
                severity=Severity.INFO,
                confidence=Confidence.CERTAIN,
                host=plan.host,
                port=plan.port,
                service=plan.profile.value,
                locator=f"profile:{plan.profile.value}",
                source_scanner=self.name,
                source_ref="stub/pipeline-check",
                evidence={
                    "note": "Produced by the stub scanner. No packet was sent to the target.",
                    "profile": plan.profile.value,
                },
                remediation=dict(STUB_REMEDIATION),
                raw=dict(raw.payload) if isinstance(raw.payload, dict) else {"payload": str(raw.payload)},
            )
        ]
