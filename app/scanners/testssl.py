"""testssl.sh wrapper: the TLS layer.

testssl.sh already classifies what it finds (``OK``, ``INFO``, ``WARN``,
``LOW``, ``MEDIUM``, ``HIGH``, ``CRITICAL``) and emits JSON with ``--jsonfile``,
so this wrapper is mostly a translation layer with three decisions of its own:

* **Passing results are not findings.** ``OK``/``FINE`` rows ("TLS 1.2 offered",
  "certificate valid") describe a healthy service; storing them would bury the
  real ones.
* **Severity comes from the tool, mapped onto our vocabulary.** testssl's
  ``WARN`` is treated as ``LOW``: a warning is a hardening gap, not an
  emergency.
* **Every TLS result is one category.** testssl also reports HTTP headers; they
  are stored as ``tls`` findings so that one scanner maps onto one category and
  the fingerprint stays stable across phases.

testssl.sh is a sequential shell script: it opens one connection at a time, so
the engagement's ``max_requests_per_second`` is an upper bound it cannot exceed.
There is no parallel flag, and this wrapper does not invent one.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
from dataclasses import replace
from typing import Callable

from app.config import get_settings
from app.enums import Category, Confidence, Profile, Severity
from app.ratelimit import EngagementLimiter
from app.scanners.base import Asset, Plan, RawFinding, RawResult, Scanner
from app.scanners.process import (
    ScannerFailed,
    ScannerTimeout,
    ScannerUnavailable,
    resolve_binary,
    run_tool,
)

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d{1,4}", re.IGNORECASE)

# testssl severity -> ours. OK / FINE / INFO are deliberately absent: they are
# pass or context rows, not findings.
SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "WARN": Severity.LOW,
}

MAX_ITEMS = 512

_REMEDIATION_BY_ID: dict[str, dict] = {
    "TLS1": {
        "summary": "Disable TLS 1.0; it is deprecated and no longer considered secure.",
        "steps": [
            "Remove TLSv1 from the server's enabled protocol list.",
            "Confirm no client still negotiates it (check the access log's protocol column).",
        ],
        "references": ["CWE-327"],
    },
    "TLS1_1": {
        "summary": "Disable TLS 1.1; every supported client can use TLS 1.2 or later.",
        "steps": ["Remove TLSv1.1 from the enabled protocol list."],
        "references": ["CWE-327"],
    },
    "cipherlist": {
        "summary": "Remove weak ciphers from the server's cipher list.",
        "steps": [
            "Restrict the cipher suite list to AEAD suites (AES-GCM/ChaCha20) for TLS 1.2.",
            "Prefer the server's own ordering and disable CBC and RC4 suites.",
        ],
        "references": ["CWE-327"],
    },
    "cert_expiration": {
        "summary": "Renew the certificate before it expires, and alert on expiry automatically.",
        "steps": [
            "Renew the certificate with the same CA and install the new chain.",
            "Add an expiry alert to monitoring at 30 days remaining.",
        ],
        "references": [],
    },
    "cert_chain_of_trust": {
        "summary": "Serve the complete certificate chain, including any intermediate.",
        "steps": [
            "Append the intermediate certificate(s) to the served chain in the correct order.",
            "Re-check with a client that does not cache the intermediate.",
        ],
        "references": [],
    },
    "HSTS": {
        "summary": "Send a Strict-Transport-Security header on the HTTPS response.",
        "steps": [
            "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to HTTPS responses.",
            "Only add `preload` once the whole domain tree is HTTPS-only.",
        ],
        "references": [],
    },
    "heartbleed": {
        "summary": "Upgrade the TLS library; the running build is vulnerable to Heartbleed.",
        "steps": [
            "Upgrade OpenSSL (or the TLS terminator) to a fixed release.",
            "Rotate the certificate and any secret the server held, then invalidate sessions.",
        ],
        "references": ["CWE-125"],
    },
}

_DEFAULT_REMEDIATION = {
    "summary": "Review the flagged TLS setting and bring it in line with current guidance.",
    "steps": [
        "Reproduce the finding with the same testssl.sh option against the service.",
        "Apply the vendor or TLS-configuration guidance for this setting.",
    ],
    "references": [],
}

_DEFAULT_VERIFICATION = (
    "Re-run the tls profile and confirm this check no longer appears in the report."
)


class TestsslScanner(Scanner):
    name = "testssl"
    categories = (Category.TLS,)
    profiles = (Profile.TLS,)

    # -- capability ------------------------------------------------------- #

    def binary(self) -> str | None:
        settings = get_settings()
        for candidate in (settings.testssl_binary, "testssl.sh", "testssl"):
            resolved = resolve_binary(candidate)
            if resolved:
                return resolved
        return None

    def available(self) -> bool:
        return self.binary() is not None

    # -- planning --------------------------------------------------------- #

    def _target(self, plan: Plan) -> str:
        port = plan.port or 443
        return f"{plan.host}:{int(port)}"

    def _argv(self, plan: Plan, report_path: str) -> list[str]:
        settings = get_settings()
        binary = self.binary() or settings.testssl_binary
        # --ip connects to the address the gate validated while the URI keeps the
        # authorised name, so SNI and the certificate checks still describe it.
        pinned: list[str] = []
        if plan.pinned_address:
            address = plan.pinned_address
            pinned = ["--ip", f"[{address}]" if ":" in address else address]
        return [
            binary,
            "--quiet",
            "--color",
            "0",
            "--warnings",
            "batch",
            "--connect-timeout",
            "5",
            "--jsonfile",
            report_path,
            *pinned,
            "--protocols",
            "--ciphers",
            "--server-defaults",
            "--headers",
            self._target(plan),
        ]

    def preflight(self, asset: Asset, profile: Profile) -> Plan:
        plan = Plan(
            scanner=self.name,
            host=asset.host,
            port=asset.port if asset.port is not None else 443,
            profile=profile,
            notes=f"Protocol, cipher and certificate checks against port {asset.port or 443}.",
        )
        # The JSON path is per-run and created in run(); keep a stable placeholder
        # in the audited plan so it does not look like a user-supplied filename.
        return replace(plan, command=tuple(self._argv(plan, "<jsonfile>")))

    # -- execution -------------------------------------------------------- #

    def run(
        self,
        plan: Plan,
        *,
        should_abort: Callable[[], bool] | None = None,
        limiter: EngagementLimiter | None = None,
    ) -> RawResult:
        settings = get_settings()
        if not self.available():
            raise ScannerUnavailable(
                f"testssl.sh is not installed (configured: {settings.testssl_binary!r})"
            )

        workdir = tempfile.mkdtemp(prefix="starscan-testssl-")
        report_path = os.path.join(workdir, "report.json")
        argv = self._argv(plan, report_path)
        try:
            try:
                result = run_tool(
                    argv,
                    timeout=float(settings.scanner_timeout_seconds),
                    max_output_bytes=getattr(settings, "scanner_max_output_bytes", 8_000_000),
                    should_abort=should_abort,
                    limiter=limiter,
                )
            except ScannerTimeout as exc:
                raise ScannerTimeout(f"testssl.sh: {exc}") from exc

            payload_text = _read_report(report_path)
            if payload_text is None:
                raise ScannerFailed(
                    "testssl.sh wrote no JSON report: "
                    + (result.stderr.strip()[:400] or f"exit {result.returncode}")
                )
            try:
                items = _decode_items(payload_text)
            except ValueError as exc:
                raise ScannerFailed(f"testssl.sh produced unparsable JSON: {exc}") from exc

            return RawResult(
                scanner=self.name,
                plan=plan,
                payload={"items": items, "argv": argv, "stderr": result.stderr},
                stderr=result.stderr,
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    # -- parsing ---------------------------------------------------------- #

    def parse(self, raw: RawResult) -> list[RawFinding]:
        payload = raw.payload if isinstance(raw.payload, dict) else {}
        items = payload.get("items") or []
        plan = raw.plan
        locator = f"https://{plan.host}:{int(plan.port or 443)}/"
        findings: list[RawFinding] = []

        for item in items[:MAX_ITEMS]:
            severity_label = str(item.get("severity") or "").strip().upper()
            severity = SEVERITY_MAP.get(severity_label)
            if severity is None:
                continue  # OK / FINE / INFO / unknown: not a finding

            identifier = str(item.get("id") or "unknown").strip()
            finding_text = str(item.get("finding") or "").strip() or identifier
            cve_ids = _unique(_CVE_RE.findall(_as_text(item.get("cve"))))
            cwe_ids = _unique(_CWE_RE.findall(_as_text(item.get("cwe"))))

            findings.append(
                RawFinding(
                    title=finding_text,
                    category=Category.TLS,
                    severity=severity,
                    # testssl detects these; it does not prove exploitability.
                    confidence=Confidence.FIRM,
                    host=plan.host,
                    port=plan.port or 443,
                    service="https",
                    locator=locator,
                    cve_ids=[cve.upper() for cve in cve_ids],
                    cwe_ids=[cwe.upper() for cwe in cwe_ids],
                    cvss_score=_as_score(item.get("cvss")),
                    source_scanner=self.name,
                    source_ref=identifier,
                    evidence={
                        "testssl_id": identifier,
                        "severity": severity_label,
                        "finding": finding_text,
                        "port": item.get("port"),
                        "ip": item.get("ip"),
                        "item": item,
                    },
                    remediation=_remediation_for(identifier),
                    raw={"testssl": item},
                )
            )

        return findings


def _read_report(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def _decode_items(text: str) -> list[dict]:
    """testssl.sh emits a JSON array; some builds wrap it in ``scanResult``."""

    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc

    if isinstance(document, dict):
        document = document.get("scanResult") or document.get("findings") or []
    if not isinstance(document, list):
        raise ValueError("expected a JSON array of checks")

    return [item for item in document if isinstance(item, dict)]


def _remediation_for(identifier: str) -> dict:
    for key, remediation in _REMEDIATION_BY_ID.items():
        if identifier.startswith(key):
            out = dict(remediation)
            out.setdefault("verification", _DEFAULT_VERIFICATION)
            out.setdefault("steps", [])
            out.setdefault("references", [])
            return out
    out = dict(_DEFAULT_REMEDIATION)
    out["verification"] = _DEFAULT_VERIFICATION
    out["steps"] = list(_DEFAULT_REMEDIATION["steps"])
    out["references"] = list(_DEFAULT_REMEDIATION["references"])
    return out


def _as_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return " ".join(str(part) for part in value)
    return str(value)


def _unique(values: list[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen


def _as_score(value: object) -> float | None:
    if value in (None, "", "None"):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None
