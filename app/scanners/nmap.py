"""nmap wrapper: port and service inventory.

Phase 2 mapping of the design document: nmap answers *what is listening*, not
*what is wrong with it*. Version-based vulnerability matching is Phase 3
(trivy/osv-scanner), so this wrapper deliberately reports only what a plain
service scan can support:

* a host that answered host discovery (one INFO inventory entry, so the asset
  exists before a service scan touches it);
* a cleartext or legacy protocol reachable from the scan point;
* a data store or container API that is reachable and unauthenticated by design;
* a database port reachable from the scan point;
* any other non-web port that is open.

Everything the scanner says is attributed to the host the *gate approved*, not
to whatever nmap resolved or a service banner claimed, so the post-scan scope
filter and the asset identity stay anchored to the authorised target.

Only ``-sT`` (connect scan) is used, so no raw-socket privileges are needed and
the container can keep running as a non-root user. The rate ceiling comes from
the engagement via ``Plan.max_requests_per_second`` and is applied as
``--max-rate``; the wrapper has no flag of its own to raise it.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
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

# A single nmap XML document should never describe the whole internet. These are
# generous ceilings that keep a pathological response from filling memory.
MAX_HOSTS = 4096
MAX_PORTS_PER_HOST = 2048

# Ports that a normal external surface is expected to expose; an open 80/443 is
# not a finding on its own (TLS and HTTP problems are other phases' business).
EXPECTED_WEB_PORTS = frozenset({80, 443})

# Cleartext or legacy protocols: the traffic is readable or the protocol is
# obsolete wherever it is exposed.
CLEARTEXT_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    69: "TFTP",
    513: "rlogin",
    514: "rsh",
    5900: "VNC",
}

# Services that ship without authentication and hand over data or execution.
UNAUTHENTICATED_PORTS: dict[int, str] = {
    2375: "Docker API",
    2376: "Docker API",
    6379: "Redis",
    9042: "Cassandra",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

DATABASE_PORTS: dict[int, str] = {
    1433: "Microsoft SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
}

_PORT_REMEDIATION = {
    "steps": [
        "Confirm the service is meant to be reachable from this network range.",
        "If it is not, restrict it with the host firewall or the cloud security group.",
        "If it is, put it behind the VPN or an authenticating proxy rather than the open internet.",
    ],
    "verification": "Re-run the discovery profile and confirm the port is no longer reported open.",
}

_REMEDIATION: dict[str, dict] = {
    "cleartext": {
        "summary": "Replace the cleartext protocol with an encrypted, authenticated equivalent.",
        "steps": [
            "Move the service to its TLS equivalent (FTPS/SFTP, SSH, RDP with TLS) or tunnel it.",
            "Disable the cleartext listener once clients have migrated.",
            "Restrict the port to the management network in the meantime.",
        ],
        "references": ["CWE-319"],
        **_PORT_REMEDIATION,
    },
    "unauthenticated": {
        "summary": "The service has no authentication; it must not be reachable from the scan point.",
        "steps": [
            "Bind the service to loopback or a private interface.",
            "Require authentication and TLS before exposing it to any other network.",
            "Check the service's logs for access from unexpected sources while it was exposed.",
        ],
        "references": ["CWE-306"],
        **_PORT_REMEDIATION,
    },
    "database": {
        "summary": "Restrict the database listener to the application tier.",
        "steps": [
            "Allow only the application's security group or subnet in the database firewall.",
            "Require TLS and per-application credentials for the remaining clients.",
        ],
        "references": ["CWE-284"],
        **_PORT_REMEDIATION,
    },
    "open_port": {
        "summary": "Confirm the service is intended to be exposed, then restrict or decommission it.",
        "steps": _PORT_REMEDIATION["steps"],
        "references": [],
        "verification": _PORT_REMEDIATION["verification"],
    },
    "inventory": {
        "summary": "No action required: this records that the authorised host answered.",
        "steps": [],
        "references": [],
        "verification": "Re-run the discovery profile to refresh the asset's last-seen time.",
    },
}


class NmapScanner(Scanner):
    name = "nmap"
    categories = (Category.NETWORK,)
    profiles = (Profile.DISCOVERY, Profile.TLS)

    # -- capability ------------------------------------------------------- #

    def binary(self) -> str | None:
        return resolve_binary(get_settings().nmap_binary)

    def available(self) -> bool:
        return self.binary() is not None

    # -- planning --------------------------------------------------------- #

    def _argv(self, plan: Plan) -> list[str]:
        settings = get_settings()
        binary = resolve_binary(settings.nmap_binary) or settings.nmap_binary
        rate = max(1, int(plan.max_requests_per_second))
        # Scan the address the gate validated, not the name it validated: the
        # name is only used to decide *whether* to scan.
        target = plan.pinned_address or plan.host

        if plan.profile == Profile.DISCOVERY:
            # Host discovery only: no port scan to send at all.
            return [
                binary,
                "-sn",
                "--max-rate",
                str(rate),
                "-oX",
                "-",
                target,
            ]

        port = plan.port or 443
        return [
            binary,
            "-sT",  # connect scan: no root, no raw sockets
            "-sV",
            "--version-light",
            "-Pn",  # the host is already authorised; do not depend on ICMP
            "-p",
            str(int(port)),
            "--max-rate",
            str(rate),
            "--host-timeout",
            f"{max(30, int(settings.scanner_timeout_seconds) - 30)}s",
            "-oX",
            "-",
            target,
        ]

    def preflight(self, asset: Asset, profile: Profile) -> Plan:
        plan = Plan(
            scanner=self.name,
            host=asset.host,
            port=asset.port if asset.port is not None else (None if profile == Profile.DISCOVERY else 443),
            profile=profile,
            notes=(
                "Host discovery only; no ports are probed."
                if profile == Profile.DISCOVERY
                else f"Connect scan of port {asset.port or 443} with light version detection."
            ),
        )
        return replace(plan, command=tuple(self._argv(plan)))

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
            raise ScannerUnavailable(f"nmap is not installed (configured: {settings.nmap_binary!r})")

        # Rebuild from the finished plan so the engagement's rate ceiling is the
        # one that reaches the command line.
        argv = self._argv(plan)
        timeout = float(settings.scanner_timeout_seconds)
        try:
            result = run_tool(
                argv,
                timeout=timeout,
                max_output_bytes=getattr(settings, "scanner_max_output_bytes", 8_000_000),
                should_abort=should_abort,
                limiter=limiter,
            )
        except ScannerTimeout as exc:
            raise ScannerTimeout(f"nmap: {exc}") from exc

        if result.returncode not in (0, 1):  # nmap uses 1 for "finished with warnings"
            raise ScannerFailed(
                f"nmap exited {result.returncode}: {result.stderr.strip()[:400] or 'no stderr'}"
            )

        try:
            parsed = parse_nmap_xml(result.stdout)
        except ValueError as exc:
            raise ScannerFailed(f"nmap produced unparsable XML: {exc}") from exc

        return RawResult(
            scanner=self.name,
            plan=plan,
            payload={
                "args": parsed.get("args", ""),
                "argv": argv,
                "hosts": parsed["hosts"],
            },
            stderr=result.stderr,
        )

    # -- parsing ---------------------------------------------------------- #

    def parse(self, raw: RawResult) -> list[RawFinding]:
        payload = raw.payload if isinstance(raw.payload, dict) else {}
        hosts = payload.get("hosts") or []
        plan = raw.plan
        findings: list[RawFinding] = []

        for host in hosts:
            if host.get("status") != "up":
                continue
            host_label = _reported_host(plan, host)
            ports = host.get("ports") or []
            if not ports and plan.profile != Profile.DISCOVERY:
                # A service scan that found nothing open is not a result.
                continue
            if not ports:
                findings.append(
                    RawFinding(
                        title="Host responds to discovery",
                        category=Category.NETWORK,
                        severity=Severity.INFO,
                        confidence=Confidence.CERTAIN,
                        host=host_label,
                        port=None,
                        service="host",
                        locator="discovery",
                        source_scanner=self.name,
                        source_ref="host-discovery",
                        evidence={
                            "address": host.get("address"),
                            "hostname": host.get("hostname"),
                            "profile": plan.profile.value,
                        },
                        remediation=dict(_REMEDIATION["inventory"]),
                        raw={"nmap": host},
                    )
                )
                continue

            for port in ports:
                findings.append(self._port_finding(plan, host_label, port))

        return findings

    def _port_finding(self, plan: Plan, host: str, port: dict) -> RawFinding:
        number = int(port["port"])
        protocol = port.get("protocol") or "tcp"
        service = port.get("service") or {}
        service_name = (service.get("name") or "unknown").strip()
        product = (service.get("product") or "").strip()
        version = (service.get("version") or "").strip()
        banner = " ".join(part for part in (product, version) if part) or service_name

        evidence = {
            "port": number,
            "protocol": protocol,
            "state": port.get("state", "open"),
            "service": service,
            "banner": banner,
            "address": port.get("address"),
            "profile": plan.profile.value,
        }
        locator = f"{number}/{service_name}"

        def finding(title: str, severity: Severity, kind: str, cwe: list[str]) -> RawFinding:
            return RawFinding(
                title=title,
                category=Category.NETWORK,
                severity=severity,
                confidence=Confidence.FIRM,
                host=host,
                port=number,
                service=service_name,
                locator=locator,
                cwe_ids=cwe,
                source_scanner=self.name,
                source_ref=f"nmap/port/{number}",
                evidence=evidence,
                remediation=dict(_REMEDIATION[kind]),
                raw={"nmap": port},
            )

        if number in UNAUTHENTICATED_PORTS:
            name = UNAUTHENTICATED_PORTS[number]
            severity = Severity.CRITICAL if number in (2375, 2376) else Severity.HIGH
            return finding(
                f"Unauthenticated {name} reachable on port {number}",
                severity,
                "unauthenticated",
                ["CWE-306"],
            )
        if number in CLEARTEXT_PORTS:
            return finding(
                f"Cleartext {CLEARTEXT_PORTS[number]} exposed on port {number}",
                Severity.MEDIUM,
                "cleartext",
                ["CWE-319"],
            )
        if number in DATABASE_PORTS:
            return finding(
                f"Database service {DATABASE_PORTS[number]} reachable on port {number}",
                Severity.MEDIUM,
                "database",
                ["CWE-284"],
            )
        if number in EXPECTED_WEB_PORTS:
            # Not a finding by itself; TLS and HTTP layers report on these.
            return finding(
                f"Web port {number} open ({banner})",
                Severity.INFO,
                "inventory",
                [],
            )
        return finding(
            f"Open port {number} ({banner}) reachable",
            Severity.LOW,
            "open_port",
            [],
        )


def _reported_host(plan: Plan, host: dict) -> str:
    """Attribute a result to the authorised target.

    For a CIDR engagement the approved thing is the *range*, so each address is
    its own host and will be checked against the range by the post-scan filter.
    For a hostname engagement the approved thing is the name: a PTR record must
    not silently rename the asset.
    """

    if "/" in (plan.host or ""):
        return (host.get("address") or plan.host).strip()
    return plan.host


def parse_nmap_xml(text: str) -> dict:
    """Turn nmap's ``-oX -`` document into a small JSON-shaped dict.

    The input is produced by a local, trusted binary, so the stdlib parser is
    used: entity expansion is not enabled and a DTD is never fetched. A malformed
    document raises ``ValueError`` and becomes a failed job.
    """

    if not (text or "").strip():
        raise ValueError("empty output")

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(str(exc)) from exc

    if root.tag != "nmaprun":
        raise ValueError(f"unexpected root element <{root.tag}>")

    hosts: list[dict] = []
    for host_element in root.findall("host")[:MAX_HOSTS]:
        status_element = host_element.find("status")
        address_element = host_element.find("address")
        hostname_element = host_element.find("hostnames/hostname")

        ports: list[dict] = []
        for port_element in host_element.findall("ports/port")[:MAX_PORTS_PER_HOST]:
            state_element = port_element.find("state")
            state = (state_element.get("state") if state_element is not None else "") or "unknown"
            if state != "open":
                continue
            service_element = port_element.find("service")
            service: dict = {}
            if service_element is not None:
                service = {
                    key: value
                    for key, value in service_element.attrib.items()
                    if key in {"name", "product", "version", "extrainfo", "tunnel", "method"}
                }
            try:
                port_number = int(port_element.get("portid", ""))
            except (TypeError, ValueError):
                continue
            ports.append(
                {
                    "port": port_number,
                    "protocol": port_element.get("protocol") or "tcp",
                    "state": state,
                    "service": service,
                    "address": address_element.get("addr") if address_element is not None else None,
                }
            )

        hosts.append(
            {
                "status": (status_element.get("state") if status_element is not None else "unknown"),
                "address": address_element.get("addr") if address_element is not None else None,
                "address_type": address_element.get("addrtype") if address_element is not None else None,
                "hostname": hostname_element.get("name") if hostname_element is not None else None,
                "ports": ports,
            }
        )

    return {"args": root.get("args") or "", "hosts": hosts}
