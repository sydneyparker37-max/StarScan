"""Scanner registry.

Adding a scanner is one module and one line here; the job pipeline, the scope
gate and the report never learn its name.

Phase 2 ships nmap (port and service inventory) and testssl.sh (the TLS layer).
The ``stub`` scanner stays registered because it is the only way to exercise the
pipeline in a test that must not touch a target; no profile maps to it, so it can
never be selected by an operator.
"""

from __future__ import annotations

from app.enums import Profile
from app.scanners.base import Scanner
from app.scanners.nmap import NmapScanner
from app.scanners.stub import StubScanner
from app.scanners.testssl import TestsslScanner

SCANNERS: dict[str, Scanner] = {
    "nmap": NmapScanner(),
    "testssl": TestsslScanner(),
    "stub": StubScanner(),
}

# Which scanners a profile runs. An empty tuple means "this phase has not
# implemented the profile yet": ``create_run`` refuses it with
# PROFILE_HAS_NO_SCANNERS rather than queueing a run that would find nothing and
# look like a clean result.
PROFILE_SCANNERS: dict[Profile, tuple[str, ...]] = {
    Profile.DISCOVERY: ("nmap",),
    Profile.TLS: ("nmap", "testssl"),
    Profile.WEB_PASSIVE: (),
    Profile.WEB_ACTIVE: (),
    Profile.SCA: (),
}

# Default port per profile. Discovery is host-level (no single port).
PROFILE_PORTS: dict[Profile, int | None] = {
    Profile.DISCOVERY: None,
    Profile.TLS: 443,
    Profile.WEB_PASSIVE: 443,
    Profile.WEB_ACTIVE: 443,
    Profile.SCA: None,
}


def get_scanner(name: str) -> Scanner:
    try:
        return SCANNERS[name]
    except KeyError as exc:
        raise LookupError(f"Unknown scanner '{name}'") from exc


def scanners_for_profile(profile: Profile) -> tuple[Scanner, ...]:
    return tuple(get_scanner(name) for name in PROFILE_SCANNERS[profile])
