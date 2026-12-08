"""Test harness.

The environment has to be configured *before* ``app`` is imported, because the
engine and the settings cache are module-level.

Tests run against a real PostgreSQL (the schema uses JSONB, arrays, advisory
locks and triggers, so SQLite would test a different product). By default the
socket at /tmp/starscan-pg is used - see README for the one-liner - or set
TEST_DATABASE_URL.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URL = "postgresql+psycopg://starscan:starscan@127.0.0.1:5432/starscan_test"
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", DEFAULT_URL)

os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["OPERATOR_API_TOKEN"] = "test-operator-token"
os.environ["EXECUTION_MODE"] = "redis"
# Deliberately nothing listening: tests that reach the queue must monkeypatch it,
# and the "queue is down" behaviour is itself asserted.
os.environ["REDIS_URL"] = "redis://127.0.0.1:6399/0"
os.environ["VERIFICATION_TTL_DAYS"] = "90"

# The suite stands in for the authorising party: it holds a private key that the
# deployment under test is never configured with. Tests that must fail use a
# second key, or edit the statement after signing it.
AUTHORISATION_PRIVATE_KEY = Ed25519PrivateKey.generate()
AUTHORISATION_PUBLIC_KEY_PEM = (
    AUTHORISATION_PRIVATE_KEY.public_key()
    .public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    .decode("ascii")
)
os.environ["AUTHORISATION_PUBLIC_KEY"] = AUTHORISATION_PUBLIC_KEY_PEM

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.exc import OperationalError  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

from app.config import get_settings  # noqa: E402

OPERATOR_TOKEN = "test-operator-token"


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "integration: needs PostgreSQL (skipped when unavailable)"
    )


@pytest.fixture(scope="session")
def engine():
    eng = create_engine(TEST_DATABASE_URL, poolclass=NullPool, future=True)
    try:
        with eng.connect() as conn:
            conn.execute(text("select 1"))
    except OperationalError as exc:  # pragma: no cover - environment dependent
        pytest.skip(
            f"PostgreSQL unavailable at {TEST_DATABASE_URL} ({exc.orig}). "
            "Start one and/or set TEST_DATABASE_URL; see README.",
            allow_module_level=True,
        )

    with eng.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", TEST_DATABASE_URL)
    command.upgrade(cfg, "head")
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine) -> Session:
    """A session whose commits are savepoints, rolled back after each test."""

    with engine.connect() as connection:
        transaction = connection.begin()
        db = Session(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )
        try:
            yield db
        finally:
            db.close()
            transaction.rollback()


@pytest.fixture
def settings():
    return get_settings()


@pytest.fixture
def client(session):
    from fastapi.testclient import TestClient

    from app.deps import get_session
    from app.main import app

    def _session_override():
        yield session

    app.dependency_overrides[get_session] = _session_override
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def auth() -> dict:
    return {"X-Operator-Token": OPERATOR_TOKEN}


# --------------------------------------------------------------------------- #
# Fake scanner binaries
# --------------------------------------------------------------------------- #

# A public, globally routable address: hosts in the fixtures are verified names,
# and a name resolving into private space is refused unless the engagement
# authorises that range as a CIDR. Tests that care about resolution patch
# ``app.jobs.resolve_addresses`` themselves.
FAKE_RESOLVED_ADDRESS = "93.184.216.34"

# The suite must never send a packet, and CI has no nmap, so the wrappers run
# against scripts that speak the tools' real output formats: genuine nmap XML on
# stdout and a genuine testssl.sh JSON report written to --jsonfile. That way the
# command building, the process handling and both parsers are exercised end to
# end without pretending a parser works on invented structure.
FAKE_NMAP = '''#!/bin/sh
# Stand-in for nmap. Emits the subset of -oX output the wrapper parses.
host=""
port=""
previous=""
discovery=0
for arg in "$@"; do
  [ "$previous" = "-p" ] && port="$arg"
  [ "$arg" = "-sn" ] && discovery=1
  previous="$arg"
  host="$arg"
done
printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>'
printf '<nmaprun scanner="nmap" args="%s">\n' "$*"
printf '<host><status state="up" reason="echo-reply"/>\n'
printf '<address addr="203.0.113.10" addrtype="ipv4"/>\n'
printf '<hostnames><hostname name="%s" type="user"/></hostnames>\n' "$host"
if [ "$discovery" = "1" ]; then
  printf '<ports></ports>\n'
else
  printf '<ports><port protocol="tcp" portid="%s"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.24.0"/></port></ports>\n' "${port:-443}"
fi
printf '</host>\n</nmaprun>\n'
'''

FAKE_TESTSSL = '''#!/bin/sh
# Stand-in for testssl.sh. Writes a JSON report to the --jsonfile path.
out=""
previous=""
for arg in "$@"; do
  [ "$previous" = "--jsonfile" ] && out="$arg"
  previous="$arg"
done
[ -z "$out" ] && exit 2
cat > "$out" <<'JSON'
[
 {"id": "TLS1", "ip": "203.0.113.10", "port": "443", "severity": "LOW", "finding": "TLS 1.0 offered"},
 {"id": "cipherlist_3DES_IDEA", "ip": "203.0.113.10", "port": "443", "severity": "MEDIUM", "cve": "CVE-2016-2183", "cwe": "CWE-327", "finding": "3DES offered"},
 {"id": "cert_chain_of_trust", "ip": "203.0.113.10", "port": "443", "severity": "OK", "finding": "Chain of trust OK"}
]
JSON
'''


def signed_approval(
    *,
    kind: str,
    host: str,
    authorisation_ref: str = "SIGNED-DOC-42",
    approver_name: str = "Grace Hopper",
    expires_at: datetime | None = None,
    private_key: Ed25519PrivateKey | None = None,
) -> dict:
    """Build the approve payload an authorising party would send."""

    from app.authorisation import canonical_statement, normalise_expiry, sign_statement

    expiry = normalise_expiry(
        expires_at or datetime.now(timezone.utc) + timedelta(days=30)
    )
    statement = canonical_statement(
        target_kind=kind,
        host=host,
        authorisation_ref=authorisation_ref,
        approver_name=approver_name,
        expires_at=expiry,
    )
    return {
        "authorisation_ref": authorisation_ref,
        "approver_name": approver_name,
        "expires_at": expiry.isoformat(),
        "signature": sign_statement(statement, private_key or AUTHORISATION_PRIVATE_KEY),
    }


@pytest.fixture
def approval():
    return signed_approval


@pytest.fixture
def authorisation_private_key():
    return AUTHORISATION_PRIVATE_KEY


@pytest.fixture
def authorisation_public_key() -> str:
    return AUTHORISATION_PUBLIC_KEY_PEM


def rekey() -> str:
    """A different authoriser's public key, for rotation and forgery cases."""

    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )


def _write_script(path: Path, body: str) -> Path:
    path.write_text(body)
    path.chmod(0o755)
    return path


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    """No test may touch a resolver: DNS is a network call and CI has neither a
    reliable resolver nor the right to one. Tests about resolution inject their
    own resolver; this keeps every other job's name public and stable."""

    monkeypatch.setattr(
        "app.jobs.resolve_addresses", lambda host, port=None: (FAKE_RESOLVED_ADDRESS,)
    )
    return FAKE_RESOLVED_ADDRESS


@pytest.fixture(autouse=True)
def fake_scanner_binaries(tmp_path, monkeypatch):
    """Point every scanner wrapper at the fakes above for the whole suite."""

    settings = get_settings()
    nmap = _write_script(tmp_path / "nmap", FAKE_NMAP)
    testssl = _write_script(tmp_path / "testssl.sh", FAKE_TESTSSL)
    monkeypatch.setattr(settings, "nmap_binary", str(nmap))
    monkeypatch.setattr(settings, "testssl_binary", str(testssl))
    monkeypatch.setattr(settings, "scanner_timeout_seconds", 30)
    return {"nmap": nmap, "testssl": testssl}
