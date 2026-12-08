"""Create a small, lawful demo dataset.

It uses the product's own paths - no bypass flag:

* ``127.0.0.1`` is a loopback IP, so it is verified the way the design doc says
  IP ranges are: a statement signed by the authorising party's private key,
  verified against the public key the deployment is configured with.
* That single verified target becomes an active engagement with a 24h window.
* One discovery run is enqueued and executed through the same worker function
  RQ calls.

Run it with the API stopped or running; either is fine, it talks to the
database directly.

    python scripts/authorisation.py keygen --private-key-file authorisation.key
    # put the printed AUTHORISATION_PUBLIC_KEY line in .env
    DATABASE_URL=... python scripts/demo_seed.py

AUTHORISATION_PRIVATE_KEY_FILE selects the key (default ``authorisation.key``).
There is no demo bypass: without a key the seed refuses, exactly as the API
would.
"""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from app.authorisation import (  # noqa: E402
    canonical_statement,
    load_private_key,
    normalise_expiry,
    sign_statement,
)
from app.db import session_scope  # noqa: E402
from app.enums import Profile, TargetKind  # noqa: E402
from app.jobs import execute_pending_jobs_for_run  # noqa: E402
from app.models import ScanRun, Target  # noqa: E402
from app.services import (  # noqa: E402
    activate_engagement,
    approve_target_manually,
    create_engagement,
    create_run,
    create_target,
)

ACTOR = "demo-seed"
HOST = "127.0.0.1"
AUTHORISATION_REF = "DEMO-SIGNED-AUTH-001"
APPROVER = "Demo Authoriser"


def _authorisation(now: datetime) -> tuple[str, str, datetime]:
    path = Path(os.environ.get("AUTHORISATION_PRIVATE_KEY_FILE", "authorisation.key"))
    if not path.is_file():
        raise SystemExit(
            f"No authorising key at {path}. Generate one with:\n"
            "  python scripts/authorisation.py keygen --private-key-file authorisation.key\n"
            "then put its AUTHORISATION_PUBLIC_KEY line in .env. The demo has no bypass."
        )
    expires_at = normalise_expiry(now + timedelta(days=7))
    statement = canonical_statement(
        target_kind=TargetKind.IP.value,
        host=HOST,
        authorisation_ref=AUTHORISATION_REF,
        approver_name=APPROVER,
        expires_at=expires_at,
    )
    signature = sign_statement(statement, load_private_key(path.read_bytes()))
    return signature, statement, expires_at


def main() -> int:
    now = datetime.now(timezone.utc)
    signature, _statement, expires_at = _authorisation(now)
    with session_scope() as session:
        target = session.execute(
            select(Target).where(Target.kind == TargetKind.IP, Target.host == HOST)
        ).scalar_one_or_none()
        if target is None:
            target = create_target(
                session,
                kind=TargetKind.IP,
                host=HOST,
                label="Local loopback (demo)",
                actor=ACTOR,
            )
        if target.state.value != "verified":
            approve_target_manually(
                session,
                target=target,
                actor=ACTOR,
                authorisation_ref=AUTHORISATION_REF,
                approver_name=APPROVER,
                expires_at=expires_at,
                signature=signature,
            )
        engagement = create_engagement(
            session,
            name="Local demo engagement",
            target_ids=[target.id],
            allowed_profiles=[Profile.DISCOVERY, Profile.TLS],
            not_before=now - timedelta(minutes=5),
            not_after=now + timedelta(days=1),
            authoriser_name="Demo Operator",
            authoriser_email="demo@example.invalid",
            authorisation_ref=AUTHORISATION_REF,
            excluded_hosts=[],
            max_requests_per_second=2,
            description="Seeded by scripts/demo_seed.py for local review.",
            actor=ACTOR,
        )
        activate_engagement(session, engagement=engagement, actor=ACTOR)

        result = create_run(
            session, engagement=engagement, profile=Profile.DISCOVERY, actor=ACTOR
        )
        run_id = result.run.id
        print(f"engagement {engagement.id}")
        print(f"run        {run_id}")

    # The inline execution mode has already started the jobs in a background
    # thread; wait for them rather than racing the exit.
    deadline = time.time() + 15
    while time.time() < deadline:
        with session_scope() as session:
            run = session.get(ScanRun, run_id)
            if run is not None and run.state.value in ("complete", "partial", "failed", "blocked"):
                print(f"run state  {run.state.value}")
                break
            if run is not None and run.state.value == "queued":
                # execution_mode=redis with no worker running: run them here so
                # the demo is viewable. Same function the worker calls.
                execute_pending_jobs_for_run(session, run_id)
                session.commit()
                continue
        time.sleep(0.2)
    else:
        print("run did not reach a terminal state within 15s; check the worker", file=sys.stderr)

    print()
    print("Open: http://localhost:8000/runs/" + str(run_id))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
