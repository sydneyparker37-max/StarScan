"""Worker process entrypoint: ``rq worker`` with our queue name."""

from __future__ import annotations

import logging

from app.config import get_settings



def reconcile_at_startup(logger: logging.Logger | None = None):
    """A restart is the moment to notice what the last crash left behind.

    A worker that was killed mid-scan leaves its job row ``running`` with no
    queue entry behind it; see :mod:`app.reconcile`. Failing to reach the database
    here must not stop the worker from starting - it reports the failure and the
    queue keeps draining.
    """

    from app.db import session_scope
    from app.reconcile import reconcile_stuck_jobs

    log = logger or logging.getLogger(__name__)
    try:
        with session_scope() as session:
            report = reconcile_stuck_jobs(session)
    except Exception:
        log.exception("could not reconcile stuck scan jobs at startup")
        return None
    if report.orphaned:
        log.warning(
            "closed out %s orphaned scan job(s) across %s run(s)",
            report.orphaned,
            report.runs_recomputed,
        )
    return report


def main() -> None:
    from rq import Queue, Worker

    from app.jobs import get_redis

    settings = get_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    connection = get_redis()
    queue = Queue(settings.queue_name, connection=connection)
    reconcile_at_startup(logging.getLogger(__name__))
    Worker([queue], connection=connection).work(with_scheduler=False)


if __name__ == "__main__":  # pragma: no cover
    main()
