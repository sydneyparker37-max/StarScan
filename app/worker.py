"""Worker process entrypoint: ``rq worker`` with our queue name."""

from __future__ import annotations

import logging

from app.config import get_settings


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
    Worker([queue], connection=connection).work(with_scheduler=False)


if __name__ == "__main__":  # pragma: no cover
    main()
