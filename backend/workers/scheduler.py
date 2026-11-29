"""Continuous-monitoring scheduler (Phase 6 · SMPLSGHT-70).

A long-running process that periodically asks `enqueue_due` what monitored investigations are
due and enqueues them for the RQ worker — the production replacement for manually calling
`POST /api/monitoring/run-due`. The selection logic lives in app/services/monitoring.py
(deterministic); this module only supplies the clock and the loop.

Run as its own container/process:  python -m workers.scheduler

The loop opens a fresh DB session per tick and never dies on a single bad tick. Clock, sleep,
session factory and enqueue are injectable so the loop is tested offline without real waiting,
Redis, or a database.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.core.config import settings, validate_production
from app.db import SessionLocal
from app.services.monitoring import enqueue_due

logger = logging.getLogger("simplesight.scheduler")


def run_tick(
    session_factory: Callable[[], Session],
    *,
    enqueue: Callable[[str], object] | None = None,
) -> int:
    """One scheduling tick: enqueue every due investigation. Returns how many were enqueued."""
    db = session_factory()
    try:
        result = enqueue_due(db, enqueue=enqueue)
        if result.enqueued:
            logger.info(
                "scheduler tick: enqueued %d of %d due (%d skipped)",
                len(result.enqueued), result.due, len(result.skipped),
            )
        return len(result.enqueued)
    finally:
        db.close()


def run_scheduler(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    interval: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
    enqueue: Callable[[str], object] | None = None,
    max_ticks: int | None = None,
) -> int:
    """Tick forever (or `max_ticks` times), sleeping `interval` seconds between ticks.

    A failing tick is logged and swallowed so the scheduler survives transient DB/Redis blips.
    `max_ticks` bounds the loop for tests and one-shot runs; None runs until the process is
    stopped. Returns the number of ticks executed.
    """
    interval = settings.scheduler_interval_seconds if interval is None else interval
    ticks = 0
    while max_ticks is None or ticks < max_ticks:
        try:
            run_tick(session_factory, enqueue=enqueue)
        except Exception:
            # One bad tick must not kill the scheduler; logging.exception satisfies BLE001.
            logger.exception("scheduler tick failed")
        ticks += 1
        if max_ticks is None or ticks < max_ticks:
            sleep(interval)
    return ticks


def main() -> None:  # pragma: no cover - process entrypoint
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    validate_production(settings)
    logger.info("scheduler starting; interval=%ss", settings.scheduler_interval_seconds)
    run_scheduler()


if __name__ == "__main__":  # pragma: no cover
    main()
