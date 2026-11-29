"""Scheduler loop (Phase 6 · SMPLSGHT-70), deterministic & offline.

The loop mechanics (tick count, sleep cadence, error survival, enqueue pass-through) are tested
with injected sleep/session-factory/enqueue — no real waiting, Redis, or wall clock.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.models import Investigation, Organization, Tenant
from tests import conftest
from workers.scheduler import run_scheduler

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)


class _Sleeps:
    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


def test_runs_fixed_ticks_and_sleeps_between(tmp_path):
    sleeps = _Sleeps()
    ticks = run_scheduler(
        session_factory=conftest.TestSession, interval=7, sleep=sleeps, max_ticks=3,
    )
    assert ticks == 3
    assert sleeps.calls == [7, 7]  # sleeps between ticks, not after the last


def test_survives_a_failing_tick():
    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient DB blip")
        return conftest.TestSession()

    sleeps = _Sleeps()
    ticks = run_scheduler(session_factory=factory, interval=0, sleep=sleeps, max_ticks=2)
    assert ticks == 2  # the exception on tick 1 did not kill the loop


def test_enqueues_due_investigations_through_injected_enqueue():
    db = conftest.TestSession()
    try:
        t = Tenant(name="Acme")
        db.add(t)
        db.flush()
        org = Organization(tenant_id=t.id, name="Acme", primary_domain="example.com")
        db.add(org)
        db.flush()
        inv = Investigation(
            tenant_id=t.id, organization_id=org.id, assessment_type="passive-osint",
            status="draft", completed_at=None, created_at=NOW - timedelta(days=1),
            monitoring_enabled=True, monitoring_interval="daily",
            authorized_by="CISO", authorized_at=NOW - timedelta(days=1), created_by="u1",
        )
        db.add(inv)
        db.commit()
        inv_id = inv.id
    finally:
        db.close()

    enqueued: list[str] = []
    run_scheduler(
        session_factory=conftest.TestSession, interval=0, sleep=lambda _: None,
        enqueue=enqueued.append, max_ticks=1,
    )
    assert enqueued == [inv_id]

    check = conftest.TestSession()
    try:
        assert check.get(Investigation, inv_id).status == "running"
    finally:
        check.close()
