"""Deploy topology guard (Phase 6 · SMPLSGHT-71), offline.

Parses the repo's docker-compose.yml (no Docker needed) and asserts the service graph so a
refactor can't silently drop the worker, the scheduler, the migrate-on-boot ordering, or the
production-safe env. This is a structural check, not a live stack test.
"""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text())


def test_all_services_present():
    services = _compose()["services"]
    assert set(services) >= {
        "postgres", "redis", "api", "worker", "scheduler", "frontend"
    }


def test_roles_dispatch_by_command():
    services = _compose()["services"]
    assert services["api"]["command"] == ["api"]
    assert services["worker"]["command"] == ["worker"]
    assert services["scheduler"]["command"] == ["scheduler"]


def test_api_waits_on_datastores_and_others_wait_on_api():
    services = _compose()["services"]
    assert set(services["api"]["depends_on"]) == {"postgres", "redis"}
    for role in ("worker", "scheduler", "frontend"):
        assert "api" in services[role]["depends_on"], role
        assert services[role]["depends_on"]["api"]["condition"] == "service_healthy"


def test_api_env_is_production_safe():
    env = _compose()["services"]["api"]["environment"]
    # create_all off (Alembic owns the schema) and collection runs on the worker, not inline.
    assert env["AUTO_CREATE_TABLES"] == "false"
    assert env["QUEUE_EAGER"] == "false"
    assert env["RATE_LIMIT_BACKEND"] == "redis"
    # Secrets must be injected, never defaulted — compose uses the `${VAR:?}` required form.
    assert "JWT_SECRET" in env and "SECRETS_ENCRYPTION_KEY" in env


def test_worker_and_scheduler_share_the_api_env():
    services = _compose()["services"]
    # YAML anchor/alias: the three backend roles resolve to the same env mapping.
    assert services["worker"]["environment"] == services["api"]["environment"]
    assert services["scheduler"]["environment"] == services["api"]["environment"]
