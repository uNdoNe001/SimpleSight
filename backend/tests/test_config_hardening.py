"""Production config hardening (Phase 6 · SMPLSGHT-69), offline."""

from __future__ import annotations

import pytest

from app.core.config import (
    DEV_JWT_SECRET,
    DEV_SECRETS_ENCRYPTION_KEY,
    ConfigError,
    Settings,
    validate_production,
)

_SAFE = {
    "jwt_secret": "a-real-and-sufficiently-long-production-secret-0001",
    "secrets_encryption_key": "a-real-production-fernet-key-value-0001",
    "auto_create_tables": False,
    "queue_eager": False,
}


def _settings(**kw) -> Settings:
    return Settings(**{**_SAFE, **kw})


def test_hardened_production_config_passes():
    validate_production(_settings(app_env="production"))  # no raise


def test_non_production_never_fails_even_with_dev_defaults():
    s = _settings(
        app_env="development",
        jwt_secret=DEV_JWT_SECRET,
        secrets_encryption_key=DEV_SECRETS_ENCRYPTION_KEY,
        auto_create_tables=True,
        queue_eager=True,
    )
    validate_production(s)  # no raise


def test_dev_jwt_secret_blocks_production():
    with pytest.raises(ConfigError, match="JWT_SECRET"):
        validate_production(_settings(app_env="production", jwt_secret=DEV_JWT_SECRET))


def test_dev_encryption_key_blocks_production():
    with pytest.raises(ConfigError, match="SECRETS_ENCRYPTION_KEY"):
        validate_production(
            _settings(app_env="production", secrets_encryption_key=DEV_SECRETS_ENCRYPTION_KEY)
        )


def test_auto_create_and_eager_blocked_in_production():
    with pytest.raises(ConfigError, match="AUTO_CREATE_TABLES"):
        validate_production(_settings(app_env="production", auto_create_tables=True))
    with pytest.raises(ConfigError, match="QUEUE_EAGER"):
        validate_production(_settings(app_env="production", queue_eager=True))


def test_all_problems_reported_at_once():
    with pytest.raises(ConfigError) as exc:
        validate_production(Settings(
            app_env="production",
            jwt_secret=DEV_JWT_SECRET,
            secrets_encryption_key=DEV_SECRETS_ENCRYPTION_KEY,
            auto_create_tables=True,
            queue_eager=True,
        ))
    msg = str(exc.value)
    assert "JWT_SECRET" in msg and "SECRETS_ENCRYPTION_KEY" in msg
    assert "AUTO_CREATE_TABLES" in msg and "QUEUE_EAGER" in msg
