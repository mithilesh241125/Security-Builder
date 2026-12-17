"""Shared pytest fixtures. Every test gets an isolated SQLite database."""
from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gatekeeper.config import Settings
from main import create_app
from tests.helpers import TEST_PASSWORDS, Api

ROOT = Path(__file__).resolve().parent.parent


def build_settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        policy_path=ROOT / "config" / "policies.json",
        dashboard_dir=ROOT / "dashboard",
        log_file=None,
        log_level="WARNING",
        assistant_1_key="test-a1-" + secrets.token_urlsafe(32),
        assistant_2_key="test-a2-" + secrets.token_urlsafe(32),
        assistant_3_key="test-a3-" + secrets.token_urlsafe(32),
        internal_adapter_key="test-adapter-" + secrets.token_urlsafe(32),
        admin_username="admin",
        admin_password=TEST_PASSWORDS["admin"],
        reviewer_username="reviewer",
        reviewer_password=TEST_PASSWORDS["reviewer"],
        viewer_username="viewer",
        viewer_password=TEST_PASSWORDS["viewer"],
        approval_hmac_key=secrets.token_urlsafe(48),
        session_ttl_seconds=3600,
        approval_ttl_seconds=900,
        session_cookie_secure=False,
        password_iterations=1000,
        # Individual tests create many sessions/requests; rate limiting is
        # exercised explicitly with low limits in test_hardening.py.
        login_rate_limit_attempts=10_000,
        login_rate_limit_window_seconds=60,
        api_rate_limit_requests=1_000_000,
        api_rate_limit_window_seconds=60,
        agent_last_seen_throttle_seconds=0,
    )
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return build_settings(tmp_path)


@pytest.fixture
def app(settings: Settings):
    return create_app(settings)


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def api(client: TestClient, settings: Settings) -> Api:
    return Api(client, settings)
