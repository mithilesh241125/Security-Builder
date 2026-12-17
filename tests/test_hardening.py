"""Gateway hardening: body limits, headers on errors, rate limits, docs, config."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from database.db import utcnow
from database.models import Agent, HumanSession, HumanUser
from gatekeeper.agent_auth import cleanup_sessions, hash_token
from gatekeeper.config import ConfigurationError
from main import create_app
from tests.conftest import build_settings


def test_chunked_body_is_counted_and_rejected_with_headers(tmp_path):
    settings = build_settings(tmp_path, max_request_body_bytes=1_024)
    app = create_app(settings)

    def oversized_chunks():
        for _ in range(40):
            yield b"x" * 100

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/ingest/external",
            content=oversized_chunks(),
            headers={
                "Authorization": f"Bearer {settings.assistant_1_key}",
                "Content-Type": "application/json",
            },
        )
    assert response.status_code == 413
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" in response.headers


def test_declared_content_length_is_rejected_with_headers(tmp_path):
    settings = build_settings(tmp_path, max_request_body_bytes=1_024)
    app = create_app(settings)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/ingest/external",
            content=b"x" * 5_000,
            headers={
                "Authorization": f"Bearer {settings.assistant_1_key}",
                "Content-Type": "application/json",
            },
        )
    assert response.status_code == 413
    assert response.headers["x-frame-options"] == "DENY"


def test_security_headers_are_present_on_unhandled_500s(tmp_path):
    app = create_app(build_settings(tmp_path))

    @app.get("/__test_boom")
    def boom():
        raise RuntimeError("intentional test failure")

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/__test_boom")
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "content-security-policy" in response.headers


def test_login_attempts_are_rate_limited(tmp_path):
    settings = build_settings(
        tmp_path, login_rate_limit_attempts=3, login_rate_limit_window_seconds=60
    )
    app = create_app(settings)
    with TestClient(app) as client:
        for _ in range(3):
            denied = client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "wrong-password-value"},
            )
            assert denied.status_code == 401
        limited = client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "wrong-password-value"},
        )
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) >= 1


def test_api_rate_limit_applies_to_authenticated_endpoints(tmp_path):
    settings = build_settings(tmp_path, api_rate_limit_requests=10, api_rate_limit_window_seconds=60)
    app = create_app(settings)
    with TestClient(app) as client:
        statuses = [
            client.get("/health").status_code  # /health is not an /api path
            for _ in range(3)
        ]
        assert statuses == [200, 200, 200]
        for _ in range(10):
            assert (
                client.get(
                    "/api/v1/artifacts",
                    headers={"Authorization": f"Bearer {settings.assistant_3_key}"},
                ).status_code
                == 200
            )
        blocked = client.get(
            "/api/v1/artifacts",
            headers={"Authorization": f"Bearer {settings.assistant_3_key}"},
        )
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers


def test_unknown_user_login_is_indistinguishable_from_wrong_password(client, api):
    unknown = client.post(
        "/api/v1/auth/login",
        json={"username": "definitely-not-a-user", "password": "invented-password"},
    )
    wrong = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "invented-password"},
    )
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()


def test_production_requires_secure_cookie_flag(tmp_path):
    settings = replace(build_settings(tmp_path), environment="production", session_cookie_secure=False)
    with pytest.raises(ConfigurationError, match="SESSION_COOKIE_SECURE"):
        settings.validate()


def test_agent_last_seen_is_throttled(client, settings):
    assert settings.agent_last_seen_throttle_seconds == 0  # test default updates every call

    old = utcnow() - timedelta(seconds=120)
    with client.app.state.db.session_scope() as session:
        agent = session.get(Agent, "assistant_3")
        agent.last_seen_at = old
        session.commit()

    throttled = replace(settings, agent_last_seen_throttle_seconds=60)
    client.app.state.settings = throttled
    client.get(
        "/api/v1/artifacts",
        headers={"Authorization": f"Bearer {settings.assistant_3_key}"},
    )
    with client.app.state.db.session_scope() as session:
        assert session.get(Agent, "assistant_3").last_seen_at > old


def test_cleanup_sessions_revokes_and_purges_old_rows(client):
    now = utcnow()
    with client.app.state.db.session_scope() as session:
        user = session.scalar(select(HumanUser).where(HumanUser.username == "admin"))
        session.add(
            HumanSession(
                token_hash=hash_token("expired-token"),
                user_id=user.id,
                csrf_token="csrf",
                created_at=now - timedelta(hours=2),
                expires_at=now - timedelta(hours=1),
            )
        )
        session.add(
            HumanSession(
                token_hash=hash_token("stale-revoked-token"),
                user_id=user.id,
                csrf_token="csrf2",
                created_at=now - timedelta(days=90),
                expires_at=now - timedelta(days=80),
                revoked_at=now - timedelta(days=70),
            )
        )
        session.commit()

    with client.app.state.db.session_scope() as session:
        removed = cleanup_sessions(session, retention_days=30)
        assert removed >= 1
        remaining = {
            row.token_hash for row in session.scalars(select(HumanSession)).all()
        }
        assert hash_token("stale-revoked-token") not in remaining
        expired = session.get(HumanSession, hash_token("expired-token"))
        assert expired is not None and expired.revoked_at is not None
