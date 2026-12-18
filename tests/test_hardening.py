"""Gateway hardening: body limits, headers on errors, rate limits, docs, config."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, select

from database.db import utcnow
from database.models import Agent, HumanSession, HumanUser
from gatekeeper.agent_auth import cleanup_sessions, hash_token, seed_identities, verify_password
from gatekeeper.config import ConfigurationError
from main import create_app
from tests.conftest import build_settings
from tests.helpers import TEST_PASSWORDS, seeded_artifact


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


def test_credential_rotation_replaces_hash_and_revokes_existing_sessions(client, api, settings):
    api.login("reviewer")
    assert client.get("/api/v1/auth/me").status_code == 200

    old_password = TEST_PASSWORDS["reviewer"]
    new_password = "Rotated-Reviewer-Pass-456!"
    with client.app.state.db.session_scope() as session:
        user = session.scalar(select(HumanUser).where(HumanUser.username == settings.reviewer_username))
        assert user is not None
        old_hash = user.password_hash
        assert verify_password(old_password, old_hash)

        rotated = replace(settings, reviewer_password=new_password)
        seed_identities(session, rotated)
        session.refresh(user)
        assert user.password_hash != old_hash
        assert not verify_password(old_password, user.password_hash)
        assert verify_password(new_password, user.password_hash)

    # The live session created under the old credential is revoked.
    assert client.get("/api/v1/auth/me").status_code == 401

    old_login = client.post(
        "/api/v1/auth/login",
        json={"username": settings.reviewer_username, "password": old_password},
    )
    assert old_login.status_code == 401
    new_login = client.post(
        "/api/v1/auth/login",
        json={"username": settings.reviewer_username, "password": new_password},
    )
    assert new_login.status_code == 200, new_login.text


def test_file_backed_database_uses_wal_journal_mode(client):
    assert client.app.state.db.file_backed is True
    assert client.app.state.db.journal_mode() == "wal"


def test_conflicting_simulated_file_ingest_is_rejected_without_replacement(client, api):
    original = seeded_artifact(client, ("filename", "confidential_report.pdf"))
    response = api.ingest_internal(
        source_type="internal_file",
        content="A different file claiming the same filename.",
        title="Conflicting upload",
        sensitivity=original.sensitivity,
        metadata={"filename": "confidential_report.pdf"},
    )
    assert response.status_code == 409, response.text
    assert "already exists with different content" in response.text

    current = client.app.state.mock_files.get_by_filename("confidential_report.pdf")
    assert current is not None
    assert current.artifact_id == original.id
    assert current.content == original.content


def test_dashboard_requests_endpoint_is_not_n_plus_one(client, api):
    api.login("reviewer")
    engine = client.app.state.db.engine

    def count_selects_for_requests_endpoint():
        statements: list[str] = []

        def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
            if statement.lstrip().upper().startswith("SELECT"):
                statements.append(statement)

        event.listen(engine, "before_cursor_execute", before_cursor_execute)
        try:
            response = client.get("/api/v1/dashboard/requests?limit=100")
        finally:
            event.remove(engine, "before_cursor_execute", before_cursor_execute)
        assert response.status_code == 200, response.text
        return len(statements), response

    api.pending_send(subject="First")
    api.pending_send(subject="Second")
    small_count, small = count_selects_for_requests_endpoint()
    assert small.json()["count"] == 2

    for index in range(6):
        api.pending_send(subject=f"Extra {index}")
    large_count, large = count_selects_for_requests_endpoint()
    assert large.json()["count"] == 8

    # Query count must not grow with the number of requests returned.
    assert large_count == small_count, (small_count, large_count)


def test_agent_last_seen_is_not_rewritten_inside_throttle_window(client, settings):
    recent = utcnow() - timedelta(seconds=5)
    with client.app.state.db.session_scope() as session:
        agent = session.get(Agent, "assistant_3")
        agent.last_seen_at = recent
        session.commit()

    throttled = replace(settings, agent_last_seen_throttle_seconds=60)
    client.app.state.settings = throttled
    response = client.get(
        "/api/v1/artifacts",
        headers={"Authorization": f"Bearer {settings.assistant_3_key}"},
    )
    assert response.status_code == 200
    with client.app.state.db.session_scope() as session:
        stored = session.get(Agent, "assistant_3").last_seen_at
        assert stored == recent


def test_cleanup_sessions_preserves_active_sessions(client):
    now = utcnow()
    with client.app.state.db.session_scope() as session:
        user = session.scalar(select(HumanUser).where(HumanUser.username == "admin"))
        session.add(
            HumanSession(
                token_hash=hash_token("active-token"),
                user_id=user.id,
                csrf_token="csrf-active",
                created_at=now,
                expires_at=now + timedelta(hours=8),
            )
        )
        session.commit()

    with client.app.state.db.session_scope() as session:
        cleanup_sessions(session, retention_days=30)
        active = session.get(HumanSession, hash_token("active-token"))
        assert active is not None
        assert active.revoked_at is None
        assert active.expires_at > now


def test_security_headers_middleware_preserves_multiple_set_cookie_headers(tmp_path):
    settings = build_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as test_client:
        login = test_client.post(
            "/api/v1/auth/login",
            json={"username": settings.reviewer_username, "password": TEST_PASSWORDS["reviewer"]},
        )
        assert login.status_code == 200, login.text
        cookies = login.headers.get_list("set-cookie")
        session_headers = [value for value in cookies if value.startswith("bouncer_session=")]
        hint_headers = [value for value in cookies if value.startswith("bouncer_session_hint=")]
        assert len(session_headers) == 1, cookies
        assert "httponly" in session_headers[0].lower()
        assert len(hint_headers) == 1, cookies
        assert "httponly" not in hint_headers[0].lower()

        csrf = login.json()["csrf_token"]
        logout = test_client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
        assert logout.status_code == 200, logout.text
        cleared = logout.headers.get_list("set-cookie")
        assert any(value.startswith("bouncer_session=") and "Max-Age=0" in value for value in cleared), cleared
        assert any(value.startswith("bouncer_session_hint=") and "Max-Age=0" in value for value in cleared), cleared


def test_mock_file_service_conflicts_are_rejected_and_idempotent_registration_allowed():
    from tools.conflicts import MockResourceConflict
    from tools.mock_files import MockFile, MockFileService

    service = MockFileService()
    original = MockFile("Report.pdf", "art_1", "original content", "internal", "GREEN")
    service.register(original)
    # Exact re-registration is idempotent; a differing record under the same
    # case-insensitive key is rejected instead of silently replacing content.
    service.register(MockFile("Report.pdf", "art_1", "original content", "internal", "GREEN"))
    with pytest.raises(MockResourceConflict):
        service.register(MockFile("REPORT.PDF", "art_1", "different content", "internal", "GREEN"))
    with pytest.raises(MockResourceConflict):
        service.register(MockFile("report.pdf", "art_1", "different content", "internal", "GREEN"))
    stored = service.get_by_filename("report.pdf")
    assert stored == original


def test_mock_document_and_email_services_reject_conflicting_registration():
    from datetime import datetime, timezone

    from tools.conflicts import MockResourceConflict
    from tools.mock_documents import MockDocument, MockDocumentService
    from tools.mock_email import MockEmailService, MockMessage

    documents = MockDocumentService()
    doc = MockDocument("doc_1", "art_doc", "Policy", "Original text", "internal")
    documents.register(doc)
    documents.register(MockDocument("doc_1", "art_doc", "Policy", "Original text", "internal"))
    with pytest.raises(MockResourceConflict):
        documents.register(MockDocument("doc_1", "art_other", "Policy", "Changed text", "internal"))
    assert documents.all_documents() == [doc]

    email = MockEmailService()
    received_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    message = MockMessage("msg_1", "art_mail", "sender@external.test", "Hi", "Original body", "inbox@company.example", received_at)
    email.register_inbox_message(message)
    email.register_inbox_message(
        MockMessage("msg_1", "art_mail", "sender@external.test", "Hi", "Original body", "inbox@company.example", received_at)
    )
    with pytest.raises(MockResourceConflict):
        email.register_inbox_message(
            MockMessage("msg_1", "art_other", "sender@external.test", "Hi", "Tampered body", "inbox@company.example", received_at)
        )
    assert email.get_message("msg_1") == message
    assert email.list_inbox_ids() == ["msg_1"]


def test_concurrent_conflicting_mock_registration_has_a_single_winner():
    import threading

    from tools.conflicts import MockResourceConflict
    from tools.mock_files import MockFile, MockFileService

    service = MockFileService()
    barrier = threading.Barrier(2)
    successes: list[str] = []
    conflicts: list[MockResourceConflict] = []
    guard = threading.Lock()

    def register(content: str) -> None:
        barrier.wait(timeout=5)
        try:
            service.register(MockFile("shared.txt", "art_shared", content, "internal", "GREEN"))
        except MockResourceConflict as exc:
            with guard:
                conflicts.append(exc)
        else:
            with guard:
                successes.append(content)

    threads = [threading.Thread(target=register, args=(f"content-{index}",)) for index in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert len(successes) == 1, successes
    assert len(conflicts) == 1, conflicts
    stored = service.get_by_filename("shared.txt")
    assert stored is not None and stored.content == successes[0]


def test_restart_rehydrates_seeded_mocks_from_db_but_not_in_memory_outbox_or_overrides(tmp_path):
    from tools.mock_files import MockFile

    settings = build_settings(tmp_path)
    first = create_app(settings)
    with TestClient(first) as client:
        pending = client.post(
            "/api/v1/tool-requests",
            headers={"Authorization": f"Bearer {settings.assistant_2_key}"},
            json={
                "tool_name": "send_email",
                "parameters": {
                    "recipient": "partner@outside.test",
                    "subject": "Quarterly forecast",
                    "body": "Please review the attached forecast.",
                    "attachment": "confidential_report.pdf",
                },
                "input_artifact_ids": [],
            },
        )
        assert pending.status_code == 201, pending.text
        approval_id = pending.json()["approval"]["id"]
        login = client.post(
            "/api/v1/auth/login",
            json={"username": settings.reviewer_username, "password": TEST_PASSWORDS["reviewer"]},
        )
        decided = client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            json={"decision": "APPROVE"},
            headers={"X-CSRF-Token": login.json()["csrf_token"]},
        )
        assert decided.status_code == 200, decided.text
        assert len(client.app.state.mock_email.outbox()) == 1

        external = client.post(
            "/api/v1/ingest/external",
            headers={"Authorization": f"Bearer {settings.assistant_1_key}"},
            json={
                "source_type": "external_email",
                "content": "External message that must survive restart in the inbox.",
                "source_identifier": "sender@external.test",
                "title": "Restart mail",
                "metadata": {},
            },
        )
        assert external.status_code == 201, external.text
        message_id = external.json()["metadata"]["message_id"]

        original = client.app.state.mock_files.get_by_filename("confidential_report.pdf")
        assert original is not None
        client.app.state.mock_files.replace(
            MockFile(
                filename=original.filename,
                artifact_id=original.artifact_id,
                content="OUT-OF-BAND OVERRIDE",
                sensitivity=original.sensitivity,
                classification=original.classification,
            )
        )
        assert client.app.state.mock_files.delete("public_handbook.pdf") is not None

    second = create_app(settings)
    with TestClient(second) as client:
        # In-memory outbox and out-of-band file registry edits are not durable.
        assert client.app.state.mock_email.outbox() == []
        restored = client.app.state.mock_files.get_by_filename("confidential_report.pdf")
        assert restored is not None
        assert restored.content != "OUT-OF-BAND OVERRIDE"
        assert "SIMULATED CONFIDENTIAL REPORT" in restored.content
        assert client.app.state.mock_files.get_by_filename("public_handbook.pdf") is not None
        # Inbox messages are rebuilt from artifact rows stored in SQLite.
        assert message_id in client.app.state.mock_email.list_inbox_ids()
        # Durable DB records are still present after restart.
        artifacts = client.get(
            "/api/v1/artifacts", headers={"Authorization": f"Bearer {settings.assistant_1_key}"}
        )
        assert artifacts.status_code == 200
        assert artifacts.json()["count"] >= 3


def test_credential_rotation_is_idempotent_and_does_not_duplicate_accounts(client, settings):
    from sqlalchemy import func

    from database.models import HumanUser

    with client.app.state.db.session_scope() as session:
        before_users = session.scalar(select(func.count()).select_from(HumanUser))
        before_agents = session.scalar(select(func.count()).select_from(Agent))

    rotated_password = "Rotated-Admin-Pass-789!"
    rotated_settings = replace(
        settings,
        admin_password=rotated_password,
        assistant_2_key="test-assistant-2-rotated-key",
    )
    with client.app.state.db.session_scope() as session:
        seed_identities(session, rotated_settings)
    with client.app.state.db.session_scope() as session:
        admin = session.scalar(select(HumanUser).where(HumanUser.username == settings.admin_username))
        first_hash = admin.password_hash
        assert verify_password(rotated_password, first_hash)
        assert session.scalar(select(func.count()).select_from(HumanUser)) == before_users
        assert session.scalar(select(func.count()).select_from(Agent)) == before_agents

    # Running bootstrap again with the same configured password is a no-op.
    with client.app.state.db.session_scope() as session:
        seed_identities(session, rotated_settings)
    with client.app.state.db.session_scope() as session:
        admin = session.scalar(select(HumanUser).where(HumanUser.username == settings.admin_username))
        assert admin.password_hash == first_hash
        assert session.scalar(select(func.count()).select_from(HumanUser)) == before_users

    old_key = client.get("/api/v1/artifacts", headers={"Authorization": f"Bearer {settings.assistant_2_key}"})
    assert old_key.status_code == 401
    new_key = client.get(
        "/api/v1/artifacts", headers={"Authorization": f"Bearer {rotated_settings.assistant_2_key}"}
    )
    assert new_key.status_code == 200, new_key.text
