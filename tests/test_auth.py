"""Authentication, credential storage and identity-boundary tests."""
from __future__ import annotations

from sqlalchemy import select

from database.models import Agent, HumanSession, HumanUser
from gatekeeper.agent_auth import hash_token
from tests.helpers import database_session


def test_agent_endpoints_require_valid_bearer_credentials(client, api):
    # No credential, malformed scheme, and a wrong key are all rejected.
    assert client.get("/api/v1/artifacts").status_code == 401
    assert client.get("/api/v1/artifacts", headers={"Authorization": "Bearer not-a-real-key"}).status_code == 401
    assert client.get("/api/v1/artifacts", headers={"Authorization": "Basic abcdef"}).status_code in {401, 403}

    # A valid human dashboard cookie is NOT an agent credential.
    api.login("reviewer")
    assert client.get("/api/v1/artifacts").status_code == 401

    # Clear the human cookie before proving an agent Bearer key is NOT a dashboard session.
    client.cookies.clear()
    assert client.get("/api/v1/dashboard/overview", headers=api.auth("assistant_1")).status_code == 401
    assert client.get("/api/v1/auth/me", headers=api.auth("assistant_1")).status_code == 401


def test_credentials_and_sessions_are_stored_hashed(client, api, settings):
    response = api.login("reviewer")
    set_cookie = response.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=strict" in set_cookie.lower().replace("samesite=strict", "SameSite=strict")
    raw_session = response.cookies.get("bouncer_session")
    assert raw_session and len(raw_session) >= 40

    with database_session(client) as session:
        agents = session.scalars(select(Agent)).all()
        assert len(agents) == 4
        raw_keys = {
            "assistant_1": settings.assistant_1_key,
            "assistant_2": settings.assistant_2_key,
            "assistant_3": settings.assistant_3_key,
            "internal_adapter": settings.internal_adapter_key,
        }
        for agent in agents:
            assert agent.api_key_hash != raw_keys[agent.id]
            assert agent.api_key_hash == hash_token(raw_keys[agent.id])
            assert len(agent.api_key_hash) == 64

        users = session.scalars(select(HumanUser)).all()
        assert {user.role for user in users} == {"admin", "reviewer", "viewer"}
        for user in users:
            assert user.password_hash.startswith("pbkdf2_sha256$")
            assert "Test-Pass" not in user.password_hash

        stored_session = session.get(HumanSession, hash_token(raw_session))
        assert stored_session is not None
        assert stored_session.token_hash != raw_session
        assert stored_session.csrf_token == api.csrf
    session.close()


def test_agent_identity_comes_from_credential_not_request_claims(client, api):
    # Body fields that try to claim another identity are rejected outright.
    spoofed = api.tool("assistant_1", "search_documents", {"query": "policy"}, extra={"agent_id": "assistant_2"})
    assert spoofed.status_code == 422
    assert "agent_id" in spoofed.text

    # A spoofed header is ignored; identity still comes from the Bearer key.
    response = client.post(
        "/api/v1/tool-requests",
        json={"tool_name": "send_email", "parameters": {"recipient": "x@example.test", "subject": "Hi", "body": "Body"}, "input_artifact_ids": []},
        headers={**api.auth("assistant_1"), "X-Agent-Id": "assistant_2", "X-Actor": "assistant_2"},
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["agent_id"] == "assistant_1"
    assert payload["decision"] == "BLOCK"
    assert {reason["code"] for reason in payload["reasons"]} == {"missing_permission"}

    # A normal allowed action is also attributed to assistant_1, never a supplied header.
    allowed = client.post(
        "/api/v1/tool-requests",
        json={"tool_name": "search_documents", "parameters": {"query": "remote work"}, "input_artifact_ids": []},
        headers={**api.auth("assistant_1"), "X-Agent-Id": "assistant_2"},
    )
    assert allowed.status_code == 201
    assert allowed.json()["agent_id"] == "assistant_1"
    assert allowed.json()["decision"] == "ALLOW"


def test_ingestion_routes_are_separated_by_adapter_permission(client, api):
    # AI assistants cannot call the trusted internal ingestion route.
    forbidden_internal = api.ingest_internal(agent="assistant_1", source_type="internal_knowledge")
    assert forbidden_internal.status_code == 403
    assert "ingest:internal" in forbidden_internal.text

    # Even spoofing the adapter's identity in a header does not help.
    response = client.post(
        "/api/v1/ingest/internal",
        json={"source_type": "internal_knowledge", "content": "fake green", "title": "Fake"},
        headers={**api.auth("assistant_1"), "X-Agent-Id": "internal_adapter"},
    )
    assert response.status_code == 403

    # The internal adapter is itself not allowed to submit "external" content.
    forbidden_external = api.ingest_external(agent="internal_adapter")
    assert forbidden_external.status_code == 403
    assert "ingest:external" in forbidden_external.text


def test_human_login_session_csrf_logout(client, api):
    wrong = client.post("/api/v1/auth/login", json={"username": "reviewer", "password": "wrong-password"})
    assert wrong.status_code == 401
    assert "Invalid username or password" in wrong.text

    response = api.login("reviewer")
    cookie_header = response.headers.get("set-cookie", "")
    assert "httponly" in cookie_header.lower()
    assert "samesite=strict" in cookie_header.lower()

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["role"] == "reviewer"
    assert me.json()["csrf_token"] == api.csrf

    # Logout is a state-changing request and therefore needs the CSRF token.
    assert client.post("/api/v1/auth/logout").status_code == 403
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/api/v1/auth/logout", headers=api.csrf_headers()).status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_disabled_agent_is_rejected_and_admin_can_manage_agents(client, api):
    # Reviewer and viewer cannot change agent state, even with a valid CSRF token.
    api.login("reviewer")
    reviewer_attempt = client.patch("/api/v1/agents/assistant_3/status", json={"is_active": False}, headers=api.csrf_headers())
    assert reviewer_attempt.status_code == 403
    api.login("viewer")
    viewer_attempt = client.patch("/api/v1/agents/assistant_3/status", json={"is_active": False}, headers=api.csrf_headers())
    assert viewer_attempt.status_code == 403

    api.login("admin")
    # Missing CSRF token is rejected for the admin as well.
    no_csrf = client.patch("/api/v1/agents/assistant_3/status", json={"is_active": False})
    assert no_csrf.status_code == 403

    disabled = client.patch("/api/v1/agents/assistant_3/status", json={"is_active": False}, headers=api.csrf_headers())
    assert disabled.status_code == 200
    assert disabled.json()["is_active"] is False

    # The agent's key is still valid cryptographically, but the identity is disabled.
    assert client.get("/api/v1/artifacts", headers=api.auth("assistant_3")).status_code == 403

    enabled = client.patch("/api/v1/agents/assistant_3/status", json={"is_active": True}, headers=api.csrf_headers())
    assert enabled.status_code == 200
    assert client.get("/api/v1/artifacts", headers=api.auth("assistant_3")).status_code == 200


def test_viewer_is_read_only_but_can_read_dashboard(client, api):
    api.login("viewer")
    for path in [
        "/api/v1/dashboard/overview",
        "/api/v1/dashboard/agents",
        "/api/v1/dashboard/requests",
        "/api/v1/approvals",
        "/api/v1/dashboard/artifacts",
        "/api/v1/dashboard/policies",
        "/api/v1/audit-logs",
    ]:
        assert client.get(path).status_code == 200, path
    assert client.patch("/api/v1/agents/assistant_1/status", json={"is_active": False}, headers=api.csrf_headers()).status_code == 403
