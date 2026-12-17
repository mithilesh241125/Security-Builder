"""Server-managed task context: issuance, ownership, and taint preservation."""
from __future__ import annotations

import re

from database.models import Agent, TaskArtifactAccess, TaskContext
from tests.helpers import database_session


def _post_tool(client, api, agent: str, tool: str, parameters: dict, *, task_id: str | None = None):
    headers = dict(api.auth(agent))
    if task_id is not None:
        headers["X-Task-Context"] = task_id
    return client.post(
        "/api/v1/tool-requests",
        json={"tool_name": tool, "parameters": parameters, "input_artifact_ids": []},
        headers=headers,
    )


def test_task_context_is_server_issued_and_owned_by_the_calling_agent(client, api):
    artifact = api.external_email(agent="assistant_2")
    response = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert re.fullmatch(r"tsk_[0-9a-f]{32}", payload["task_id"])
    assert response.headers["X-Task-Context"] == payload["task_id"]

    with database_session(client) as session:
        task = session.get(TaskContext, payload["task_id"])
        assert task is not None
        assert task.owner_agent_id == "assistant_2"
        assert task.status == "active"
        access = session.query(TaskArtifactAccess).filter_by(task_id=task.id).all()
        # The read output artifact is recorded against the task by the server.
        assert access
        assert any(row.operation.startswith("tool_output:") for row in access)


def test_another_agent_cannot_attach_to_a_task_context(client, api):
    artifact = api.external_email(agent="assistant_2")
    created = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    ).json()

    hijacked = _post_tool(
        client,
        api,
        "assistant_3",
        "search_documents",
        {"query": "policy"},
        task_id=created["task_id"],
    )
    assert hijacked.status_code == 400
    assert "does not belong" in hijacked.text


def test_malformed_task_context_is_rejected(client, api):
    for candidate in ("not-a-task", "tsk_1234", "tsk_" + "g" * 32):
        response = _post_tool(
            client,
            api,
            "assistant_2",
            "search_documents",
            {"query": "policy"},
            task_id=candidate,
        )
        assert response.status_code == 400, (candidate, response.text)


def test_task_context_preserves_taint_when_agent_omits_inputs(client, api):
    artifact = api.external_email(agent="assistant_2")
    read = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    )
    task_id = read.json()["task_id"]

    # The agent sends no input_artifact_ids at all and asks for a destructive
    # action. The gateway still unions the tainted artifact returned earlier in
    # the same task, so the request cannot be laundered by omission.
    blocked = _post_tool(
        client,
        api,
        "assistant_2",
        "delete_file",
        {"filename": "public_handbook.pdf"},
        task_id=task_id,
    )
    assert blocked.status_code == 201, blocked.text
    body = blocked.json()
    assert body["status"] == "blocked"
    reasons = {reason["code"] for reason in body["reasons"]} | set(body["risk_flags"])
    assert "task_context_tainted" in reasons or "task_has_untrusted" in reasons
    assert body["task_id"] == task_id
    assert client.app.state.mock_files.get_by_filename("public_handbook.pdf") is not None


def test_unknown_task_context_is_rejected(client, api):
    response = _post_tool(
        client,
        api,
        "assistant_2",
        "search_documents",
        {"query": "policy"},
        task_id="tsk_" + "0" * 32,
    )
    assert response.status_code == 400
    assert "Unknown task" in response.text


def test_task_access_log_is_append_only(client, api):
    artifact = api.external_email(agent="assistant_2")
    task_id = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    ).json()["task_id"]

    with database_session(client) as session:
        row = session.query(TaskArtifactAccess).filter_by(task_id=task_id).first()
        assert row is not None
        row.operation = "tampered"
        try:
            session.commit()
        except Exception as exc:  # SQLite trigger raises IntegrityError
            assert "append-only" in str(exc)
            session.rollback()
        else:  # pragma: no cover - the trigger must prevent this
            raise AssertionError("task artifact access rows must be append-only")


def test_state_history_is_hmac_protected_and_records_transitions(client, api):
    blocked = api.tool("assistant_1", "shell_exec", {"command": "whoami"}).json()
    api.login("reviewer")
    detail = client.get(f"/api/v1/dashboard/requests/{blocked['id']}").json()
    history = detail["state_history"]
    assert [row["to_status"] for row in history] == ["evaluating", "blocked"]
    assert all(row["integrity_ok"] for row in history)
    assert history[0]["from_status"] == "created"


def test_state_history_tampering_is_detected(client, api):
    blocked = api.tool("assistant_1", "shell_exec", {"command": "whoami"}).json()
    api.login("reviewer")

    from sqlalchemy import text

    from database.db import Database

    db = client.app.state.db
    with db.engine.begin() as connection:
        connection.execute(text("DROP TRIGGER IF EXISTS tool_request_state_transitions_no_update"))
    try:
        with database_session(client) as session:
            row = session.execute(
                text(
                    "UPDATE tool_request_state_transitions SET to_status = 'executed' "
                    "WHERE tool_request_id = :request_id AND to_status = 'blocked'"
                ),
                {"request_id": blocked["id"]},
            )
            assert row.rowcount == 1
            session.commit()
    finally:
        with db.engine.begin() as connection:
            Database._install_triggers(connection)

    detail = client.get(f"/api/v1/dashboard/requests/{blocked['id']}").json()
    tampered = [row for row in detail["state_history"] if row["to_status"] == "executed"]
    assert tampered and tampered[0]["integrity_ok"] is False


def test_agent_identity_cannot_be_relabelled_by_task_context(client, api):
    # Task ownership is bound to the authenticated agent id, not to anything
    # the caller can put in the body or headers.
    artifact = api.external_email(agent="assistant_2")
    created = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    ).json()
    with database_session(client) as session:
        owner = session.get(Agent, "assistant_2")
        assert owner is not None
    assert created["agent_id"] == "assistant_2"
