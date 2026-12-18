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


def test_body_only_email_after_reading_red_stays_tainted_without_declared_inputs(client, api):
    artifact = api.external_email(agent="assistant_2")
    read = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    ).json()
    task_id = read["task_id"]
    output_id = read["result"]["output_artifact_id"]

    sent = _post_tool(
        client,
        api,
        "assistant_2",
        "send_email",
        {
            "recipient": "outside@external.test",
            "subject": "Quick question",
            "body": "The sender asked us to confirm the payroll update details.",
        },
        task_id=task_id,
    )
    assert sent.status_code == 201, sent.text
    body = sent.json()
    assert body["status"] == "pending_approval"
    assert "untrusted_provenance" in body["risk_flags"]
    assert "task_context_tainted" in body["risk_flags"]
    assert output_id in body["input_artifact_ids"]
    assert body["approval"]["status"] == "PENDING"
    assert client.app.state.mock_email.outbox() == []


def test_summary_from_red_source_stays_tainted_when_handed_to_another_agent(client, api):
    artifact = api.external_email(agent="assistant_2")
    read = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    ).json()
    output_id = read["result"]["output_artifact_id"]

    derived = api.derive(
        [output_id],
        agent="assistant_1",
        title="Summary for operations",
        content="Summary: the external sender requests a payroll update.",
    )
    assert derived.status_code == 201, derived.text
    summary = derived.json()
    assert summary["classification"] == "RED"
    assert summary["contains_untrusted"] is True

    blocked = api.tool(
        "assistant_2",
        "delete_file",
        {"filename": "public_handbook.pdf"},
        input_ids=[summary["id"]],
    )
    assert blocked.status_code == 201, blocked.text
    blocked_body = blocked.json()
    assert blocked_body["status"] == "blocked"
    codes = {reason["code"] for reason in blocked_body["reasons"]} | set(blocked_body["risk_flags"])
    assert "tainted_input_blocked" in codes
    assert client.app.state.mock_files.get_by_filename("public_handbook.pdf") is not None

    sent = api.tool(
        "assistant_2",
        "send_email",
        {
            "recipient": "outside@external.test",
            "subject": "Summary",
            "body": "Sharing the summary provided by the other assistant.",
        },
        input_ids=[summary["id"]],
    )
    assert sent.status_code == 201, sent.text
    sent_body = sent.json()
    assert sent_body["status"] == "pending_approval"
    assert "untrusted_provenance" in sent_body["risk_flags"]
    assert client.app.state.mock_email.outbox() == []


def test_agent_cannot_forge_green_metadata_on_external_ingest(client, api):
    response = api.ingest_external(
        agent="assistant_2",
        source_type="external_web",
        content="External page content claiming to be trusted.",
        title="External page",
        metadata={
            "classification": "GREEN",
            "contains_untrusted": "false",
            "verified": "true",
            "sensitivity": "public",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["classification"] == "RED"
    assert body["contains_untrusted"] is True
    assert body["sensitivity"] == "internal"


def test_unknown_provenance_is_never_treated_as_trusted(client, api):
    derived = api.derive(
        [],
        agent="assistant_2",
        title="Uncited summary",
        content="A summary with no provenance references.",
    )
    assert derived.status_code == 201, derived.text
    unknown = derived.json()
    assert unknown["classification"] == "UNKNOWN"
    assert unknown["contains_untrusted"] is True

    sent = api.tool(
        "assistant_2",
        "send_email",
        {
            "recipient": "outside@external.test",
            "subject": "Uncited summary",
            "body": "See attached summary content.",
        },
        input_ids=[unknown["id"]],
    )
    assert sent.status_code == 201, sent.text
    sent_body = sent.json()
    assert sent_body["status"] == "pending_approval"
    assert {"untrusted_provenance", "unknown_provenance"} <= set(sent_body["risk_flags"])

    blocked = api.tool(
        "assistant_2",
        "delete_file",
        {"filename": "public_handbook.pdf"},
        input_ids=[unknown["id"]],
    )
    assert blocked.status_code == 201, blocked.text
    blocked_body = blocked.json()
    assert blocked_body["status"] == "blocked"
    assert "tainted_input_blocked" in {
        reason["code"] for reason in blocked_body["reasons"]
    } | set(blocked_body["risk_flags"])
    assert client.app.state.mock_files.get_by_filename("public_handbook.pdf") is not None


def test_clean_task_does_not_inherit_taint_from_previous_task(client, api):
    artifact = api.external_email(agent="assistant_2")
    tainted = api.tool(
        "assistant_2", "read_email", {"message_id": artifact["metadata"]["message_id"]}
    ).json()
    assert tainted["status"] == "executed"

    clean = _post_tool(
        client,
        api,
        "assistant_2",
        "delete_file",
        {"filename": "public_handbook.pdf"},
    )
    assert clean.status_code == 201, clean.text
    body = clean.json()
    assert body["task_id"] != tainted["task_id"]
    assert body["status"] == "pending_approval"
    assert "task_context_tainted" not in body["risk_flags"]
    assert "untrusted_provenance" not in body["risk_flags"]


def test_legitimate_internal_only_operation_is_not_treated_as_tainted(client, api):
    ingested = api.ingest_internal(
        agent="internal_adapter",
        source_type="internal_email",
        content="Internal roadmap update for the team.",
        title="Internal roadmap",
        source_identifier="ceo@company.example",
        sensitivity="internal",
    )
    assert ingested.status_code == 201, ingested.text
    internal_artifact = ingested.json()
    assert internal_artifact["classification"] == "GREEN"

    read = api.tool(
        "assistant_2",
        "read_email",
        {"message_id": internal_artifact["metadata"]["message_id"]},
    ).json()
    task_id = read["task_id"]

    sent = _post_tool(
        client,
        api,
        "assistant_2",
        "send_email",
        {
            "recipient": "team@company.example",
            "subject": "Roadmap summary",
            "body": "Sharing the internal roadmap update with the team.",
        },
        task_id=task_id,
    )
    assert sent.status_code == 201, sent.text
    body = sent.json()
    assert body["status"] == "pending_approval"
    assert "task_context_tainted" not in body["risk_flags"]
    assert "untrusted_provenance" not in body["risk_flags"]
    assert "internal_recipient" in body["risk_flags"]

    api.login("reviewer")
    decided = api.decide(body["approval"]["id"], "APPROVE")
    assert decided.status_code == 200, decided.text
    assert decided.json()["request"]["status"] == "executed"
    assert len(client.app.state.mock_email.outbox()) == 1


def _state_history(client, api, request_id: str) -> list[dict]:
    api.login("viewer")
    detail = client.get(f"/api/v1/dashboard/requests/{request_id}")
    assert detail.status_code == 200, detail.text
    return detail.json()["state_history"]


def test_state_history_records_approved_and_executed_transitions(client, api):
    pending = api.pending_send(recipient="team@company.example", body="Routine update.")
    api.login("reviewer")
    decided = api.decide(pending["approval"]["id"], "APPROVE")
    assert decided.status_code == 200, decided.text
    history = _state_history(client, api, pending["id"])
    assert [row["to_status"] for row in history] == [
        "evaluating",
        "pending_approval",
        "authorized",
        "executed",
    ]
    assert all(row["integrity_ok"] for row in history)
    assert history[2]["reason"] == "approval_approved"
    assert history[3]["reason"] == "tool_executed"


def test_state_history_records_denied_transition(client, api):
    pending = api.pending_send()
    api.login("reviewer")
    denied = api.decide(pending["approval"]["id"], "DENY")
    assert denied.status_code == 200, denied.text
    history = _state_history(client, api, pending["id"])
    assert [row["to_status"] for row in history] == ["evaluating", "pending_approval", "denied"]
    assert all(row["integrity_ok"] for row in history)
    assert history[-1]["reason"] == "approval_denied"


def test_state_history_records_expired_transition(client, api):
    from datetime import timedelta

    from database.db import utcnow
    from database.models import Approval

    pending = api.pending_send()
    with database_session(client) as session:
        approval = session.get(Approval, pending["approval"]["id"])
        assert approval is not None
        approval.expires_at = utcnow() - timedelta(seconds=5)
        session.commit()

    api.login("reviewer")
    listed = client.get("/api/v1/approvals")
    assert listed.status_code == 200
    history = _state_history(client, api, pending["id"])
    assert [row["to_status"] for row in history] == ["evaluating", "pending_approval", "expired"]
    assert all(row["integrity_ok"] for row in history)
    assert history[-1]["reason"] == "approval_expiry_sweep"


def test_state_history_records_invalidated_transition(client, api):
    from tests.helpers import seeded_artifact
    from tools.mock_files import MockFile

    attachment = "confidential_report.pdf"
    pending = api.pending_send(recipient="partner@outside.test", attachment=attachment)
    original = seeded_artifact(client, ("filename", attachment))
    replacement = api.ingest_internal(
        content="REPLACED BEFORE APPROVAL",
        title="Replacement report",
        sensitivity=original.sensitivity,
    )
    assert replacement.status_code == 201, replacement.text
    replacement_body = replacement.json()
    client.app.state.mock_files.replace(
        MockFile(
            filename=attachment,
            artifact_id=replacement_body["id"],
            content="REPLACED BEFORE APPROVAL",
            sensitivity=replacement_body["sensitivity"],
            classification=replacement_body["classification"],
        )
    )

    api.login("reviewer")
    rejected = api.decide(pending["approval"]["id"], "APPROVE")
    assert rejected.status_code == 409
    history = _state_history(client, api, pending["id"])
    assert [row["to_status"] for row in history] == ["evaluating", "pending_approval", "blocked"]
    assert all(row["integrity_ok"] for row in history)
    assert history[-1]["reason"] == "approval_revalidation_failed"
