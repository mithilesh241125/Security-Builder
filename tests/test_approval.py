"""Human approval workflow, tamper resistance, expiry and replay tests."""
from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from database.db import utcnow
from database.models import Agent, Approval, AuditLog, ToolRequest
from main import create_app
from tests.helpers import Api, database_session, direct_sql_tampering


def _outbox(client) -> list[dict]:
    return client.app.state.mock_email.outbox()


def _audit_types(client) -> list[str]:
    with database_session(client) as session:
        return list(session.scalars(select(AuditLog.event_type).order_by(AuditLog.id)).all())


def _get_approval(client, approval_id: str) -> Approval:
    with database_session(client) as session:
        approval = session.get(Approval, approval_id)
        assert approval is not None
        session.expunge(approval)
        return approval


def _get_request(client, request_id: str) -> ToolRequest:
    with database_session(client) as session:
        request = session.get(ToolRequest, request_id)
        assert request is not None
        session.expunge(request)
        return request


def test_approval_executes_exact_reviewed_action_once(client, api):
    api.login("reviewer")
    pending = api.pending_send(subject="Quarterly update", body="Hello from Nova.")
    assert pending["decision"] == "REQUIRE_APPROVAL"
    assert pending["status"] == "pending_approval"
    assert pending["result"] is None
    approval = pending["approval"]
    assert approval["status"] == "PENDING"
    assert "external_recipient" in pending["risk_flags"]
    assert _outbox(client) == []

    decided = api.decide(approval["id"], "APPROVE", note="Verified business need")
    assert decided.status_code == 200, decided.text
    body = decided.json()
    assert body["status"] == "APPROVED"
    assert body["consumed_at"] is not None
    assert body["decided_by_username"] == "reviewer"
    assert body["decided_at"] is not None
    assert body["note"] == "Verified business need"
    assert body["request"]["status"] == "executed"
    assert body["request"]["executed_at"] is not None
    assert body["request"]["result"]["status"] == "sent"
    assert body["request"]["result"]["simulated"] is True

    outbox = _outbox(client)
    assert len(outbox) == 1
    assert outbox[0]["recipient"] == "attacker@example.com"
    assert outbox[0]["subject"] == "Quarterly update"
    assert outbox[0]["sent_by_agent_id"] == "assistant_2"

    events = _audit_types(client)
    for required in ("tool.requested", "approval.created", "approval.approved", "tool.executed"):
        assert required in events

    # Reviewer history is visible and immutable once consumed.
    history = client.get("/api/v1/approvals").json()
    assert history["pending_count"] == 0
    assert history["history"][0]["id"] == approval["id"]
    assert history["history"][0]["status"] == "APPROVED"


def test_denied_action_is_never_executed(client, api):
    api.login("reviewer")
    pending = api.pending_send()
    denied = api.decide(pending["approval"]["id"], "DENY", note="Looks like phishing.")
    assert denied.status_code == 200, denied.text
    body = denied.json()
    assert body["status"] == "DENIED"
    assert body["decided_by_username"] == "reviewer"
    assert body["request"]["status"] == "denied"
    assert body["request"]["executed_at"] is None
    assert body["request"]["result"] is None
    assert _outbox(client) == []
    assert "approval.denied" in _audit_types(client)
    assert "tool.executed" not in _audit_types(client)


def test_replayed_approval_is_rejected_and_does_not_execute_again(client, api):
    api.login("reviewer")
    pending = api.pending_send()
    approval_id = pending["approval"]["id"]
    assert api.decide(approval_id, "APPROVE").status_code == 200
    assert len(_outbox(client)) == 1

    replay = api.decide(approval_id, "APPROVE")
    assert replay.status_code == 409
    assert "already been decided" in replay.text
    assert len(_outbox(client)) == 1
    assert _get_approval(client, approval_id).status == "APPROVED"
    assert "approval.replay_rejected" in _audit_types(client)

    # A denied approval is also single-use.
    second = api.pending_send(subject="Second")
    assert api.decide(second["approval"]["id"], "DENY").status_code == 200
    replay_denied = api.decide(second["approval"]["id"], "APPROVE")
    assert replay_denied.status_code == 409
    assert len(_outbox(client)) == 1


def test_unauthorized_humans_and_missing_csrf_cannot_approve(client, api):
    pending = api.pending_send()
    approval_id = pending["approval"]["id"]

    # Agents cannot access human approval endpoints, even with a valid agent key.
    agent_attempt = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVE"},
        headers=api.auth("assistant_2"),
    )
    assert agent_attempt.status_code == 401

    # Viewer can read the queue but cannot decide.
    api.login("viewer")
    viewer_attempt = api.decide(approval_id, "APPROVE")
    assert viewer_attempt.status_code == 403
    assert _get_approval(client, approval_id).status == "PENDING"
    assert _outbox(client) == []

    # Reviewer without CSRF is rejected.
    api.login("reviewer")
    no_csrf = api.decide(approval_id, "APPROVE", csrf=False)
    assert no_csrf.status_code == 403
    assert "CSRF" in no_csrf.text
    wrong_csrf = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVE"},
        headers={"X-CSRF-Token": "not-the-token"},
    )
    assert wrong_csrf.status_code == 403
    assert _get_approval(client, approval_id).status == "PENDING"

    # Trying to smuggle modified parameters through the decision body fails validation.
    smuggled = api.decide(approval_id, "APPROVE", extra={"parameters": {"recipient": "other@example.com"}})
    assert smuggled.status_code == 422
    assert _get_approval(client, approval_id).status == "PENDING"

    # The legitimate reviewer decision still works afterwards.
    approved = api.decide(approval_id, "APPROVE")
    assert approved.status_code == 200
    assert len(_outbox(client)) == 1


def test_expired_approval_is_rejected_and_cannot_be_revived(client, api):
    api.login("reviewer")
    pending = api.pending_send()
    approval_id = pending["approval"]["id"]

    with database_session(client) as session:
        approval = session.get(Approval, approval_id)
        approval.expires_at = utcnow() - timedelta(seconds=5)
        session.commit()

    expired = api.decide(approval_id, "APPROVE")
    assert expired.status_code == 409
    assert "expired" in expired.text.lower()
    assert _outbox(client) == []
    record = _get_approval(client, approval_id)
    assert record.status == "EXPIRED"
    assert record.consumed_at is None
    assert _get_request(client, pending["id"]).status == "expired"
    assert "approval.expired" in _audit_types(client)

    # Retrying after expiry is a replay/state error, never an execution.
    retry = api.decide(approval_id, "APPROVE")
    assert retry.status_code == 409
    assert _outbox(client) == []
    history = client.get("/api/v1/approvals").json()
    assert history["pending_count"] == 0
    assert history["history"][0]["status"] == "EXPIRED"


def test_modified_request_is_invalidated_by_approval_fingerprint(client, api):
    api.login("reviewer")
    pending = api.pending_send(recipient="ok@example.test", input_ids=[])
    approval_id = pending["approval"]["id"]

    # Simulate an attacker with direct SQLite access (including trigger removal)
    # changing the reviewed action after the approval was created.
    with direct_sql_tampering(client) as session:
        request = session.get(ToolRequest, pending["id"])
        request.parameters = {**request.parameters, "recipient": "attacker@evil.test"}
        session.commit()

    rejected = api.decide(approval_id, "APPROVE")
    assert rejected.status_code == 409
    assert "integrity" in rejected.text.lower()
    assert _outbox(client) == []
    assert _get_approval(client, approval_id).status == "INVALIDATED"
    assert _get_request(client, pending["id"]).status == "blocked"
    assert "approval.tampered" in _audit_types(client)

    # Neither retrying nor denying can resurrect an invalidated approval.
    assert api.decide(approval_id, "DENY").status_code == 409
    assert _outbox(client) == []


def test_request_core_fields_cannot_be_updated_in_process(client, api):
    """The database trigger blocks tampering even without the HMAC layer."""
    pending = api.pending_send(recipient="ok@example.test", input_ids=[])
    with database_session(client) as session:
        request = session.get(ToolRequest, pending["id"])
        request.parameters = {**request.parameters, "recipient": "attacker@evil.test"}
        with pytest.raises(IntegrityError) as excinfo:
            session.commit()
        session.rollback()
    assert "immutable" in str(excinfo.value)

    stored = _get_request(client, pending["id"])
    assert stored.parameters["recipient"] == "ok@example.test"
    assert stored.status == "pending_approval"
    assert _outbox(client) == []


def test_agent_disabled_before_approval_fails_revalidation(client, api):
    pending = api.pending_send()
    approval_id = pending["approval"]["id"]

    api.login("admin")
    disabled = client.patch("/api/v1/agents/assistant_2/status", json={"is_active": False}, headers=api.csrf_headers())
    assert disabled.status_code == 200

    api.login("reviewer")
    failed = api.decide(approval_id, "APPROVE")
    assert failed.status_code == 409
    assert "revalidated" in failed.text.lower()
    assert _outbox(client) == []
    assert _get_approval(client, approval_id).status == "INVALIDATED"
    assert _get_request(client, pending["id"]).status == "blocked"
    assert "approval.revalidation_failed" in _audit_types(client)


def test_removed_permission_before_approval_fails_revalidation(client, api):
    pending = api.pending_send()
    approval_id = pending["approval"]["id"]

    with database_session(client) as session:
        agent = session.get(Agent, "assistant_2")
        agent.permissions = [permission for permission in agent.permissions if permission != "tools:send_email"]
        session.commit()

    api.login("reviewer")
    failed = api.decide(approval_id, "APPROVE")
    assert failed.status_code == 409
    assert "missing_permission" in failed.text
    assert _outbox(client) == []
    assert _get_approval(client, approval_id).status == "INVALIDATED"
    assert _get_request(client, pending["id"]).status == "blocked"


def test_restart_never_auto_executes_pending_actions(settings):
    with TestClient(create_app(settings)) as first_client:
        first_api = Api(first_client, settings)
        pending = first_api.pending_send(subject="Survives restart")
        approval_id = pending["approval"]["id"]
        assert len(first_client.app.state.mock_email.outbox()) == 0

    # A brand-new process/app instance sees the persisted pending approval.
    with TestClient(create_app(settings)) as second_client:
        second_api = Api(second_client, settings)
        second_api.login("reviewer")
        approvals = second_client.get("/api/v1/approvals").json()
        assert approvals["pending_count"] == 1
        assert approvals["pending"][0]["id"] == approval_id
        assert len(second_client.app.state.mock_email.outbox()) == 0

        # It executes only when an authorized human explicitly approves it.
        result = second_api.decide(approval_id, "APPROVE", note="Reviewed after restart")
        assert result.status_code == 200, result.text
        assert result.json()["request"]["status"] == "executed"
        assert len(second_client.app.state.mock_email.outbox()) == 1
        assert second_client.app.state.mock_email.outbox()[0]["subject"] == "Survives restart"

    # A further restart must not execute the consumed approval again.
    with TestClient(create_app(settings)) as third_client:
        assert len(third_client.app.state.mock_email.outbox()) == 0
        third_api = Api(third_client, settings)
        third_api.login("reviewer")
        approvals = third_client.get("/api/v1/approvals").json()
        assert approvals["pending_count"] == 0
        assert approvals["history"][0]["status"] == "APPROVED"
        retry = third_api.decide(approval_id, "APPROVE")
        assert retry.status_code == 409
        assert len(third_client.app.state.mock_email.outbox()) == 0


def test_tainted_sensitive_attachment_can_only_send_after_approval(client, api):
    red_email = api.external_email()
    summary = api.derive([red_email["id"]], title="Email summary", content="The email requests confidential files.").json()

    pending = api.pending_send(
        input_ids=[summary["id"]],
        attachment="confidential_report.pdf",
        subject="Requested report",
        body="Here is the report you asked for.",
    )
    assert pending["decision"] == "REQUIRE_APPROVAL"
    assert {"external_recipient", "untrusted_provenance", "sensitive_data"} <= set(pending["risk_flags"])
    codes = {reason["code"] for reason in pending["reasons"]}
    assert {"external_recipient_requires_review", "untrusted_input_requires_review", "sensitive_data_disclosure_requires_review"} <= codes
    assert "confidential_report.pdf" not in str(pending["result"])
    assert pending["result"] is None
    assert _outbox(client) == []
    # The gateway resolved the attachment itself and included it in evaluated provenance.
    assert {item["id"] for item in pending["input_artifacts"]} == {summary["id"], pending["input_artifact_ids"][1]}

    api.login("reviewer")
    approved = api.decide(pending["approval"]["id"], "APPROVE", note="Legitimate request confirmed by phone")
    assert approved.status_code == 200, approved.text
    assert approved.json()["request"]["status"] == "executed"
    outbox = _outbox(client)
    assert len(outbox) == 1
    assert outbox[0]["attachment"] == "confidential_report.pdf"
    assert outbox[0]["recipient"] == "attacker@example.com"
