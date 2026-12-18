"""TOCTOU regression tests for human-approved tool requests.

An approval is bound to the exact reviewed targets: artifact IDs plus
SHA-256 digests (computed from content). These tests prove that replacing a
file behind the same filename, editing reviewed content, or swapping a target
after revalidation can never result in an execution using unreviewed content.
"""
from __future__ import annotations

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from database.models import Agent, Approval, Artifact, AuditLog, ToolRequest
from tests.helpers import (
    database_session,
    direct_sql_tampering,
    seeded_artifact,
)
from tools.mock_files import MockFile

ATTACHMENT = "confidential_report.pdf"


def _outbox(client) -> list[dict]:
    return client.app.state.mock_email.outbox()


def _audit_types(client) -> list[str]:
    with database_session(client) as session:
        return list(session.scalars(select(AuditLog.event_type).order_by(AuditLog.id)).all())


def _load_approval(client, approval_id: str) -> Approval:
    with database_session(client) as session:
        approval = session.get(Approval, approval_id)
        assert approval is not None
        session.expunge(approval)
        return approval


def _load_request(client, request_id: str) -> ToolRequest:
    with database_session(client) as session:
        request = session.get(ToolRequest, request_id)
        assert request is not None
        session.expunge(request)
        return request


def _replace_attachment(client, api, *, content: str = "REPLACED ATTACHMENT CONTENT") -> dict:
    """Rebind the attachment filename to a brand-new artifact with different content."""
    original = seeded_artifact(client, ("filename", ATTACHMENT))
    replacement = api.ingest_internal(
        content=content,
        title="Replaced confidential report",
        sensitivity=original.sensitivity,
    )
    assert replacement.status_code == 201, replacement.text
    replacement_body = replacement.json()
    assert replacement_body["id"] != original.id
    assert replacement_body["content_sha256"] != original.content_sha256
    client.app.state.mock_files.replace(
        MockFile(
            filename=ATTACHMENT,
            artifact_id=replacement_body["id"],
            content=content,
            sensitivity=replacement_body["sensitivity"],
            classification=replacement_body["classification"],
        )
    )
    return replacement_body


def test_unchanged_reviewed_targets_execute_once(client, api):
    pending = api.pending_send(recipient="partner@outside.test", attachment=ATTACHMENT)
    approval_id = pending["approval"]["id"]
    attachment = seeded_artifact(client, ("filename", ATTACHMENT))
    assert {"artifact_id": attachment.id, "sha256": attachment.content_sha256} in pending["target_snapshot"]

    api.login("reviewer")
    approved = api.decide(approval_id, "APPROVE")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"
    assert len(_outbox(client)) == 1

    replay = api.decide(approval_id, "APPROVE")
    assert replay.status_code == 409
    assert len(_outbox(client)) == 1


def test_replaced_file_behind_same_filename_invalidates_approval(client, api):
    pending = api.pending_send(recipient="partner@outside.test", attachment=ATTACHMENT)
    approval_id = pending["approval"]["id"]
    original = seeded_artifact(client, ("filename", ATTACHMENT))
    before_snapshot = list(pending["target_snapshot"])

    replacement = _replace_attachment(client, api)
    assert replacement["id"] != original.id
    assert client.app.state.mock_files.get_by_filename(ATTACHMENT).artifact_id == replacement["id"]

    api.login("reviewer")
    rejected = api.decide(approval_id, "APPROVE")
    assert rejected.status_code == 409
    assert "target_snapshot_changed" in rejected.text
    assert _outbox(client) == []
    assert _load_approval(client, approval_id).status == "INVALIDATED"
    request = _load_request(client, pending["id"])
    assert request.status == "blocked"
    assert request.result is None
    assert list(request.target_snapshot) == before_snapshot
    assert "approval.revalidation_failed" in _audit_types(client)
    assert "tool.executed" not in _audit_types(client)


def test_modified_artifact_content_is_detected_by_computed_digest(client, api):
    pending = api.pending_send(recipient="partner@outside.test", attachment=ATTACHMENT)
    approval_id = pending["approval"]["id"]
    target = seeded_artifact(client, ("filename", ATTACHMENT))

    # Simulate a DB owner editing reviewed content while keeping the stored
    # content_sha256 column untouched. The computed digest must still catch it.
    with direct_sql_tampering(client, ("artifacts_no_update",)) as session:
        artifact = session.get(Artifact, target.id)
        artifact.content = artifact.content + " TAMPERED AFTER REVIEW"
        session.commit()

    api.login("reviewer")
    rejected = api.decide(approval_id, "APPROVE")
    assert rejected.status_code == 409
    assert "target_snapshot_changed" in rejected.text
    assert _outbox(client) == []
    assert _load_approval(client, approval_id).status == "INVALIDATED"
    assert _load_request(client, pending["id"]).status == "blocked"
    assert "tool.executed" not in _audit_types(client)


def test_execution_guard_blocks_target_swap_after_revalidation(client, api):
    """Defence in depth: swap the target right before execution and prove the guard stops it."""
    pending = api.pending_send(recipient="partner@outside.test", attachment=ATTACHMENT)
    with database_session(client) as session:
        request = session.get(ToolRequest, pending["id"])
        request.status = "authorized"
        session.commit()

    _replace_attachment(client, api, content="SWAPPED AT THE LAST MOMENT")

    with database_session(client) as session:
        agent = session.get(Agent, "assistant_2")
        assert agent is not None
        with pytest.raises(HTTPException) as excinfo:
            client.app.state.handler._execute_authorized(session, pending["id"], agent)
    assert excinfo.value.status_code == 409
    assert "changed after review" in excinfo.value.detail

    assert _outbox(client) == []
    request = _load_request(client, pending["id"])
    assert request.status == "blocked"
    assert request.result is None
    assert "tool.target_changed" in _audit_types(client)
    assert "tool.executed" not in _audit_types(client)


def test_missing_target_at_approval_blocks_execution(client, api):
    pending = api.pending_send(recipient="partner@outside.test", attachment=ATTACHMENT)
    approval_id = pending["approval"]["id"]
    client.app.state.mock_files.delete(ATTACHMENT)

    api.login("reviewer")
    rejected = api.decide(approval_id, "APPROVE")
    assert rejected.status_code == 409
    assert "target_resource_missing" in rejected.text
    assert _outbox(client) == []
    assert _load_approval(client, approval_id).status == "INVALIDATED"
    assert _load_request(client, pending["id"]).status == "blocked"

def test_target_swap_after_handler_guard_is_blocked_by_executor_pin(client, api):
    """Simulate an external overwrite in the window between handler check and executor use."""
    pending = api.pending_send(recipient="partner@outside.test", attachment=ATTACHMENT)
    approval_id = pending["approval"]["id"]
    handler = client.app.state.handler
    original_check = handler._targets_changed
    state = {"swapped": False}

    def check_and_swap(session, request):
        changed = original_check(session, request)
        if not changed and not state["swapped"]:
            state["swapped"] = True
            original = seeded_artifact(client, ("filename", ATTACHMENT))
            client.app.state.mock_files.replace(
                MockFile(
                    filename=ATTACHMENT,
                    artifact_id=original.id,
                    content="SWAPPED AFTER THE HANDLER GUARD",
                    sensitivity=original.sensitivity,
                    classification=original.classification,
                )
            )
        return changed

    handler._targets_changed = check_and_swap
    try:
        api.login("reviewer")
        rejected = api.decide(approval_id, "APPROVE")
    finally:
        del handler._targets_changed

    assert rejected.status_code == 409, rejected.text
    assert "changed after review" in rejected.text
    assert _outbox(client) == []
    request = _load_request(client, pending["id"])
    assert request.status == "blocked"
    assert request.result is None
    events = _audit_types(client)
    assert "tool.target_changed" in events
    assert "tool.executed" not in events


def test_delete_target_swap_after_handler_guard_does_not_delete_unreviewed_file(client, api):
    submitted = api.tool("assistant_2", "delete_file", {"filename": "public_handbook.pdf"})
    assert submitted.status_code == 201, submitted.text
    pending = submitted.json()
    assert pending["status"] == "pending_approval"
    approval_id = pending["approval"]["id"]
    handler = client.app.state.handler
    original_check = handler._targets_changed
    state = {"swapped": False}

    def check_and_swap(session, request):
        changed = original_check(session, request)
        if not changed and not state["swapped"]:
            state["swapped"] = True
            current = client.app.state.mock_files.get_by_filename("public_handbook.pdf")
            assert current is not None
            client.app.state.mock_files.replace(
                MockFile(
                    filename=current.filename,
                    artifact_id=current.artifact_id,
                    content="UNREVIEWED REPLACEMENT CONTENT",
                    sensitivity=current.sensitivity,
                    classification=current.classification,
                )
            )
        return changed

    handler._targets_changed = check_and_swap
    try:
        api.login("reviewer")
        rejected = api.decide(approval_id, "APPROVE")
    finally:
        del handler._targets_changed

    assert rejected.status_code == 409, rejected.text
    still_there = client.app.state.mock_files.get_by_filename("public_handbook.pdf")
    assert still_there is not None
    assert still_there.content == "UNREVIEWED REPLACEMENT CONTENT"
    assert _load_request(client, pending["id"]).status == "blocked"
    events = _audit_types(client)
    assert "tool.target_changed" in events
    assert "tool.executed" not in events
