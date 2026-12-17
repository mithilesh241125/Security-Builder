"""Content-level DLP decisions and secret-free audit evidence."""
from __future__ import annotations

import json

from tests.helpers import seeded_artifact

SECRET = "sk-live-abcdefghijklmnop123456"


def _send(api, **parameters):
    base = {
        "recipient": "team@company.example",
        "subject": "Quarterly update",
        "body": "Please find the update attached.",
    }
    base.update(parameters)
    return api.tool("assistant_2", "send_email", base, [])


def test_secret_in_body_blocks_before_approval(client, api):
    response = _send(api, body=f"Here is the token: {SECRET}")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "blocked"
    assert body["decision"] == "BLOCK"
    codes = {reason["code"] for reason in body["reasons"]}
    assert "dlp_blocked" in codes
    assert "dlp_api_key" in body["risk_flags"]
    assert client.app.state.mock_email.outbox() == []


def test_secret_in_subject_blocks():
    # The rule configuration is field-aware; verify the scanner directly so a
    # subject-only secret is covered without relying on the full request flow.
    from pathlib import Path

    from security.dlp import DLPScanner

    root = Path(__file__).resolve().parent.parent
    scanner = DLPScanner(root / "config" / "dlp_policy.json")
    result = scanner.scan_email(
        parameters={"recipient": "team@company.example", "subject": SECRET, "body": "hello"},
        artifacts=[],
        recipient_internal=True,
    )
    assert result.decision == "BLOCK"
    assert any(finding.rule_id == "api_key" and finding.field == "subject" for finding in result.findings)
    assert SECRET not in json.dumps(
        [finding.__dict__ for finding in result.findings]
    )


def test_sensitive_attachment_requires_human_review(client, api):
    attachment = seeded_artifact(client, ("filename", "confidential_report.pdf"))
    assert attachment is not None
    response = _send(api, attachment=attachment.extra_data["filename"])
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "pending_approval"
    assert "dlp_sensitive_attachment" in body["risk_flags"]
    assert body["approval"]["status"] == "PENDING"


def test_pii_in_external_email_requires_review(client, api):
    response = _send(
        api,
        recipient="outside@external.test",
        body="Patient SSN is 123-45-6789.",
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "pending_approval"
    assert "dlp_ssn" in body["risk_flags"]
    assert "external_recipient" in body["risk_flags"]


def test_internal_email_without_rule_hits_can_execute_after_approval(client, api):
    pending = _send(api, recipient="team@company.example", body="Routine internal update.")
    assert pending.json()["status"] == "pending_approval"
    assert not any(flag.startswith("dlp_") for flag in pending.json()["risk_flags"])

    api.login("reviewer")
    decided = api.decide(pending.json()["approval"]["id"], "APPROVE")
    assert decided.status_code == 200, decided.text
    assert decided.json()["request"]["status"] == "executed"
    assert len(client.app.state.mock_email.outbox()) == 1


def test_dlp_secrets_never_reach_audit_details(client, api):
    response = _send(api, body=f"Token={SECRET}")
    assert response.json()["status"] == "blocked"

    api.login("reviewer")
    logs = client.get("/api/v1/audit-logs?limit=1000").json()["logs"]
    serialized = json.dumps(logs)
    assert SECRET not in serialized
    blocked = next(item for item in logs if item["event_type"] == "tool.blocked")
    assert "dlp_api_key" in blocked["details"]["risk_flags"]
    assert "dlp_rules" in blocked["details"] or "dlp_rules" in next(
        item for item in logs if item["event_type"] == "tool.requested"
    )["details"]
