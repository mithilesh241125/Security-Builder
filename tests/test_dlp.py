"""Content-level DLP decisions and secret-free audit evidence."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from security.dlp import DLPConfigurationError, DLPScanner
from tests.helpers import seeded_artifact

SECRET = "sk-live-abcdefghijklmnop123456"
POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "dlp_policy.json"
VALID_CARD = "4111 1111 1111 1111"


def _scanner(tmp_path, mutate=None) -> DLPScanner:
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    if mutate is not None:
        mutate(policy)
    path = tmp_path / "dlp_policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    return DLPScanner(path)


def _scan(scanner: DLPScanner, body: str, *, subject: str = "Update", internal: bool = False, known: bool = True):
    return scanner.scan_email(
        parameters={
            "recipient": "team@company.example" if internal else "outside@external.test",
            "subject": subject,
            "body": body,
        },
        artifacts=[],
        recipient_internal=internal,
        destination_known=known,
    )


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
    scanner = DLPScanner(POLICY_PATH)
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


def test_normal_email_without_sensitive_content_is_allowed(client, api):
    scanner = DLPScanner(POLICY_PATH)
    result = _scan(scanner, "Please find the routine status update for this week.", internal=True)
    assert result.decision == "ALLOW"
    assert result.findings == ()

    response = _send(api, recipient="team@company.example", body="Routine internal update.")
    assert response.json()["decision"] == "REQUIRE_APPROVAL"
    assert not any(flag.startswith("dlp_") for flag in response.json()["risk_flags"])


def test_confidential_content_to_external_recipient_requires_review(tmp_path):
    scanner = _scanner(tmp_path)
    result = _scan(scanner, "CONFIDENTIAL: acquisition budget is 7.5 million.", internal=False)
    assert result.decision == "REQUIRE_APPROVAL"
    rule_ids = {finding.rule_id for finding in result.findings}
    assert "confidential_marker" in rule_ids
    assert "dlp_requires_review" not in result.risk_flags  # scanner reports per-rule flags
    assert "dlp_confidential_marker" in result.risk_flags


def test_external_only_rules_do_not_fire_for_internal_recipients(tmp_path):
    scanner = _scanner(tmp_path)
    body = "CONFIDENTIAL internal only. SSN 123-45-6789. Contact jane.doe@example.com. Card 4111 1111 1111 1111."
    result = _scan(scanner, body, internal=True)
    rule_ids = {finding.rule_id for finding in result.findings}
    # The luhn card rule is not external_only, but SSN/email/confidential markers are.
    assert rule_ids == {"credit_card"}
    assert result.decision == "BLOCK"


def test_unknown_destination_is_blocked(tmp_path):
    scanner = _scanner(tmp_path)
    result = _scan(scanner, "Hello there.", internal=False, known=False)
    assert result.decision == "BLOCK"
    assert any(finding.rule_id == "unknown_destination" for finding in result.findings)


def test_multiple_sensitive_patterns_combine_to_worst_decision(tmp_path):
    scanner = _scanner(tmp_path)
    body = (
        "SSN 123-45-6789 and token sk-live-abcdefghijklmnop123456 and card 4111 1111 1111 1111."
    )
    result = _scan(scanner, body, internal=False)
    assert result.decision == "BLOCK"
    rule_ids = {finding.rule_id for finding in result.findings}
    assert {"ssn", "api_key", "credit_card"} <= rule_ids
    serialized = json.dumps([finding.__dict__ for finding in result.findings])
    assert "123-45-6789" not in serialized
    assert SECRET not in serialized
    assert "4111 1111 1111 1111" not in serialized


def test_luhn_rule_is_configurable_and_ignores_invalid_numbers(tmp_path):
    scanner = _scanner(tmp_path)
    assert _scan(scanner, "Order number 4111 1111 1111 1112.", internal=True).decision == "ALLOW"
    assert _scan(scanner, f"Card {VALID_CARD}.", internal=True).decision == "BLOCK"

    def make_review(policy):
        for rule in policy["rules"]:
            if rule["id"] == "credit_card":
                rule["decision"] = "REQUIRE_APPROVAL"

    review_scanner = _scanner(tmp_path, make_review)
    result = _scan(review_scanner, f"Card {VALID_CARD}.", internal=True)
    assert result.decision == "REQUIRE_APPROVAL"
    assert any(f.rule_id == "credit_card" and f.decision == "REQUIRE_APPROVAL" for f in result.findings)

    def remove_card_rule(policy):
        policy["rules"] = [rule for rule in policy["rules"] if rule["id"] != "credit_card"]

    without_card = _scanner(tmp_path, remove_card_rule)
    assert _scan(without_card, f"Card {VALID_CARD}.", internal=True).decision == "ALLOW"


def test_false_positive_allowlist_suppresses_only_allowlisted_values(tmp_path):
    def allow_test_keys(policy):
        for rule in policy["rules"]:
            if rule["id"] == "api_key":
                rule["allowlist_patterns"] = [r"\bsk-test-[A-Za-z0-9]+\b"]

    scanner = _scanner(tmp_path, allow_test_keys)
    benign = _scan(scanner, "Use sk-test-1234567890abcdef for the sandbox.", internal=True)
    assert benign.decision == "ALLOW", benign.findings

    mixed = _scan(
        scanner,
        "Sandbox key sk-test-1234567890abcdef but production key sk-live-abcdefghijklmnop123456.",
        internal=True,
    )
    assert mixed.decision == "BLOCK"
    assert any(finding.rule_id == "api_key" for finding in mixed.findings)
    assert SECRET not in json.dumps([finding.__dict__ for finding in mixed.findings])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda policy: policy["rules"][0].update({"fields": ["not_a_field"]}),
        lambda policy: policy["rules"][0].update({"allowlist_patterns": ["("]}),
        lambda policy: policy["rules"][0].update({"allowlist_patterns": "not-a-list"}),
        lambda policy: policy["rules"][0].update({"kind": "magic"}),
        lambda policy: policy["rules"].append(dict(policy["rules"][0])),
    ],
    ids=["unknown-field", "bad-allowlist-regex", "allowlist-not-list", "unsupported-kind", "duplicate-id"],
)
def test_invalid_dlp_configuration_fails_closed(tmp_path, mutate):
    with pytest.raises(DLPConfigurationError):
        _scanner(tmp_path, mutate)
