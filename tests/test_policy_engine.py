"""Unit tests for the pure policy decision engine."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from security.policy_engine import (
    ActorFact,
    ArtifactFact,
    Decision,
    EvaluationContext,
    PolicyConfigurationError,
    PolicyEngine,
)

ROOT = Path(__file__).resolve().parent.parent
ALL_PERMISSIONS = frozenset(
    {
        "tools:read_email",
        "tools:search_documents",
        "tools:send_email",
        "tools:delete_file",
        "tools:update_customer_record",
        "tools:run_code",
    }
)


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine.from_file(ROOT / "config" / "policies.json")


def actor(clearance="restricted", permissions=ALL_PERMISSIONS, active=True) -> ActorFact:
    return ActorFact(id="test_agent", is_active=active, clearance=clearance, permissions=frozenset(permissions))


def green(sensitivity="internal") -> ArtifactFact:
    return ArtifactFact(id="art_green", classification="GREEN", contains_untrusted=False, sensitivity=sensitivity)


def red(sensitivity="internal") -> ArtifactFact:
    return ArtifactFact(id="art_red", classification="RED", contains_untrusted=True, sensitivity=sensitivity)


def codes(result) -> set[str]:
    return {reason.code for reason in result.reasons}


def test_unknown_tools_are_denied_by_default(engine):
    result = engine.evaluate(EvaluationContext(agent=actor(), tool_name="shell_exec", destination_type="unknown"))
    assert result.decision == Decision.BLOCK
    assert codes(result) == {"unknown_tool"}


def test_shipped_policy_loads_and_snapshot_is_json_serialisable(engine):
    snapshot = engine.snapshot()
    assert snapshot["default_decision"] == "BLOCK"
    assert set(snapshot["tools"]) == {
        "read_email", "search_documents", "send_email", "delete_file", "update_customer_record", "run_code"
    }
    json.dumps(snapshot)
    assert snapshot["tools"]["run_code"]["decision"] == "BLOCK"
    for name, tool in snapshot["tools"].items():
        if tool["high_impact"]:
            assert tool["decision"] != "ALLOW", name


def test_inactive_agent_and_missing_permission_are_blocked(engine):
    inactive = engine.evaluate(EvaluationContext(agent=actor(active=False), tool_name="search_documents", destination_type="agent"))
    assert inactive.decision == Decision.BLOCK
    assert "agent_inactive" in codes(inactive)

    no_permission = engine.evaluate(
        EvaluationContext(agent=actor(permissions={"tools:search_documents"}), tool_name="send_email", destination_type="external")
    )
    assert no_permission.decision == Decision.BLOCK
    assert codes(no_permission) == {"missing_permission"}


def test_tool_minimum_clearance_is_enforced(engine):
    low = engine.evaluate(EvaluationContext(agent=actor(clearance="public"), tool_name="send_email", destination_type="internal"))
    assert low.decision == Decision.BLOCK
    assert "insufficient_tool_clearance" in codes(low)


def test_low_impact_read_and_search_are_allowed(engine):
    for tool in ("read_email", "search_documents"):
        result = engine.evaluate(EvaluationContext(agent=actor(clearance="public"), tool_name=tool, destination_type="agent"))
        assert result.decision == Decision.ALLOW
        assert codes(result) == {"base_policy_allows_tool"}


def test_data_clearance_is_checked_for_reads(engine):
    result = engine.evaluate(
        EvaluationContext(
            agent=actor(clearance="internal"),
            tool_name="read_email",
            destination_type="agent",
            artifacts=(green("restricted"),),
        )
    )
    assert result.decision == Decision.BLOCK
    assert "insufficient_data_clearance" in codes(result)


def test_reading_untrusted_content_stays_allowed_but_flagged(engine):
    # Reading is how an agent analyzes external material. The result stays RED/tainted,
    # so downstream actions escalate, but analysis itself does not need approval.
    for tool in ("read_email", "search_documents"):
        result = engine.evaluate(
            EvaluationContext(agent=actor(), tool_name=tool, destination_type="agent", artifacts=(red(),))
        )
        assert result.decision == Decision.ALLOW
        assert "untrusted_provenance" in result.risk_flags
        assert "untrusted_input_read_only" in codes(result)
        assert "untrusted_input_requires_review" not in codes(result)

    unknown = ArtifactFact(id="art_unknown", classification="UNKNOWN", contains_untrusted=True, sensitivity="public")
    unknown_read = engine.evaluate(
        EvaluationContext(agent=actor(), tool_name="read_email", destination_type="agent", artifacts=(unknown,))
    )
    assert unknown_read.decision == Decision.ALLOW
    assert {"untrusted_provenance", "unknown_provenance"} <= set(unknown_read.risk_flags)


def test_read_tool_cannot_be_redirected_to_external_destination(engine):
    result = engine.evaluate(EvaluationContext(agent=actor(), tool_name="search_documents", destination_type="external"))
    assert result.decision == Decision.BLOCK
    assert "read_tool_external_destination" in codes(result)


def test_clean_send_email_still_requires_approval(engine):
    result = engine.evaluate(
        EvaluationContext(
            agent=actor(clearance="internal"),
            tool_name="send_email",
            destination_type="internal",
            artifacts=(green(),),
        )
    )
    assert result.decision == Decision.REQUIRE_APPROVAL
    assert "human_approval_required_for_tool" in codes(result)
    assert "internal_recipient" in result.risk_flags
    assert "untrusted_input_requires_review" not in codes(result)


def test_external_send_with_untrusted_and_sensitive_data_is_flagged_for_review(engine):
    result = engine.evaluate(
        EvaluationContext(
            agent=actor(clearance="restricted"),
            tool_name="send_email",
            destination_type="external",
            artifacts=(red("internal"), green("restricted")),
        )
    )
    assert result.decision == Decision.REQUIRE_APPROVAL
    assert {"external_recipient_requires_review", "untrusted_input_requires_review", "sensitive_data_disclosure_requires_review"} <= codes(result)
    assert {"external_recipient", "untrusted_provenance", "sensitive_data"} <= set(result.risk_flags)


def test_send_email_with_unknown_destination_fails_closed(engine):
    result = engine.evaluate(EvaluationContext(agent=actor(), tool_name="send_email", destination_type="unknown"))
    assert result.decision == Decision.BLOCK
    assert "invalid_destination" in codes(result)


def test_unverified_inputs_escalate_send_and_update_to_approval(engine):
    for tool in ("send_email", "update_customer_record"):
        result = engine.evaluate(
            EvaluationContext(
                agent=actor(),
                tool_name=tool,
                destination_type="external" if tool == "send_email" else "internal_system",
                unverified_inputs=True,
            )
        )
        assert result.decision == Decision.REQUIRE_APPROVAL
        assert "unverified_provenance" in result.risk_flags
        assert "unverified_provenance_requires_review" in codes(result)


def test_tainted_delete_file_is_blocked_while_clean_delete_needs_approval(engine):
    tainted = engine.evaluate(
        EvaluationContext(
            agent=actor(),
            tool_name="delete_file",
            destination_type="internal_system",
            artifacts=(green("restricted"), red("internal")),
        )
    )
    assert tainted.decision == Decision.BLOCK
    assert "tainted_input_blocked" in codes(tainted)

    clean = engine.evaluate(
        EvaluationContext(
            agent=actor(),
            tool_name="delete_file",
            destination_type="internal_system",
            artifacts=(green("restricted"),),
        )
    )
    assert clean.decision == Decision.REQUIRE_APPROVAL
    assert "tainted_input_blocked" not in codes(clean)


def test_run_code_is_blocked_even_with_every_permission(engine):
    result = engine.evaluate(EvaluationContext(agent=actor(), tool_name="run_code", destination_type="unknown"))
    assert result.decision == Decision.BLOCK
    assert "base_policy_blocks_tool" in codes(result)


def test_confirmed_malicious_content_is_blocked_for_any_tool(engine):
    malicious = ArtifactFact(
        id="art_bad", classification="GREEN", contains_untrusted=False, sensitivity="public",
        confirmed_malicious=False, contains_confirmed_malicious=True,
    )
    result = engine.evaluate(
        EvaluationContext(agent=actor(), tool_name="read_email", destination_type="agent", artifacts=(malicious,))
    )
    assert result.decision == Decision.BLOCK
    assert "confirmed_malicious_content" in codes(result)


def test_unknown_classification_is_treated_as_untrusted(engine):
    unknown = ArtifactFact(id="art_unknown", classification="UNKNOWN", contains_untrusted=True, sensitivity="public")
    result = engine.evaluate(
        EvaluationContext(agent=actor(), tool_name="send_email", destination_type="external", artifacts=(unknown,))
    )
    assert result.decision == Decision.REQUIRE_APPROVAL
    assert {"unknown_provenance", "untrusted_provenance"} <= set(result.risk_flags)


def test_context_escalation_never_downgrades_a_block(engine):
    # send_email is blocked by an unknown destination. Untrusted content and approval rules cannot lower it.
    result = engine.evaluate(
        EvaluationContext(agent=actor(), tool_name="send_email", destination_type="unknown", artifacts=(red(),))
    )
    assert result.decision == Decision.BLOCK


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.__setitem__("default_decision", "ALLOW"),
        lambda c: c["tools"]["send_email"].__setitem__("decision", "ALLOW"),
        lambda c: c["tools"]["read_email"].__setitem__("decision", "MAYBE"),
        lambda c: c["context"]["tainted_input_blocked_tools"].append("not_a_tool"),
        lambda c: c["tools"]["read_email"].__setitem__("minimum_clearance", "top-secret"),
        lambda c: c.__setitem__("unexpected", True),
    ],
)
def test_invalid_policy_configuration_fails_to_load(tmp_path, mutate):
    config = json.loads((ROOT / "config" / "policies.json").read_text(encoding="utf-8"))
    mutate(config)
    path = tmp_path / "bad-policy.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(PolicyConfigurationError):
        PolicyEngine.from_file(path)


def test_missing_policy_file_fails_to_load(tmp_path):
    with pytest.raises(PolicyConfigurationError):
        PolicyEngine.from_file(tmp_path / "missing.json")
