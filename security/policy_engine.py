"""Central policy decision point (PDP).

The engine is intentionally small and deterministic. It reads decisions from
config/policies.json, then adds contextual escalation rules based on agent
permissions and clearance, artifact provenance/sensitivity and destination.

Rules can only make a decision stricter: ALLOW < REQUIRE_APPROVAL < BLOCK.
Unknown tools and invalid configuration fail closed.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from security.origin_tagger import (
    GREEN,
    SENSITIVITY_RANK,
    SENSITIVITY_LEVELS,
)

DECISION_RANK = {"ALLOW": 0, "REQUIRE_APPROVAL": 1, "BLOCK": 2}


class PolicyConfigurationError(RuntimeError):
    """Raised when policies.json is missing, malformed or unsafe."""


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


class PolicyReason(BaseModel):
    code: str
    message: str


class PolicyResult(BaseModel):
    decision: Decision
    reasons: list[PolicyReason] = Field(default_factory=list)
    risk_flags: list[str] = Field(default_factory=list)


class ToolPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Decision
    permission: str = Field(min_length=3, max_length=80)
    minimum_clearance: str = "public"
    high_impact: bool = False
    description: str = Field(default="", max_length=300)

    @model_validator(mode="after")
    def _validate_clearance_and_high_impact(self) -> "ToolPolicy":
        if self.minimum_clearance not in SENSITIVITY_RANK:
            raise ValueError(f"Unknown minimum_clearance: {self.minimum_clearance}")
        if self.high_impact and self.decision == Decision.ALLOW:
            raise ValueError("A high-impact tool cannot have a base decision of ALLOW")
        return self


class ContextPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    internal_email_domains: list[str] = Field(min_length=1)
    sensitive_levels: list[str] = Field(default_factory=lambda: ["confidential", "restricted"])
    tainted_input_blocked_tools: list[str] = Field(default_factory=list)
    read_tools: list[str] = Field(default_factory=list)
    approval_required_tools: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_levels(self) -> "ContextPolicy":
        for level in self.sensitive_levels:
            if level not in SENSITIVITY_LEVELS:
                raise ValueError(f"Unknown sensitive level: {level}")
        self.internal_email_domains = [domain.lower().lstrip("@") for domain in self.internal_email_domains]
        return self


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)
    default_decision: Decision = Decision.BLOCK
    tools: dict[str, ToolPolicy]
    context: ContextPolicy

    @model_validator(mode="after")
    def _validate_tool_references(self) -> "PolicyDocument":
        if self.default_decision != Decision.BLOCK:
            raise ValueError("default_decision must remain BLOCK (deny by default)")
        known = set(self.tools)
        referenced = (
            set(self.context.tainted_input_blocked_tools)
            | set(self.context.read_tools)
            | set(self.context.approval_required_tools)
        )
        unknown = referenced - known
        if unknown:
            raise ValueError(f"Context policy references unknown tools: {sorted(unknown)}")
        return self


@dataclass(frozen=True)
class ActorFact:
    id: str
    is_active: bool
    clearance: str
    permissions: frozenset[str]


@dataclass(frozen=True)
class ArtifactFact:
    id: str
    classification: str
    contains_untrusted: bool
    sensitivity: str
    confirmed_malicious: bool = False
    contains_confirmed_malicious: bool = False


@dataclass(frozen=True)
class DLPFindingFact:
    rule_id: str
    field: str
    severity: str
    decision: str
    description: str = ""


@dataclass(frozen=True)
class EvaluationContext:
    agent: ActorFact
    tool_name: str
    destination_type: str
    destination: str | None = None
    artifacts: tuple[ArtifactFact, ...] = field(default_factory=tuple)
    unverified_inputs: bool = False
    # Gateway-managed execution context. Agents cannot set these facts.
    task_id: str | None = None
    task_artifact_ids: tuple[str, ...] = field(default_factory=tuple)
    declared_input_ids: tuple[str, ...] = field(default_factory=tuple)
    gateway_provenance_ids: tuple[str, ...] = field(default_factory=tuple)
    task_has_untrusted: bool = False
    task_artifact_missing: bool = False
    # Content-level DLP facts.
    dlp_decision: str = "ALLOW"
    dlp_findings: tuple[DLPFindingFact, ...] = field(default_factory=tuple)


class PolicyEngine:
    def __init__(self, config: PolicyDocument):
        self.config = config

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyEngine":
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
            config = PolicyDocument.model_validate(raw)
        except Exception as exc:  # configuration errors must stop startup
            raise PolicyConfigurationError(f"Invalid policy configuration: {exc}") from exc
        return cls(config)

    def snapshot(self) -> dict[str, Any]:
        return self.config.model_dump(mode="json")

    def evaluate(self, ctx: EvaluationContext) -> PolicyResult:
        """Return ALLOW, REQUIRE_APPROVAL or BLOCK with human-readable reasons."""
        agent = ctx.agent
        tool = self.config.tools.get(ctx.tool_name)
        reasons: list[PolicyReason] = []
        flags: set[str] = set()

        def add_reason(code: str, message: str) -> None:
            if not any(existing.code == code for existing in reasons):
                reasons.append(PolicyReason(code=code, message=message))

        def result(decision: Decision) -> PolicyResult:
            return PolicyResult(decision=decision, reasons=reasons, risk_flags=sorted(flags))

        # 1. Unknown tools are always denied.
        if tool is None:
            add_reason("unknown_tool", "The requested tool is not registered in the policy allowlist.")
            return result(Decision.BLOCK)

        # 2. RBAC: an authenticated agent still needs explicit permission.
        if not agent.is_active:
            add_reason("agent_inactive", "The requesting agent is disabled.")
            return result(Decision.BLOCK)
        if tool.permission not in agent.permissions:
            add_reason("missing_permission", f"The agent lacks the required permission '{tool.permission}'.")
            return result(Decision.BLOCK)

        # 3. ABAC: agent clearance must cover the tool's minimum clearance.
        agent_clearance = SENSITIVITY_RANK.get(agent.clearance, -1)
        if agent_clearance < SENSITIVITY_RANK[tool.minimum_clearance]:
            add_reason(
                "insufficient_tool_clearance",
                f"This tool requires '{tool.minimum_clearance}' clearance; the agent has '{agent.clearance}'.",
            )
            return result(Decision.BLOCK)

        decision = tool.decision
        if decision == Decision.ALLOW:
            add_reason("base_policy_allows_tool", "The base tool policy allows this low-impact operation.")
        elif decision == Decision.REQUIRE_APPROVAL:
            add_reason("base_policy_requires_approval", "The base tool policy requires human approval.")
        else:
            add_reason("base_policy_blocks_tool", "The base tool policy blocks this operation.")

        def escalate(new_decision: Decision, code: str, message: str) -> None:
            nonlocal decision
            add_reason(code, message)
            if DECISION_RANK[new_decision.value] > DECISION_RANK[decision.value]:
                decision = new_decision

        # 4. Artifact facts: untrusted provenance, sensitivity and malicious verdicts.
        untrusted_inputs = ctx.unverified_inputs
        if ctx.unverified_inputs:
            flags.add("unverified_provenance")
            escalate(
                Decision.REQUIRE_APPROVAL,
                "unverified_provenance_requires_review",
                "The action references no provenance records, so its inputs cannot be verified.",
            )

        clearance_exceeded = False
        for artifact in ctx.artifacts:
            if artifact.contains_confirmed_malicious or artifact.confirmed_malicious:
                escalate(
                    Decision.BLOCK,
                    "confirmed_malicious_content",
                    "The action references content confirmed as malicious by a trusted source.",
                )
            if artifact.contains_untrusted or artifact.classification != GREEN:
                untrusted_inputs = True
                flags.add("untrusted_provenance")
            if artifact.classification == "UNKNOWN":
                untrusted_inputs = True
                flags.add("unknown_provenance")
            artifact_sensitivity = SENSITIVITY_RANK.get(artifact.sensitivity, len(SENSITIVITY_RANK))
            if agent_clearance < artifact_sensitivity:
                clearance_exceeded = True
            if artifact.sensitivity in self.config.context.sensitive_levels:
                flags.add("sensitive_data")

        if clearance_exceeded:
            escalate(
                Decision.BLOCK,
                "insufficient_data_clearance",
                "The agent's clearance is lower than the sensitivity of referenced data.",
            )

        # 4b. Gateway-managed task context. These facts come from the server's
        # artifact-access ledger, not from the agent's declared input list.
        if ctx.task_artifact_missing:
            flags.add("unverified_provenance")
            escalate(
                Decision.REQUIRE_APPROVAL,
                "task_context_provenance_unknown",
                "An artifact previously returned in this task can no longer be resolved; provenance is UNKNOWN.",
            )
        if ctx.task_has_untrusted:
            untrusted_inputs = True
            flags.add("task_context_tainted")
            add_reason(
                "task_context_tainted",
                "This task previously retrieved untrusted content; the influence is preserved even when the agent omits it.",
            )

        # 4c. Content-level DLP findings. The scanner reports rule ids and
        # fields only, never the matched secret.
        if ctx.dlp_findings:
            finding_summary = ", ".join(
                sorted({f"{finding.rule_id}@{finding.field}" for finding in ctx.dlp_findings})
            )
            flags.update(f"dlp_{finding.rule_id}" for finding in ctx.dlp_findings)
            if ctx.dlp_decision == "BLOCK":
                escalate(
                    Decision.BLOCK,
                    "dlp_blocked",
                    f"Content inspection blocked this request ({finding_summary}).",
                )
            elif ctx.dlp_decision == "REQUIRE_APPROVAL":
                escalate(
                    Decision.REQUIRE_APPROVAL,
                    "dlp_requires_review",
                    f"Content inspection requires human review ({finding_summary}).",
                )

        # 5. Untrusted content must never lower a decision and may escalate it.
        #    Read-only tools may hand untrusted content back to the requesting
        #    agent (it stays labelled RED/UNKNOWN and tainted), because reading
        #    is how the agent analyzes external material. Any tool with side
        #    effects is escalated, and tainted-input-blocked tools are denied.
        if untrusted_inputs:
            if ctx.tool_name in self.config.context.tainted_input_blocked_tools:
                escalate(
                    Decision.BLOCK,
                    "tainted_input_blocked",
                    "This high-impact tool cannot be triggered by untrusted or unverified content.",
                )
            if ctx.tool_name in self.config.context.read_tools:
                add_reason(
                    "untrusted_input_read_only",
                    "The input is untrusted; the read-only result stays flagged and tainted.",
                )
            else:
                escalate(
                    Decision.REQUIRE_APPROVAL,
                    "untrusted_input_requires_review",
                    "The action is influenced by untrusted content and needs human review.",
                )

        # 6. Tool-specific contextual checks.
        if ctx.tool_name == "send_email":
            if ctx.destination_type == "external":
                flags.add("external_recipient")
                escalate(
                    Decision.REQUIRE_APPROVAL,
                    "external_recipient_requires_review",
                    "The email recipient is outside the approved internal domains.",
                )
            elif ctx.destination_type == "internal":
                flags.add("internal_recipient")
            else:
                escalate(Decision.BLOCK, "invalid_destination", "The email destination could not be verified.")
            if "sensitive_data" in flags:
                escalate(
                    Decision.REQUIRE_APPROVAL,
                    "sensitive_data_disclosure_requires_review",
                    "Sensitive data would leave the gateway's control and needs human review.",
                )

        if ctx.tool_name in self.config.context.approval_required_tools:
            escalate(
                Decision.REQUIRE_APPROVAL,
                "human_approval_required_for_tool",
                "This tool belongs to the approval-required tool set.",
            )

        # 7. Read tools may return data only to the requesting authenticated agent.
        if ctx.tool_name in self.config.context.read_tools and ctx.destination_type != "agent":
            escalate(
                Decision.BLOCK,
                "read_tool_external_destination",
                "A read operation cannot be redirected to an external destination.",
            )

        return result(decision)
