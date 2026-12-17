"""Content-level Data Loss Prevention (DLP) for outgoing email.

The scanner inspects subject, body, attachment metadata and (where safely
available) referenced artifact content. Detection rules live in
``config/dlp_policy.json`` so policy can be tuned without editing application
code. Findings never include the matched secret; only the rule id, field and
occurrence count are returned and logged.

This is deliberately conservative but not complete. It cannot detect
paraphrased secrets, secrets split across fields, steganography, or data that
leaves through a channel other than the gateway.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from database.models import Artifact
from security.origin_tagger import SENSITIVITY_RANK

DECISION_RANK = {"ALLOW": 0, "REQUIRE_APPROVAL": 1, "BLOCK": 2}


class DLPConfigurationError(RuntimeError):
    """Raised when the DLP policy is missing, malformed or unsafe."""


@dataclass(frozen=True)
class DLPRule:
    id: str
    description: str
    pattern: str
    flags: str
    severity: str
    decision: str
    fields: tuple[str, ...]
    external_only: bool = False


@dataclass(frozen=True)
class DLPFinding:
    rule_id: str
    description: str
    field: str
    severity: str
    decision: str
    count: int = 1


@dataclass(frozen=True)
class DLPResult:
    decision: str = "ALLOW"
    findings: tuple[DLPFinding, ...] = field(default_factory=tuple)
    risk_flags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def blocked(self) -> bool:
        return self.decision == "BLOCK"


def _worst(decisions: Iterable[str]) -> str:
    worst = "ALLOW"
    for decision in decisions:
        if DECISION_RANK.get(decision, DECISION_RANK["BLOCK"]) > DECISION_RANK[worst]:
            worst = decision
    return worst


def _luhn_valid(candidate: str) -> bool:
    digits = [int(char) for char in candidate if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


class DLPScanner:
    def __init__(self, policy_path: str | Path):
        self.policy_path = Path(policy_path)
        self.enabled = True
        self.max_scan_chars = 20_000
        self.rules: list[DLPRule] = []
        self.compiled: dict[str, re.Pattern[str]] = {}
        self.sensitive_levels = {"confidential", "restricted"}
        self.sensitive_attachment_decision = "REQUIRE_APPROVAL"
        self.unknown_destination_decision = "BLOCK"
        self._load()

    @classmethod
    def disabled(cls) -> "DLPScanner":
        instance = cls.__new__(cls)
        instance.policy_path = Path("<disabled>")
        instance.enabled = False
        instance.max_scan_chars = 0
        instance.rules = []
        instance.compiled = {}
        instance.sensitive_levels = set()
        instance.sensitive_attachment_decision = "ALLOW"
        instance.unknown_destination_decision = "ALLOW"
        return instance

    def _load(self) -> None:
        try:
            raw = json.loads(self.policy_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise DLPConfigurationError(f"Invalid DLP policy: {exc}") from exc
        if not isinstance(raw, dict):
            raise DLPConfigurationError("DLP policy must be a JSON object")
        self.enabled = bool(raw.get("enabled", True))
        try:
            self.max_scan_chars = int(raw.get("max_scan_chars", 20_000))
        except (TypeError, ValueError) as exc:
            raise DLPConfigurationError("max_scan_chars must be an integer") from exc
        if not 1_000 <= self.max_scan_chars <= 1_000_000:
            raise DLPConfigurationError("max_scan_chars is outside the safe range")
        self.sensitive_levels = set(raw.get("sensitive_sensitivity_levels", ["confidential", "restricted"]))
        for level in self.sensitive_levels:
            if level not in SENSITIVITY_RANK:
                raise DLPConfigurationError(f"Unknown sensitivity level in DLP policy: {level}")
        self.sensitive_attachment_decision = str(raw.get("sensitive_attachment_decision", "REQUIRE_APPROVAL"))
        self.unknown_destination_decision = str(raw.get("unknown_destination_decision", "BLOCK"))
        for decision in (self.sensitive_attachment_decision, self.unknown_destination_decision):
            if decision not in DECISION_RANK:
                raise DLPConfigurationError(f"Unknown DLP decision: {decision}")

        rules = raw.get("rules")
        if not isinstance(rules, list) or not rules:
            raise DLPConfigurationError("DLP policy must contain at least one rule")
        for item in rules:
            if not isinstance(item, dict):
                raise DLPConfigurationError("Each DLP rule must be an object")
            rule_id = str(item.get("id", "")).strip()
            pattern = str(item.get("pattern", ""))
            decision = str(item.get("decision", "REQUIRE_APPROVAL"))
            fields = tuple(item.get("fields", []))
            if not re.fullmatch(r"[a-z][a-z0-9_]{1,50}", rule_id):
                raise DLPConfigurationError(f"Invalid DLP rule id: {rule_id!r}")
            if not pattern:
                raise DLPConfigurationError(f"DLP rule {rule_id} has an empty pattern")
            if decision not in DECISION_RANK:
                raise DLPConfigurationError(f"DLP rule {rule_id} has an unknown decision")
            if not fields:
                raise DLPConfigurationError(f"DLP rule {rule_id} must target at least one field")
            try:
                compiled = re.compile(pattern, re.IGNORECASE if "i" in str(item.get("flags", "")) else 0)
            except re.error as exc:
                raise DLPConfigurationError(f"DLP rule {rule_id} has an invalid pattern: {exc}") from exc
            rule = DLPRule(
                id=rule_id,
                description=str(item.get("description", rule_id))[:200],
                pattern=pattern,
                flags=str(item.get("flags", "")),
                severity=str(item.get("severity", "medium"))[:20],
                decision=decision,
                fields=fields,
                external_only=bool(item.get("external_only", False)),
            )
            self.rules.append(rule)
            self.compiled[rule.id] = compiled

    def scan_email(
        self,
        *,
        parameters: dict[str, Any],
        artifacts: Iterable[Artifact],
        recipient_internal: bool,
        destination_known: bool = True,
    ) -> DLPResult:
        if not self.enabled:
            return DLPResult()

        findings: list[DLPFinding] = []
        fields: dict[str, str] = {
            "recipient": str(parameters.get("recipient", "")),
            "subject": str(parameters.get("subject", "")),
            "body": str(parameters.get("body", "")),
        }
        attachment_name = parameters.get("attachment")
        if attachment_name:
            fields["attachment_name"] = str(attachment_name)

        artifact_list = list(artifacts)
        for artifact in artifact_list:
            content = str(artifact.content or "")[: self.max_scan_chars]
            fields[f"artifact_content:{artifact.id}"] = content

        for rule in self.rules:
            if rule.external_only and recipient_internal:
                continue
            matched_fields: list[tuple[str, int]] = []
            for field_name, text in fields.items():
                if not any(
                    field_name == target
                    or (target == "artifact_content" and field_name.startswith("artifact_content:"))
                    for target in rule.fields
                ):
                    continue
                if not text:
                    continue
                count = len(self.compiled[rule.id].findall(text[: self.max_scan_chars]))
                if count:
                    matched_fields.append((field_name, count))
            for field_name, count in matched_fields:
                findings.append(
                    DLPFinding(
                        rule_id=rule.id,
                        description=rule.description,
                        field=field_name.split(":", 1)[0],
                        severity=rule.severity,
                        decision=rule.decision,
                        count=count,
                    )
                )

        # Credit-card numbers are validated with Luhn to avoid flagging dates
        # and order numbers. This runs only for configured body/subject fields.
        for field_name in ("subject", "body"):
            for candidate in _CARD_CANDIDATE.findall(fields.get(field_name, "")[: self.max_scan_chars]):
                if _luhn_valid(candidate):
                    findings.append(
                        DLPFinding(
                            rule_id="credit_card",
                            description="Payment card number",
                            field=field_name,
                            severity="high",
                            decision="BLOCK",
                            count=1,
                        )
                    )
                    break

        # Attachment/document sensitivity is metadata-driven and independent of
        # the regex rules. It applies even when the content is not scanned.
        for artifact in artifact_list:
            if artifact.sensitivity in self.sensitive_levels:
                findings.append(
                    DLPFinding(
                        rule_id="sensitive_attachment",
                        description="Sensitive attachment or referenced document",
                        field="attachment",
                        severity="high",
                        decision=self.sensitive_attachment_decision,
                        count=1,
                    )
                )
                break

        if not destination_known:
            findings.append(
                DLPFinding(
                    rule_id="unknown_destination",
                    description="Destination could not be classified",
                    field="recipient",
                    severity="high",
                    decision=self.unknown_destination_decision,
                    count=1,
                )
            )

        if not findings:
            return DLPResult()

        risk_flags = sorted({f"dlp_{finding.rule_id}" for finding in findings})
        return DLPResult(
            decision=_worst(finding.decision for finding in findings),
            findings=tuple(findings),
            risk_flags=tuple(risk_flags),
        )
