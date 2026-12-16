"""Artifact-level taint tracking and provenance propagation.

Every derived output inherits the worst provenance label, the maximum data
sensitivity and a malicious-content flag from its declared inputs. It also
stores one lineage edge per input, so multiple sources remain visible.

Limitation: the gateway can only inspect declared references plus targets it
can resolve itself (for example an email being read or a file attachment).
It cannot prove that every influence on an LLM-generated output was disclosed.
"""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from typing import Iterable

from sqlalchemy.orm import Session

from database.db import utcnow
from database.models import Artifact, ArtifactLineage
from security.origin_tagger import (
    CLASSIFICATION_RANK,
    GREEN,
    RED,
    SENSITIVITY_RANK,
    UNKNOWN,
    max_classification,
    max_sensitivity,
)


def new_artifact_id() -> str:
    return f"art_{uuid.uuid4().hex}"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TaintResult:
    classification: str
    contains_untrusted: bool
    sensitivity: str
    contains_confirmed_malicious: bool


class TaintTracker:
    def aggregate(self, inputs: Iterable[Artifact]) -> TaintResult:
        """Combine provenance facts from all inputs. No inputs means UNKNOWN."""
        items = list(inputs)
        if not items:
            return TaintResult(
                classification=UNKNOWN,
                contains_untrusted=True,
                sensitivity="public",
                contains_confirmed_malicious=False,
            )

        for artifact in items:
            if artifact.classification not in CLASSIFICATION_RANK:
                raise ValueError("Input artifact has an unknown provenance classification")
            if artifact.sensitivity not in SENSITIVITY_RANK:
                raise ValueError("Input artifact has an unknown sensitivity level")

        classification = max_classification([artifact.classification for artifact in items])
        untrusted = any(
            artifact.contains_untrusted or artifact.classification in {RED, UNKNOWN} for artifact in items
        )
        sensitivity = max_sensitivity([artifact.sensitivity for artifact in items])
        malicious = any(
            artifact.confirmed_malicious or artifact.contains_confirmed_malicious for artifact in items
        )
        # RED is the highest classification, so a RED-derived output cannot lose taint.
        if classification != GREEN:
            untrusted = True
        return TaintResult(
            classification=classification,
            contains_untrusted=untrusted,
            sensitivity=sensitivity,
            contains_confirmed_malicious=malicious,
        )

    def record_derived_artifact(
        self,
        session: Session,
        creator_agent_id: str,
        artifact_type: str,
        title: str,
        content: str,
        inputs: Iterable[Artifact],
        extra_data: dict | None = None,
    ) -> Artifact:
        """Persist a derived artifact and its lineage edges, derived from inputs."""
        unique_inputs: list[Artifact] = []
        seen: set[str] = set()
        for artifact in inputs:
            if artifact.id not in seen:
                seen.add(artifact.id)
                unique_inputs.append(artifact)

        taint = self.aggregate(unique_inputs)
        child = Artifact(
            id=new_artifact_id(),
            artifact_type=artifact_type,
            title=title[:250] or "Untitled artifact",
            content=content,
            content_sha256=sha256_text(content),
            classification=taint.classification,
            contains_untrusted=taint.contains_untrusted,
            confirmed_malicious=False,
            contains_confirmed_malicious=taint.contains_confirmed_malicious,
            sensitivity=taint.sensitivity,
            source_type="agent_generated",
            created_by_agent_id=creator_agent_id,
            provenance_source_id=None,
            created_at=utcnow(),
            extra_data=dict(extra_data or {}),
        )
        session.add(child)
        session.flush()
        for parent in unique_inputs:
            session.add(
                ArtifactLineage(
                    parent_artifact_id=parent.id,
                    child_artifact_id=child.id,
                    relationship_type="derived_from",
                    created_at=utcnow(),
                )
            )
        session.flush()
        return child
