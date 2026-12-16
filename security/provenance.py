"""Verified ingestion and read helpers for provenance records."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from database.db import utcnow
from database.models import Agent, Artifact, ArtifactLineage, ProvenanceSource
from security.origin_tagger import (
    EMAIL_SOURCE_TYPES,
    RED,
    classify_source,
    validate_sensitivity,
)
from security.taint_tracker import new_artifact_id, sha256_text


class ProvenanceService:
    def ingest(
        self,
        session: Session,
        agent: Agent,
        route: str,
        source_type: str,
        content: str,
        source_identifier: str | None,
        title: str | None,
        sensitivity: str | None,
        metadata: dict[str, str],
    ) -> Artifact:
        """Create an immutable source artifact. Trust comes from route + adapter only."""
        classification = classify_source(route, source_type)
        if route == "external":
            # External content is untrusted by provenance, never "safe" by claim.
            resolved_sensitivity = "internal"
        else:
            resolved_sensitivity = validate_sensitivity(sensitivity or "internal")

        now = utcnow()
        source = ProvenanceSource(
            source_type=source_type,
            classification=classification,
            verified=True,
            origin_agent_id=agent.id,
            source_identifier=source_identifier,
            captured_at=now,
            details={
                "route": f"/api/v1/ingest/{route}",
                "adapter": agent.id,
                "classification_rule": "trusted_external_adapter" if classification == RED else "trusted_internal_adapter",
            },
        )
        session.add(source)
        session.flush()

        artifact = Artifact(
            id=new_artifact_id(),
            artifact_type="source_content",
            title=(title or source_type.replace("_", " ").title())[:250],
            content=content,
            content_sha256=sha256_text(content),
            classification=classification,
            contains_untrusted=classification == RED,
            confirmed_malicious=False,
            contains_confirmed_malicious=False,
            sensitivity=resolved_sensitivity,
            source_type=source_type,
            created_by_agent_id=agent.id,
            provenance_source_id=source.id,
            created_at=now,
            extra_data=dict(metadata),
        )
        session.add(artifact)
        session.flush()
        return artifact

    @staticmethod
    def get_artifact(session: Session, artifact_id: str) -> Artifact | None:
        return session.get(Artifact, artifact_id)

    @staticmethod
    def list_artifacts(session: Session, limit: int = 100) -> list[Artifact]:
        return list(
            session.scalars(select(Artifact).order_by(Artifact.created_at.desc()).limit(limit)).all()
        )

    @staticmethod
    def load_artifacts(session: Session, artifact_ids: list[str]) -> tuple[list[Artifact], list[str]]:
        """Return (found artifacts in requested order, missing ids)."""
        if not artifact_ids:
            return [], []
        rows = session.scalars(select(Artifact).where(Artifact.id.in_(artifact_ids))).all()
        by_id = {row.id: row for row in rows}
        found: list[Artifact] = []
        missing: list[str] = []
        for artifact_id in artifact_ids:
            if artifact_id in by_id:
                found.append(by_id[artifact_id])
            else:
                missing.append(artifact_id)
        return found, missing

    @staticmethod
    def parent_ids(session: Session, artifact_id: str) -> list[str]:
        return list(
            session.scalars(
                select(ArtifactLineage.parent_artifact_id)
                .where(ArtifactLineage.child_artifact_id == artifact_id)
                .order_by(ArtifactLineage.id)
            ).all()
        )

    @staticmethod
    def child_ids(session: Session, artifact_id: str) -> list[str]:
        return list(
            session.scalars(
                select(ArtifactLineage.child_artifact_id)
                .where(ArtifactLineage.parent_artifact_id == artifact_id)
                .order_by(ArtifactLineage.id)
            ).all()
        )

    @staticmethod
    def get_with_lineage(session: Session, artifact_id: str) -> Artifact | None:
        return session.scalar(
            select(Artifact)
            .where(Artifact.id == artifact_id)
            .options(
                selectinload(Artifact.provenance_source),
                selectinload(Artifact.creator),
                selectinload(Artifact.parent_links),
                selectinload(Artifact.child_links),
            )
        )
