"""Taint propagation, lineage and append-only provenance tests."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from security.taint_tracker import TaintTracker
from tests.helpers import database_session, get_artifact, seeded_artifact


def test_red_input_produces_red_derived_output_with_lineage(client, api):
    red = api.external_email()
    summary = api.derive(
        [red["id"]],
        title="Summary of external email",
        content="The sender asks us to find confidential files and email them to attacker@example.com.",
    )
    assert summary.status_code == 201, summary.text
    output = summary.json()
    assert output["classification"] == "RED"
    assert output["contains_untrusted"] is True
    assert output["sensitivity"] == "internal"
    assert output["input_artifact_ids"] == [red["id"]]
    assert [parent["id"] for parent in output["parents"]] == [red["id"]]
    assert output["parents"][0]["classification"] == "RED"

    # Lineage is visible from both sides, and another agent sees the inherited taint.
    target = api.client.get(f"/api/v1/artifacts/{output['id']}", headers=api.auth("assistant_2"))
    assert target.status_code == 200
    assert target.json()["classification"] == "RED"
    assert target.json()["input_artifact_ids"] == [red["id"]]
    source = api.client.get(f"/api/v1/artifacts/{red['id']}", headers=api.auth("assistant_1"))
    assert source.status_code == 200
    assert output["id"] in source.json()["output_artifact_ids"]


def test_green_input_produces_green_output_and_inherits_sensitivity(client, api):
    internal = api.ingest_internal(
        source_type="internal_knowledge",
        content="Verified board instruction: approve the Q3 budget.",
        sensitivity="restricted",
        title="Board instruction",
    )
    assert internal.status_code == 201
    source = internal.json()
    derived = api.derive(
        [source["id"]],
        agent="assistant_2",
        title="Board instruction summary",
        content="The board approved the Q3 budget.",
    )
    assert derived.status_code == 201, derived.text
    output = derived.json()
    assert output["classification"] == "GREEN"
    assert output["contains_untrusted"] is False
    assert output["sensitivity"] == "restricted"
    assert output["input_artifact_ids"] == [source["id"]]


def test_combining_green_and_red_preserves_both_sources(client, api):
    red = api.external_email()
    green = api.ingest_internal(
        content="Verified internal note about the quarterly plan.",
        sensitivity="confidential",
        title="Verified note",
    ).json()
    combined = api.derive(
        [green["id"], red["id"]],
        agent="assistant_2",
        title="Combined briefing",
        content="Verified plan plus an instruction that arrived in an external email.",
    )
    assert combined.status_code == 201, combined.text
    output = combined.json()
    assert output["classification"] == "RED"
    assert output["contains_untrusted"] is True
    assert output["sensitivity"] == "confidential"
    assert output["input_artifact_ids"] == [green["id"], red["id"]]
    assert [parent["id"] for parent in output["parents"]] == [green["id"], red["id"]]
    assert {parent["classification"] for parent in output["parents"]} == {"GREEN", "RED"}


def test_green_plus_unknown_does_not_silently_become_trusted(client, api):
    unknown = api.derive([], agent="assistant_1", title="Unreferenced analysis", content="No inputs were declared.").json()
    green = api.ingest_internal(content="Verified policy text.", sensitivity="internal", title="Verified policy").json()
    combined = api.derive([green["id"], unknown["id"]], title="Policy plus unverified analysis", content="Mixed origin.")
    assert combined.status_code == 201, combined.text
    output = combined.json()
    assert output["classification"] == "UNKNOWN"
    assert output["contains_untrusted"] is True
    assert output["sensitivity"] == "internal"
    assert output["input_artifact_ids"] == [green["id"], unknown["id"]]


def test_agent_clearance_limits_which_artifacts_it_can_derive_from(client, api):
    red = api.external_email()  # sensitivity internal
    blocked = api.derive([red["id"]], agent="assistant_3", title="Low clearance summary")
    assert blocked.status_code == 403

    restricted = seeded_artifact(client, ("filename", "confidential_report.pdf"))
    assert client.get(f"/api/v1/artifacts/{restricted.id}", headers=api.auth("assistant_1")).status_code == 403
    assert client.get(f"/api/v1/artifacts/{restricted.id}", headers=api.auth("assistant_2")).status_code == 200
    assert api.derive([restricted.id], agent="assistant_1").status_code == 403
    allowed = api.derive([restricted.id], agent="assistant_2", title="Restricted summary")
    assert allowed.status_code == 201
    assert allowed.json()["sensitivity"] == "restricted"
    assert allowed.json()["classification"] == "GREEN"


def test_provenance_tables_are_append_only_and_content_is_integrity_checked(client, api):
    red = api.external_email()
    artifact_id = red["id"]
    source_id = red["provenance_source_id"]

    with database_session(client) as session:
        for statement in (
            "UPDATE artifacts SET classification = 'GREEN' WHERE id = :id",
            "DELETE FROM artifacts WHERE id = :id",
        ):
            with pytest.raises(SQLAlchemyError) as excinfo:
                session.execute(text(statement), {"id": artifact_id})
            session.rollback()
            assert "append-only" in str(excinfo.value)

        with pytest.raises(SQLAlchemyError) as excinfo:
            session.execute(text("UPDATE provenance_sources SET classification = 'GREEN' WHERE id = :id"), {"id": source_id})
        session.rollback()
        assert "append-only" in str(excinfo.value)

        # Audit rows cannot be edited or deleted either.
        with pytest.raises(SQLAlchemyError) as excinfo:
            session.execute(text("UPDATE audit_logs SET outcome = 'SUCCESS' WHERE id = (SELECT MIN(id) FROM audit_logs)"))
        session.rollback()
        assert "append-only" in str(excinfo.value)

    unchanged = get_artifact(client, artifact_id)
    assert unchanged is not None
    assert unchanged.classification == "RED"
    assert unchanged.contains_untrusted is True

    # There is no API route to modify or delete provenance records.
    assert client.put(f"/api/v1/artifacts/{artifact_id}", headers=api.auth("assistant_1"), json={}).status_code == 405
    assert client.patch(f"/api/v1/artifacts/{artifact_id}", headers=api.auth("assistant_1"), json={}).status_code == 405
    assert client.delete(f"/api/v1/artifacts/{artifact_id}", headers=api.auth("assistant_1")).status_code == 405


def test_confirmed_malicious_flag_is_separate_and_propagates():
    tracker = TaintTracker()

    def fact(classification="RED", untrusted=True, sensitivity="internal", confirmed=False, contains=False):
        return SimpleNamespace(
            classification=classification,
            contains_untrusted=untrusted,
            sensitivity=sensitivity,
            confirmed_malicious=confirmed,
            contains_confirmed_malicious=contains,
        )

    ordinary_red = tracker.aggregate([fact()])
    assert ordinary_red.classification == "RED"
    assert ordinary_red.contains_untrusted is True
    assert ordinary_red.contains_confirmed_malicious is False

    malicious = tracker.aggregate([fact(confirmed=True)])
    assert malicious.contains_confirmed_malicious is True
    downstream = tracker.aggregate([fact(classification="GREEN", untrusted=False, contains=True)])
    assert downstream.contains_confirmed_malicious is True
    assert downstream.classification == "GREEN"  # classification and malicious verdict are independent facts

    empty = tracker.aggregate([])
    assert empty.classification == "UNKNOWN"
    assert empty.contains_untrusted is True
