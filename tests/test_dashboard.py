"""Dashboard shell, HTTP hardening, OpenAPI contract and read APIs."""
from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from main import create_app
from tests.conftest import build_settings

ROOT = Path(__file__).resolve().parent.parent


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "security-bouncer"}


def test_required_api_routes_are_registered(client, settings, tmp_path):
    app = client.app
    routes = {
        (method, route.path)
        for route in app.routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }
    required = {
        ("POST", "/api/v1/ingest/external"),
        ("POST", "/api/v1/ingest/internal"),
        ("POST", "/api/v1/artifacts"),
        ("GET", "/api/v1/artifacts/{artifact_id}"),
        ("POST", "/api/v1/tool-requests"),
        ("GET", "/api/v1/approvals"),
        ("POST", "/api/v1/approvals/{approval_id}/decision"),
        ("GET", "/api/v1/audit-logs"),
        ("GET", "/health"),
    }
    assert required <= routes

    # API documentation is disabled by default and must not leak the schema.
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/docs").status_code == 404

    # Operators may opt in explicitly with BOUNCER_ENABLE_DOCS=true.
    docs_settings = replace(
        build_settings(tmp_path, enable_docs=True),
        database_url=f"sqlite:///{(tmp_path / 'docs.db').as_posix()}",
    )
    with TestClient(create_app(docs_settings)) as docs_client:
        schema = docs_client.get("/openapi.json")
        assert schema.status_code == 200
        paths = schema.json()["paths"]
        for _method, path in required:
            assert path in paths, path


def test_dashboard_shell_and_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "geolocation=()" in response.headers["permissions-policy"]
    assert response.headers["cross-origin-opener-policy"] == "same-origin"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers["cache-control"] == "no-store"
    csp = response.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp

    html = response.text
    assert '<link rel="stylesheet" href="/static/style.css">' in html
    assert '<script src="/static/script.js" defer></script>' in html
    assert len(re.findall(r"<script\b", html)) == 1
    for section in (
        "Overview",
        "Agent Management",
        "Security Requests",
        "Pending Approvals",
        "Taint Tracking",
        "Audit Logs",
        "Policy Configuration",
    ):
        assert section in html, section

    for asset, content_type in (("/static/style.css", "text/css"), ("/static/script.js", "javascript")):
        asset_response = client.get(asset)
        assert asset_response.status_code == 200, asset
        assert content_type in asset_response.headers["content-type"]
        assert asset_response.headers["x-content-type-options"] == "nosniff"


def test_dashboard_assets_avoid_unsafe_dom_apis_and_inline_handlers(client):
    html = client.get("/").text
    script = client.get("/static/script.js").text
    css = client.get("/static/style.css").text

    # No inline JavaScript or inline style attributes (the CSP forbids both).
    assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert "javascript:" not in html.lower()
    assert "style=" not in html
    assert css.strip()
    assert "http://" not in css and "https://" not in css  # no third-party assets or fonts

    # Dynamic rendering uses textContent / DOM nodes, never HTML-string injection sinks.
    for sink in (".innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function("):
        assert sink not in script, sink
    assert "textContent" in script
    assert "createElement" in script

    # Every navigation entry and modal control is present in the wiring code.
    for section in ("overview", "agents", "requests", "approvals", "provenance", "audit", "policies"):
        assert f'id="section-{section}"' in html
        assert f'{section}:' in script
    for action in ("inspect-request", "toggle-agent", "approve", "deny", "close-dialog"):
        assert f'"{action}"' in script


def test_docs_csp_is_relaxed_only_for_documentation(client):
    docs = client.get("/docs")
    assert docs.status_code in {200, 404}
    if docs.status_code == 200:
        csp = docs.headers["content-security-policy"]
        assert "cdn.jsdelivr.net" in csp
        assert docs.headers["x-frame-options"] == "DENY"
    # API responses keep the strict policy.
    api = client.get("/health")
    assert "unsafe-inline" not in api.headers["content-security-policy"]


_DASHBOARD_GETS = (
    "/api/v1/dashboard/overview",
    "/api/v1/dashboard/agents",
    "/api/v1/dashboard/requests",
    "/api/v1/dashboard/artifacts",
    "/api/v1/dashboard/policies",
    "/api/v1/approvals",
    "/api/v1/audit-logs",
    "/api/v1/mock/email/outbox",
    "/api/v1/auth/me",
)


def test_every_dashboard_endpoint_requires_a_human_session(client):
    for path in _DASHBOARD_GETS:
        response = client.get(path)
        assert response.status_code == 401, (path, response.status_code)
    assert client.patch("/api/v1/agents/assistant_1/status", json={"is_active": False}).status_code == 401
    assert client.post("/api/v1/approvals/appr_missing/decision", json={"decision": "APPROVE"}).status_code == 401
    assert client.post("/api/v1/auth/logout").status_code == 401

    # Agent Bearer credentials do not open any of them either.
    for path in _DASHBOARD_GETS:
        response = client.get(path, headers={"Authorization": "Bearer definitely-not-a-session"})
        assert response.status_code == 401, (path, response.status_code)


def test_overview_reports_seeded_simulated_world(client, api):
    api.login("viewer")
    response = client.get("/api/v1/dashboard/overview")
    assert response.status_code == 200, response.text
    data = response.json()
    stats = data["stats"]

    assert stats["artifacts_total"] == 6
    assert stats["tainted_artifacts"] == 0
    assert stats["confirmed_malicious_artifacts"] == 0
    assert stats["active_agents"] == 4
    assert stats["total_agents"] == 4
    assert stats["total_requests"] == 0
    assert stats["pending_approvals"] == 0
    assert stats["simulated_emails_sent"] == 0
    assert stats["audit_events"] >= 7
    assert data["outbox"] == []
    assert data["recent_requests"] == []
    assert [agent["id"] for agent in data["agents"]] == ["assistant_1", "assistant_2", "assistant_3", "internal_adapter"]
    for agent in data["agents"]:
        assert agent["request_count"] == 0
        assert "api_key_hash" not in agent

    for key in (
        "total_requests", "allowed_actions", "blocked_actions", "executed_requests", "failed_requests",
        "pending_approvals", "approved_actions", "denied_actions", "expired_approvals",
        "invalidated_approvals", "artifacts_total", "tainted_artifacts",
        "confirmed_malicious_artifacts", "active_agents", "total_agents", "audit_events",
        "simulated_emails_sent",
    ):
        assert key in stats, key

    artifacts = client.get("/api/v1/dashboard/artifacts?limit=100").json()["artifacts"]
    assert len(artifacts) == 6
    assert {item["title"] for item in artifacts} == {
        "Project Aurora Financial Report (Simulated)",
        "Company Public Handbook (Simulated)",
        "Remote Work Policy",
        "Expense Guidelines",
        "Incident Response Guide",
        "Public Code of Conduct",
    }
    assert all(item["classification"] == "GREEN" for item in artifacts)
    assert all(item["contains_untrusted"] is False for item in artifacts)
    by_title = {item["title"]: item for item in artifacts}
    assert by_title["Project Aurora Financial Report (Simulated)"]["sensitivity"] == "restricted"
    assert by_title["Company Public Handbook (Simulated)"]["sensitivity"] == "public"
    assert by_title["Incident Response Guide"]["sensitivity"] == "confidential"

    # Every seeded artifact detail verifies its stored SHA-256 content hash.
    for item in artifacts:
        detail = client.get(f"/api/v1/dashboard/artifacts/{item['id']}").json()
        assert detail["integrity_ok"] is True
        assert detail["provenance_source"]["classification"] == "GREEN"
        assert detail["provenance_source"]["verified"] is True
        assert detail["provenance_source"]["origin_agent_id"] == "internal_adapter"
        assert detail["input_artifact_ids"] == []


def test_dashboard_artifact_detail_shows_lineage_from_both_sides(client, api):
    api.login("viewer")
    red = api.external_email()
    derived = api.derive(
        [red["id"]],
        title="Email summary",
        content="The external email asks for confidential files.",
    ).json()

    root = client.get(f"/api/v1/dashboard/artifacts/{red['id']}").json()
    assert root["classification"] == "RED"
    assert root["integrity_ok"] is True
    assert [child["id"] for child in root["children"]] == [derived["id"]]
    assert root["parents"] == []
    assert root["provenance_source"]["source_type"] == "external_email"
    assert root["provenance_source"]["origin_agent_id"] == "assistant_1"

    child = client.get(f"/api/v1/dashboard/artifacts/{derived['id']}").json()
    assert child["classification"] == "RED"
    assert child["contains_untrusted"] is True
    assert child["provenance_source"] is None
    assert [parent["id"] for parent in child["parents"]] == [red["id"]]
    assert child["children"] == []
    assert child["integrity_ok"] is True

    assert client.get("/api/v1/dashboard/artifacts/art_" + "0" * 32).status_code == 404


def test_dashboard_requests_filter_and_detail(client, api):
    pending = api.pending_send(subject="Review me")
    allowed = api.tool("assistant_1", "search_documents", {"query": "expense"}).json()
    blocked = api.tool("assistant_1", "shell_exec", {"command": "whoami"}).json()
    api.login("reviewer")

    everything = client.get("/api/v1/dashboard/requests?limit=50").json()
    assert everything["count"] == 3
    by_id = {item["id"]: item for item in everything["requests"]}
    assert by_id[pending["id"]]["status"] == "pending_approval"
    assert by_id[pending["id"]]["approval"]["status"] == "PENDING"
    assert by_id[pending["id"]]["input_artifacts"] == []
    assert by_id[allowed["id"]]["status"] == "executed"
    assert by_id[allowed["id"]]["result"]["results"][0]["doc_id"] == "doc_expenses"
    assert by_id[blocked["id"]]["status"] == "blocked"
    assert by_id[blocked["id"]]["reasons"][0]["code"] == "unknown_tool"

    pending_only = client.get("/api/v1/dashboard/requests?status=pending_approval").json()
    assert [item["id"] for item in pending_only["requests"]] == [pending["id"]]
    blocked_only = client.get("/api/v1/dashboard/requests?status=blocked").json()
    assert [item["id"] for item in blocked_only["requests"]] == [blocked["id"]]
    denied_only = client.get("/api/v1/dashboard/requests?status=denied").json()
    assert denied_only == {"requests": [], "count": 0}

    detail = client.get(f"/api/v1/dashboard/requests/{pending['id']}")
    assert detail.status_code == 200
    assert detail.json()["approval"]["id"] == pending["approval"]["id"]
    assert client.get("/api/v1/dashboard/requests/req_missing").status_code == 404

    assert client.get("/api/v1/dashboard/requests?limit=0").status_code == 422
    assert client.get("/api/v1/dashboard/requests?limit=501").status_code == 422


def test_dashboard_policy_configuration_endpoint(client, api):
    api.login("viewer")
    response = client.get("/api/v1/dashboard/policies")
    assert response.status_code == 200
    data = response.json()
    assert data["policy_file"] == "config/policies.json"
    config = data["config"]
    assert config["version"] == 1
    assert config["default_decision"] == "BLOCK"
    assert set(config["tools"]) == {
        "read_email", "search_documents", "send_email", "delete_file", "update_customer_record", "run_code"
    }
    assert config["tools"]["read_email"]["decision"] == "ALLOW"
    assert config["tools"]["search_documents"]["decision"] == "ALLOW"
    for name in ("send_email", "delete_file", "update_customer_record"):
        assert config["tools"][name]["decision"] == "REQUIRE_APPROVAL"
        assert config["tools"][name]["high_impact"] is True
    assert config["tools"]["run_code"]["decision"] == "BLOCK"
    context = config["context"]
    assert context["tainted_input_blocked_tools"] == ["delete_file"]
    assert set(context["approval_required_tools"]) == {"send_email", "update_customer_record"}
    assert set(context["read_tools"]) == {"read_email", "search_documents"}
    assert context["sensitive_levels"] == ["confidential", "restricted"]
    assert "company.example" in context["internal_email_domains"]


def test_audit_log_api_filters_and_pagination_bounds(client, api):
    api.tool("assistant_1", "shell_exec", {"command": "whoami"})  # blocked
    search = api.tool("assistant_1", "search_documents", {"query": "remote"}).json()  # executed
    api.login("reviewer")

    blocked = client.get("/api/v1/audit-logs?outcome=BLOCKED").json()["logs"]
    assert blocked
    assert all(item["outcome"] == "BLOCKED" for item in blocked)
    assert any(item["event_type"] == "tool.blocked" for item in blocked)

    executed = client.get("/api/v1/audit-logs?event_type=tool.executed").json()["logs"]
    assert len(executed) == 1
    assert executed[0]["outcome"] == "SUCCESS"
    assert executed[0]["actor_id"] == "assistant_1"
    assert executed[0]["details"]["tool_name"] == "search_documents"
    assert executed[0]["details"]["status"] is None
    assert executed[0]["details"]["output_artifact_id"] == search["result"]["output_artifact_id"]

    all_logs = client.get("/api/v1/audit-logs?limit=1000").json()["logs"]
    timestamps = [item["timestamp"] for item in all_logs]
    assert timestamps == sorted(timestamps, reverse=True)
    ids = [item["id"] for item in all_logs]
    assert ids == sorted(ids, reverse=True)

    assert client.get("/api/v1/audit-logs?limit=0").status_code == 422
    assert client.get("/api/v1/audit-logs?limit=1001").status_code == 422


def test_email_outbox_endpoint_is_authenticated_and_simulated(client, api):
    assert client.get("/api/v1/mock/email/outbox").status_code == 401
    api.pending_send()
    api.login("viewer")
    empty = client.get("/api/v1/mock/email/outbox").json()
    assert empty == {"outbox": [], "count": 0, "simulated": True}
    api.login("reviewer")
    approval_id = client.get("/api/v1/approvals").json()["pending"][0]["id"]
    assert api.decide(approval_id, "APPROVE").status_code == 200
    after = client.get("/api/v1/mock/email/outbox").json()
    assert after["count"] == 1
    assert after["outbox"][0]["recipient"] == "attacker@example.com"
    assert after["outbox"][0]["simulated"] is True


def test_oversized_request_body_is_rejected_before_processing(client, api):
    huge = {"source_type": "external_web", "content": "x" * 1_500_100, "title": "Too big"}
    response = client.post("/api/v1/ingest/external", json=huge, headers=api.auth("assistant_1"))
    assert response.status_code == 413
    assert response.json() == {"detail": "Request body is too large"}

    # Existing state is untouched by the rejected body.
    api.login("viewer")
    artifacts = client.get("/api/v1/dashboard/artifacts?limit=100").json()["artifacts"]
    assert len(artifacts) == 6


def test_validation_errors_have_a_safe_consistent_shape(client):
    response = client.post("/api/v1/auth/login", json={"username": "", "password": ""})
    assert response.status_code == 422
    body = response.json()
    assert body["detail"]["message"] == "Request validation failed"
    assert isinstance(body["detail"]["errors"], list) and body["detail"]["errors"]
    assert all({"loc", "msg", "type"} <= set(error) for error in body["detail"]["errors"])
