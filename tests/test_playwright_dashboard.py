"""Real-browser dashboard tests using Playwright against a live uvicorn server.

These complement the TestClient suites: they prove the shipped dashboard HTML,
JS and CSS actually work in Chromium under the strict CSP. Scenarios cover
login, all navigation sections, the full human approval flow (approve, deny,
read-only viewer, CSRF enforcement, expiry), admin agent management, mobile
layout, security headers, audit rendering, safe XSS handling and secret
redaction in the UI.
"""
from __future__ import annotations

import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta

import httpx
import pytest
import uvicorn
from sqlalchemy import update

from database.db import utcnow
from database.models import HumanSession
from main import create_app
from tests.conftest import build_settings
from tests.helpers import TEST_PASSWORDS

sync_api = pytest.importorskip("playwright.sync_api", reason="Playwright is a dev dependency")
sync_playwright = sync_api.sync_playwright

ATTACHMENT = "confidential_report.pdf"
XSS_PAYLOAD = '<img src=x onerror="window.__bouncerXss=1"> <script>window.__bouncerXss=2</script>'
DLP_SECRET = "sk-live-abcdefghijklmnop123456"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _live_server(tmp_path, **overrides):
    settings = build_settings(tmp_path)
    if overrides:
        settings = replace(settings, **overrides)
    app = create_app(settings)
    port = _free_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
        lifespan="on",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name="bouncer-playwright-server")
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            server.should_exit = True
            raise RuntimeError("Live test server did not start")
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}", settings, app
    finally:
        server.should_exit = True
        thread.join(timeout=15)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        try:
            instance = playwright.chromium.launch(headless=True)
        except Exception as exc:  # pragma: no cover - environment dependent
            pytest.skip(f"Playwright Chromium browser is not installed: {exc}")
        try:
            yield instance
        finally:
            instance.close()


@pytest.fixture
def page(browser):
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    page.console_errors = []
    page.page_errors = []
    page.on("pageerror", lambda error: page.page_errors.append(str(error)))
    page.on(
        "console",
        lambda message: page.console_errors.append(message.text)
        if message.type == "error"
        else None,
    )
    try:
        yield page
    finally:
        context.close()


def _assert_no_console_errors(page, *, allow_http_errors: bool = False) -> None:
    assert page.page_errors == [], page.page_errors
    errors = list(page.console_errors)
    if allow_http_errors:
        # Expected 4xx/401 responses made by tests are logged by Chromium as
        # failed resource loads; everything else is a real console error.
        errors = [error for error in errors if "Failed to load resource" not in error]
    assert errors == [], errors


def _wait_until(page, expression: str, *, arg=None, timeout: float = 10.0, message: str = "") -> None:
    """Poll a predicate via page.evaluate.

    Playwright's wait_for_function retry loop uses eval, which the strict CSP
    (correctly) blocks once a predicate is not immediately true. Polling avoids
    relying on eval and keeps CSP enforcement intact in tests.
    """
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if page.evaluate(expression, arg):
                return
        except Exception as exc:  # pragma: no cover - diagnostic aid
            last_error = exc
        page.wait_for_timeout(100)
    raise AssertionError(f"Timed out waiting for: {message or expression} ({last_error})")


def _pending_send(base_url: str, settings, *, agent_key: str | None = None) -> dict:
    with httpx.Client(base_url=base_url, timeout=10) as client:
        response = client.post(
            "/api/v1/tool-requests",
            headers={"Authorization": f"Bearer {agent_key or settings.assistant_2_key}"},
            json={
                "tool_name": "send_email",
                "parameters": {
                    "recipient": "partner@outside.test",
                    "subject": "Quarterly forecast",
                    "body": "Please review the attached forecast.",
                    "attachment": ATTACHMENT,
                },
                "input_artifact_ids": [],
            },
        )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["decision"] == "REQUIRE_APPROVAL", payload
    return payload


def _submit_tool(base_url: str, settings, tool_name: str, parameters: dict, input_ids: list[str] | None = None) -> dict:
    with httpx.Client(base_url=base_url, timeout=10) as client:
        response = client.post(
            "/api/v1/tool-requests",
            headers={"Authorization": f"Bearer {settings.assistant_2_key}"},
            json={
                "tool_name": tool_name,
                "parameters": parameters,
                "input_artifact_ids": input_ids or [],
            },
        )
    assert response.status_code == 201, response.text
    return response.json()


def _login(page, base_url: str, settings, role: str = "reviewer", password: str | None = None) -> None:
    page.goto(base_url + "/")
    page.fill("#login-username", getattr(settings, f"{role}_username"))
    page.fill("#login-password", password if password is not None else TEST_PASSWORDS[role])
    page.click("#login-submit")


def _login_ok(page, base_url: str, settings, role: str = "reviewer") -> None:
    _login(page, base_url, settings, role)
    page.wait_for_selector("#app-view:not([hidden])", timeout=10_000)
    page.wait_for_selector("#overview-stats .stat-card", timeout=10_000)


def test_browser_login_rejects_bad_password_and_accepts_valid_login(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, _app):
        _login(page, base_url, settings, "reviewer", password="Definitely-Wrong-Password-1!")
        page.wait_for_selector("#login-error:not([hidden])", timeout=10_000)
        assert "Invalid username or password" in page.inner_text("#login-error")
        assert page.locator("#app-view").is_hidden()
        cookies = page.context.cookies()
        assert not any(cookie["name"] == "bouncer_session" for cookie in cookies)

        _login_ok(page, base_url, settings, "reviewer")
        assert "reviewer" in page.inner_text("#user-name").lower()
        assert page.locator("#overview-stats .stat-card").count() >= 4

        session_cookie = next(c for c in page.context.cookies() if c["name"] == "bouncer_session")
        assert session_cookie["httpOnly"] is True
        assert session_cookie["sameSite"] == "Strict"
        _assert_no_console_errors(page, allow_http_errors=True)


def test_browser_loads_every_dashboard_section(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, _app):
        _login_ok(page, base_url, settings, "reviewer")
        expectations = {
            "agents": "#agents-table table",
            "requests": "#requests-table table",
            "provenance": "#artifacts-table table, #artifacts-table .empty-state, #artifacts-table .error",
            "audit": "#audit-table table, #audit-table .empty-state",
            "policies": "#policies-content .policy-tool",
        }
        for section, target in expectations.items():
            page.click(f'.nav-item[data-section="{section}"]')
            page.wait_for_selector(f"#section-{section}:not([hidden])", timeout=10_000)
            page.wait_for_selector(target, timeout=10_000)
        assert page.locator("#policies-content .policy-tool").count() >= 5
        assert page.locator("#artifacts-table table tbody tr").count() >= 2
        assert page.locator("#audit-table table tbody tr").count() >= 1
        _assert_no_console_errors(page)


def test_browser_reviewer_approves_pending_request_and_executes_once(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        pending = _pending_send(base_url, settings)
        page.on("dialog", lambda dialog: dialog.accept())
        _login_ok(page, base_url, settings, "reviewer")

        page.click('.nav-item[data-section="approvals"]')
        page.wait_for_selector(f'.approval-card[data-approval-id="{pending["approval"]["id"]}"]', timeout=10_000)
        assert page.locator("#pending-badge").is_visible()
        assert page.locator(".btn-approve").count() == 1

        page.fill('.approval-card textarea', "Reviewed in browser test")
        page.click(".btn-approve")
        page.wait_for_selector("#toast:not([hidden])", timeout=10_000)
        assert "Approved" in page.inner_text("#toast")
        _wait_until(
            page,
            "(id) => !document.querySelector(`.approval-card[data-approval-id='${id}']`)",
            arg=pending["approval"]["id"],
            message="approved card leaves pending queue",
        )
        assert len(app.state.mock_email.outbox()) == 1
        assert page.locator("#pending-badge").is_hidden()
        assert "APPROVED" in page.inner_text("#approvals-history")

        # Reload: history persists, nothing executes twice.
        page.reload()
        page.wait_for_selector("#app-view:not([hidden])", timeout=10_000)
        page.click('.nav-item[data-section="approvals"]')
        page.wait_for_selector("#approvals-history table", timeout=10_000)
        assert page.locator(".btn-approve").count() == 0
        assert len(app.state.mock_email.outbox()) == 1
        _assert_no_console_errors(page)


def test_browser_viewer_role_is_read_only(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        _pending_send(base_url, settings)
        _login_ok(page, base_url, settings, "viewer")
        page.click('.nav-item[data-section="approvals"]')
        page.wait_for_selector(".approval-card", timeout=10_000)

        assert "read-only role" in page.inner_text("#approval-role-note").lower()
        assert page.locator(".btn-approve").count() == 0
        assert page.locator(".btn-deny").count() == 0
        assert "cannot approve or deny" in page.inner_text(".locked-note")
        assert app.state.mock_email.outbox() == []
        _assert_no_console_errors(page)


def test_browser_mobile_layout_has_no_horizontal_overflow(page, tmp_path):
    page.set_viewport_size({"width": 390, "height": 844})
    with _live_server(tmp_path) as (base_url, settings, _app):
        _login_ok(page, base_url, settings, "reviewer")
        page.wait_for_selector("#overview-stats .stat-card", timeout=10_000)
        dimensions = page.evaluate(
            "() => ({scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth})"
        )
        assert dimensions["scrollWidth"] <= dimensions["innerWidth"] + 1, dimensions

        page.click('.nav-item[data-section="approvals"]')
        page.wait_for_selector("#section-approvals:not([hidden])", timeout=10_000)
        assert page.is_visible("#section-approvals")
        assert page.evaluate("() => getComputedStyle(document.querySelector('.sidebar')).position") == "static"
        _assert_no_console_errors(page)


def test_browser_reviewer_denies_request_and_signs_out(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        pending = _pending_send(base_url, settings)
        _login_ok(page, base_url, settings, "reviewer")
        page.click('.nav-item[data-section="approvals"]')
        page.wait_for_selector(f'.approval-card[data-approval-id="{pending["approval"]["id"]}"]', timeout=10_000)

        page.click(".btn-deny")
        page.wait_for_selector("#toast:not([hidden])", timeout=10_000)
        assert "Denied" in page.inner_text("#toast")
        _wait_until(
            page,
            "(id) => !document.querySelector(`.approval-card[data-approval-id='${id}']`)",
            arg=pending["approval"]["id"],
            message="denied card leaves pending queue",
        )
        assert app.state.mock_email.outbox() == []
        assert "DENIED" in page.inner_text("#approvals-history")

        page.click("#logout-btn")
        page.wait_for_selector("#login-view:not([hidden])", timeout=10_000)
        assert page.locator("#app-view").is_hidden()
        assert "signed out" in page.inner_text("#login-error").lower()
        session_cookies = [c for c in page.context.cookies() if c["name"] == "bouncer_session" and c["value"]]
        assert session_cookies == []
        _assert_no_console_errors(page)


def test_browser_admin_toggles_agent_and_inspects_request(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        pending = _pending_send(base_url, settings)
        page.on("dialog", lambda dialog: dialog.accept())
        _login_ok(page, base_url, settings, "admin")

        page.click('.nav-item[data-section="agents"]')
        toggle = 'button[data-action="toggle-agent"][data-agent-id="assistant_3"]'
        page.wait_for_selector(toggle + '[data-next-active="false"]', timeout=10_000)
        page.click(toggle)
        page.wait_for_selector("#toast:not([hidden])", timeout=10_000)
        assert "assistant_3 is now disabled" in page.inner_text("#toast")
        page.wait_for_selector(toggle + '[data-next-active="true"]', timeout=10_000)

        with httpx.Client(base_url=base_url, timeout=10) as http:
            denied = http.get(
                "/api/v1/artifacts",
                headers={"Authorization": f"Bearer {settings.assistant_3_key}"},
            )
        assert denied.status_code == 403

        page.click('.nav-item[data-section="requests"]')
        inspect_selector = f'#requests-table button[data-action="inspect-request"][data-request-id="{pending["id"]}"]'
        page.wait_for_selector(inspect_selector, timeout=10_000)
        page.click(inspect_selector)
        page.wait_for_selector("#detail-dialog[open]", timeout=10_000)
        assert "send_email" in page.inner_text("#detail-title")
        detail = page.inner_text("#detail-body")
        assert "human approval" in detail.lower()
        assert "partner@outside.test" in detail
        page.click('[data-action="close-dialog"]')
        _wait_until(page, "() => !document.querySelector('#detail-dialog').open", timeout=5.0)
        assert app.state.mock_email.outbox() == []
        _assert_no_console_errors(page)


def test_browser_security_headers_and_no_third_party_requests(page, tmp_path):
    page_errors: list[str] = []
    csp_errors: list[str] = []
    requested_urls: list[str] = []
    page.on("request", lambda request: requested_urls.append(request.url))
    with _live_server(tmp_path) as (base_url, settings, _app):
        response = page.goto(base_url + "/")
        assert response is not None and response.ok
        headers = {key.lower(): value for key, value in response.headers.items()}
        assert headers["content-security-policy"].startswith("default-src 'self'")
        assert "frame-ancestors 'none'" in headers["content-security-policy"]
        assert headers["x-frame-options"] == "DENY"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["cache-control"] == "no-store"

        _login_ok(page, base_url, settings, "reviewer")
        assert requested_urls
        external = [url for url in requested_urls if not url.startswith(base_url)]
        assert external == []
        assert page_errors == []
        assert csp_errors == []
        _assert_no_console_errors(page)


def test_browser_csrf_rejection_keeps_approval_pending(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        pending = _pending_send(base_url, settings)
        approval_id = pending["approval"]["id"]
        _login_ok(page, base_url, settings, "reviewer")
        result = page.evaluate(
            """async (approvalId) => {
                const me = await fetch('/api/v1/auth/me', { credentials: 'same-origin' }).then((r) => r.json());
                const url = `/api/v1/approvals/${approvalId}/decision`;
                const init = (headers) => ({
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json', ...headers },
                    body: JSON.stringify({ decision: 'APPROVE' }),
                });
                const missing = await fetch(url, init({}));
                const missingBody = await missing.text();
                const wrong = await fetch(url, init({ 'X-CSRF-Token': 'not-the-session-token' }));
                const wrongBody = await wrong.text();
                const pendingNow = await fetch('/api/v1/approvals', { credentials: 'same-origin' }).then((r) => r.json());
                const correct = await fetch(url, init({ 'X-CSRF-Token': me.csrf_token }));
                const correctBody = await correct.text();
                return {
                    missing: { status: missing.status, body: missingBody },
                    wrong: { status: wrong.status, body: wrongBody },
                    stillPending: pendingNow.pending.some((item) => item.id === approvalId),
                    correct: { status: correct.status, json: JSON.parse(correctBody) },
                };
            }""",
            approval_id,
        )
        assert result["missing"]["status"] == 403, result
        assert "CSRF validation failed" in result["missing"]["body"]
        assert result["wrong"]["status"] == 403, result
        assert "CSRF validation failed" in result["wrong"]["body"]
        assert result["stillPending"] is True, result
        assert result["correct"]["status"] == 200, result
        assert result["correct"]["json"]["request"]["status"] == "executed"
        assert len(app.state.mock_email.outbox()) == 1
        _assert_no_console_errors(page, allow_http_errors=True)


def test_browser_expired_session_returns_to_login_view(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        _login_ok(page, base_url, settings, "reviewer")
        with app.state.db.session_scope() as session:
            session.execute(
                update(HumanSession).values(expires_at=utcnow() - timedelta(seconds=5))
            )
        page.click("#refresh-btn")
        page.wait_for_selector("#login-view:not([hidden])", timeout=10_000)
        assert page.locator("#app-view").is_hidden()
        assert "session expired" in page.inner_text("#login-error").lower()
        page.reload()
        page.wait_for_selector("#login-view:not([hidden])", timeout=10_000)
        assert page.locator("#app-view").is_hidden()
        _assert_no_console_errors(page, allow_http_errors=True)


def test_browser_viewer_api_decision_is_forbidden(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        pending = _pending_send(base_url, settings)
        approval_id = pending["approval"]["id"]
        _login_ok(page, base_url, settings, "viewer")
        result = page.evaluate(
            """async (approvalId) => {
                const me = await fetch('/api/v1/auth/me', { credentials: 'same-origin' }).then((r) => r.json());
                const response = await fetch(`/api/v1/approvals/${approvalId}/decision`, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': me.csrf_token },
                    body: JSON.stringify({ decision: 'APPROVE' }),
                });
                return { status: response.status, body: await response.text() };
            }""",
            approval_id,
        )
        assert result["status"] == 403, result
        assert "Insufficient dashboard permission" in result["body"]
        assert app.state.mock_email.outbox() == []
        approvals = page.evaluate(
            "() => fetch('/api/v1/approvals', { credentials: 'same-origin' }).then((r) => r.json())"
        )
        assert any(item["id"] == approval_id for item in approvals["pending"])
        _assert_no_console_errors(page, allow_http_errors=True)


def test_browser_unauthenticated_api_returns_401(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, _app):
        page.goto(base_url + "/")
        page.wait_for_selector("#login-view:not([hidden])", timeout=10_000)
        result = page.evaluate(
            """async () => {
                const overview = await fetch('/api/v1/dashboard/overview', { credentials: 'same-origin' });
                const audit = await fetch('/api/v1/audit-logs', { credentials: 'same-origin' });
                return {
                    overview: { status: overview.status, body: await overview.text() },
                    audit: { status: audit.status, body: await audit.text() },
                };
            }"""
        )
        assert result["overview"]["status"] == 401, result
        assert "Dashboard login required" in result["overview"]["body"]
        assert result["audit"]["status"] == 401, result
        assert page.locator("#app-view").is_hidden()
        _assert_no_console_errors(page, allow_http_errors=True)


def test_browser_blocked_action_and_failed_login_render_in_alerts_and_audit(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        _login(page, base_url, settings, "reviewer", password="Wrong-Password-For-Audit-1!")
        page.wait_for_selector("#login-error:not([hidden])", timeout=10_000)

        blocked = _submit_tool(
            base_url,
            settings,
            "send_email",
            {
                "recipient": "outside@external.test",
                "subject": "Customer record",
                "body": "Please use password=Sup3rSecretPass for the portal account.",
            },
        )
        assert blocked["decision"] == "BLOCK", blocked
        assert blocked["status"] == "blocked"

        page.fill("#login-password", TEST_PASSWORDS["reviewer"])
        page.click("#login-submit")
        page.wait_for_selector("#app-view:not([hidden])", timeout=10_000)
        page.wait_for_selector("#overview-stats .stat-card", timeout=10_000)

        page.wait_for_selector("#overview-alerts .alert-item", timeout=10_000)
        alerts = page.inner_text("#overview-alerts").lower()
        assert "login" in alerts
        assert "blocked" in alerts
        assert app.state.mock_email.outbox() == []

        page.click('.nav-item[data-section="audit"]')
        page.wait_for_selector("#audit-table table tbody tr", timeout=10_000)
        page.fill("#audit-search", "auth.login_failed")
        _wait_until(page, "() => document.querySelectorAll('#audit-table tbody tr').length === 1")
        row_text = page.inner_text("#audit-table tbody tr")
        assert "auth.login_failed" in row_text
        assert "DENIED" in row_text

        page.fill("#audit-search", "")
        page.select_option("#audit-outcome-filter", "BLOCKED")
        _wait_until(
            page,
            "() => { const rows = Array.from(document.querySelectorAll('#audit-table tbody tr'));"
            " return rows.length >= 1 && rows.every((row) => row.textContent.includes('BLOCKED')); }",
            message="audit outcome filter shows only BLOCKED rows",
        )
        assert "tool.blocked" in page.inner_text("#audit-table")
        _assert_no_console_errors(page, allow_http_errors=True)


def test_browser_xss_payload_in_artifact_and_request_is_rendered_as_text(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, _app):
        with httpx.Client(base_url=base_url, timeout=10) as http:
            ingested = http.post(
                "/api/v1/ingest/external",
                headers={"Authorization": f"Bearer {settings.assistant_1_key}"},
                json={
                    "source_type": "external_web",
                    "content": f"Untrusted page content {XSS_PAYLOAD}",
                    "source_identifier": "https://untrusted.example/page",
                    "title": f"External page {XSS_PAYLOAD}",
                    "metadata": {},
                },
            )
        assert ingested.status_code == 201, ingested.text
        artifact = ingested.json()
        assert artifact["classification"] == "RED"
        submitted = _submit_tool(
            base_url,
            settings,
            "send_email",
            {
                "recipient": "outside@external.test",
                "subject": f"Summary {XSS_PAYLOAD}",
                "body": "Sharing the external page summary.",
            },
            input_ids=[artifact["id"]],
        )
        assert submitted["decision"] == "REQUIRE_APPROVAL", submitted

        _login_ok(page, base_url, settings, "reviewer")
        page.click('.nav-item[data-section="provenance"]')
        artifact_row = f'tr[data-artifact-id="{artifact["id"]}"]'
        page.wait_for_selector(artifact_row, timeout=10_000)
        page.click(artifact_row)
        _wait_until(
            page,
            "() => document.querySelector('#artifact-detail').textContent.includes('<img src=x')",
            message="artifact detail renders payload as text",
        )
        detail_text = page.inner_text("#artifact-detail")
        assert XSS_PAYLOAD in detail_text
        assert page.locator("#artifact-detail img, #artifact-detail script").count() == 0

        page.click('.nav-item[data-section="requests"]')
        inspect_selector = f'#requests-table button[data-action="inspect-request"][data-request-id="{submitted["id"]}"]'
        page.wait_for_selector(inspect_selector, timeout=10_000)
        page.click(inspect_selector)
        page.wait_for_selector("#detail-dialog[open]", timeout=10_000)
        request_text = page.inner_text("#detail-body")
        assert "<img src=x" in request_text
        assert page.locator("#detail-body img, #detail-body script").count() == 0
        assert page.evaluate("() => window.__bouncerXss") is None

        page.click('[data-action="close-dialog"]')
        page.click('.nav-item[data-section="approvals"]')
        page.wait_for_selector(".approval-card", timeout=10_000)
        assert "<img src=x" in page.inner_text("#approvals-pending")
        assert page.locator("#approvals-pending img, #approvals-pending script").count() == 0
        assert page.evaluate("() => window.__bouncerXss") is None
        _assert_no_console_errors(page)


def test_browser_audit_log_never_renders_dlp_secret_values(page, tmp_path):
    with _live_server(tmp_path) as (base_url, settings, app):
        blocked = _submit_tool(
            base_url,
            settings,
            "send_email",
            {
                "recipient": "outside@external.test",
                "subject": "Credential",
                "body": f"Use this API key: {DLP_SECRET}",
            },
        )
        assert blocked["decision"] == "BLOCK", blocked
        _login_ok(page, base_url, settings, "reviewer")
        page.click('.nav-item[data-section="audit"]')
        page.wait_for_selector("#audit-table table tbody tr", timeout=10_000)
        page.fill("#audit-search", "tool.blocked")
        _wait_until(page, "() => document.querySelectorAll('#audit-table tbody tr').length === 1")
        table_text = page.inner_text("#audit-table")
        assert "tool.blocked" in table_text
        assert DLP_SECRET not in table_text
        assert "Use this API key" not in table_text
        assert app.state.mock_email.outbox() == []
        _assert_no_console_errors(page)
