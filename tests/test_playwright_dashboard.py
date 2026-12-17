"""Real-browser dashboard tests using Playwright against a live uvicorn server.

These complement the TestClient suites: they prove the shipped dashboard HTML,
JS and CSS actually work in Chromium under the strict CSP, including login,
section navigation, a human approval that executes a tool, read-only RBAC for
the viewer role, and a mobile viewport without horizontal overflow.
"""
from __future__ import annotations

import socket
import threading
import time
from contextlib import contextmanager

import httpx
import pytest
import uvicorn

from main import create_app
from tests.conftest import build_settings
from tests.helpers import TEST_PASSWORDS

sync_api = pytest.importorskip("playwright.sync_api", reason="Playwright is a dev dependency")
sync_playwright = sync_api.sync_playwright

ATTACHMENT = "confidential_report.pdf"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _live_server(tmp_path):
    settings = build_settings(tmp_path)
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
    try:
        yield page
    finally:
        context.close()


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


def _login(page, base_url: str, settings, role: str = "reviewer", password: str | None = None) -> None:
    page.goto(base_url + "/")
    page.fill("#login-username", getattr(settings, f"{role}_username"))
    page.fill("#login-password", password if password is not None else TEST_PASSWORDS[role])
    page.click("#login-submit")


def _login_ok(page, base_url: str, settings, role: str = "reviewer") -> None:
    _login(page, base_url, settings, role)
    page.wait_for_selector("#app-view:not([hidden])", timeout=10_000)
    page.wait_for_selector("#overview-stats .stat-card", timeout=10_000)


def _track_page_errors(page) -> tuple[list[str], list[str]]:
    page_errors: list[str] = []
    csp_errors: list[str] = []
    page.on("pageerror", lambda error: page_errors.append(str(error)))
    page.on(
        "console",
        lambda message: csp_errors.append(message.text)
        if message.type == "error" and "Content Security Policy" in message.text
        else None,
    )
    return page_errors, csp_errors


def test_browser_login_rejects_bad_password_and_accepts_valid_login(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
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
        assert page_errors == []
        assert csp_errors == []

        session_cookie = next(c for c in page.context.cookies() if c["name"] == "bouncer_session")
        assert session_cookie["httpOnly"] is True
        assert session_cookie["sameSite"] == "Strict"


def test_browser_loads_every_dashboard_section(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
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
        assert page_errors == []
        assert csp_errors == []


def test_browser_reviewer_approves_pending_request_and_executes_once(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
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
        page.wait_for_function(
            "(id) => !document.querySelector(`.approval-card[data-approval-id='${id}']`)",
            arg=pending["approval"]["id"],
            timeout=10_000,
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
        assert page_errors == []
        assert csp_errors == []


def test_browser_viewer_role_is_read_only(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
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
        assert page_errors == []
        assert csp_errors == []


def test_browser_mobile_layout_has_no_horizontal_overflow(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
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
        assert page_errors == []
        assert csp_errors == []


def test_browser_reviewer_denies_request_and_signs_out(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
    with _live_server(tmp_path) as (base_url, settings, app):
        pending = _pending_send(base_url, settings)
        _login_ok(page, base_url, settings, "reviewer")
        page.click('.nav-item[data-section="approvals"]')
        page.wait_for_selector(f'.approval-card[data-approval-id="{pending["approval"]["id"]}"]', timeout=10_000)

        page.click(".btn-deny")
        page.wait_for_selector("#toast:not([hidden])", timeout=10_000)
        assert "Denied" in page.inner_text("#toast")
        page.wait_for_function(
            "(id) => !document.querySelector(`.approval-card[data-approval-id='${id}']`)",
            arg=pending["approval"]["id"],
            timeout=10_000,
        )
        assert app.state.mock_email.outbox() == []
        assert "DENIED" in page.inner_text("#approvals-history")

        page.click("#logout-btn")
        page.wait_for_selector("#login-view:not([hidden])", timeout=10_000)
        assert page.locator("#app-view").is_hidden()
        assert "signed out" in page.inner_text("#login-error").lower()
        session_cookies = [c for c in page.context.cookies() if c["name"] == "bouncer_session" and c["value"]]
        assert session_cookies == []
        assert page_errors == []
        assert csp_errors == []


def test_browser_admin_toggles_agent_and_inspects_request(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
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
        page.wait_for_function("() => !document.querySelector('#detail-dialog').open", timeout=5_000)
        assert app.state.mock_email.outbox() == []
        assert page_errors == []
        assert csp_errors == []


def test_browser_security_headers_and_no_third_party_requests(page, tmp_path):
    page_errors, csp_errors = _track_page_errors(page)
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
