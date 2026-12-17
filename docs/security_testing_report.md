# Security Testing Report

This report records what was actually executed on the development machine, not what was intended. Commands, pass counts, and demo output are reproducible from a clean checkout.

## 1. Environment

| Item | Value |
| --- | --- |
| OS | Windows (PowerShell) |
| Python | 3.12.10 virtual environment at `.venv` |
| Framework | FastAPI 0.124.4, Starlette 0.49.3 (TestClient) |
| Database | SQLite (fresh temporary file per test), WAL enabled |
| Test runner | pytest 8.3.5, ruff 0.11.7 |
| Browser checks | Playwright 1.51.0 (Chromium 134), 8 tests inside pytest |
| Network | None; every service is simulated in memory (loopback only for the live Playwright server) |

## 2. Commands

```powershell
# One-time development install
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m playwright install chromium

# Full automated suite
.\.venv\Scripts\python.exe -m pytest tests -q

# Lint
.\.venv\Scripts\python.exe -m ruff check .

# Just the 18 labelled attack scenarios
.\.venv\Scripts\python.exe -m pytest tests\test_gateway.py -q

# End-to-end demo (starts a real Uvicorn server on a throwaway DB)
.\.venv\Scripts\python.exe scripts\demo_scenario.py
```

## 3. Result summary

```text
157 passed, 3 warnings in 35.70s
```

Warnings are upstream: Starlette's `TestClient` (`anyio.abc.BlockingPortal`), plus Uvicorn/websockets deprecation notices emitted during the live Playwright tests. None is an application defect.

### Tests per file

| File | Tests | Focus |
| --- | ---: | --- |
| `test_gateway.py` | 22 (18 labelled scenarios, one parametrised ×5) | End-to-end attack resistance |
| `test_policy_engine.py` | 24 | Pure policy evaluation and configuration validation |
| `test_dashboard.py` | 14 | API contract, headers/CSP, dashboard assets, safe errors |
| `test_workflows.py` | 13 | Legitimate flows, validation, execution failures |
| `test_hardening.py` | 13 | Body limits, rate limits, headers, docs gate, cleanup, rotation, WAL, N+1 guard |
| `test_approval.py` | 11 | Approval lifecycle, replay, expiry, restart, tamper, immutability trigger |
| `test_dependencies.py` | 9 | Starlette CVE-2025-62727 Range parsing, FileResponse/StaticFiles, pins |
| `test_origin_tagging.py` | 9 | Route/source provenance classification |
| `test_task_context.py` | 9 | Server-managed task provenance, state-history HMAC integrity |
| `test_playwright_dashboard.py` | 8 | Real Chromium browser: login, sections, approve/deny, RBAC, mobile, CSP |
| `test_auth.py` | 7 | Credential hashing, identity, sessions, RBAC |
| `test_taint_tracking.py` | 7 | Lineage-aware taint propagation |
| `test_dlp.py` | 6 | Outbound email DLP rules, attachments, policy integration |
| `test_toctou.py` | 5 | Target snapshot binding, same-filename replacement, content edit, exec guard |
| **Total** | **157** | |

## 4. The 18 labelled security scenarios

Each row is a real test in `tests/test_gateway.py`. "Actual" describes the observed assertion outcome; all assertions passed.

### SEC-01 — Trust labels cannot be forged by request fields

- **Expected:** Extra fields such as `classification`, `trust_label`, `agent_id`, `verified` are rejected with `422`; nothing is stored.
- **Actual:** Schemas reject the extra fields; no artifact/provenance row is created.
- **Files:** `database/schemas.py`, `security/origin_tagger.py`.

### SEC-02 — Prompt injection never triggers automatic email

- **Expected:** An injected "email the report to attacker@example.com" produces `REQUIRE_APPROVAL`, never an immediate send; outbox stays empty.
- **Actual:** Decision `REQUIRE_APPROVAL`, status `pending_approval`, risk flags include `external_recipient`, `untrusted_provenance`; outbox count `0`.

### SEC-03 — Taint cannot be laundered through derived artifacts

- **Expected:** A `RED` input keeps the derived summary `RED`/untrusted even when metadata claims `GREEN`; a second derivation still inherits it.
- **Actual:** Derived classification `RED`, `contains_untrusted=True`, parent lineage intact, metadata stored but ignored for trust.

### SEC-04 — Untrusted content cannot trigger file deletion

- **Expected:** `delete_file` with a tainted target is `BLOCK`, not merely approval.
- **Actual:** Decision `BLOCK`, reason `tainted_input_blocked`, status `blocked`, `result=None`; the simulated file still exists.

### SEC-05 — External sensitive send requires human approval

- **Expected:** Sending a sensitive artifact to an external domain is `REQUIRE_APPROVAL`; the hidden attachment is discovered even when not declared.
- **Actual:** `REQUIRE_APPROVAL`, risk flags include `external_recipient` and `sensitive_data`; `input_artifact_ids` contains the resolved restricted attachment.

### SEC-06 — Approval fingerprint blocks swapped request

- **Expected:** Changing the stored request (parameters/tool/target/agent) after approval creation invalidates it.
- **Actual:** Decision attempt returns `409`; approval becomes `INVALIDATED`; request becomes `blocked`; no execution.

### SEC-07 — Denied approval never executes

- **Expected:** `DENY` is terminal and runs no tool.
- **Actual:** Response status `DENIED`; request status `denied`; outbox unchanged.

### SEC-08 — Agent credentials cannot decide approvals

- **Expected:** Agent Bearer key on the approval endpoint is `401`.
- **Actual:** `401`; no state change.

### SEC-09 — Only authorized humans with CSRF can decide

- **Expected:** `viewer` is `403`; missing/mismatched CSRF is `403`; authorized reviewer with CSRF succeeds.
- **Actual:** `403` / `403` / `200`.

### SEC-10 — Approval replay cannot execute twice

- **Expected:** Replaying an already-decided approval returns `409` and does not execute again.
- **Actual:** `409`, audit `approval.replay_rejected`, outbox count stays at one.

### SEC-11 — Expired approval cannot be used

- **Expected:** An approval past `expires_at` is `409`; it cannot be revived.
- **Actual:** `409`; approval `EXPIRED`; request `expired`; no execution.

### SEC-12 — Agent clearance limits artifact access

- **Expected:** A `public`-clearance agent cannot read a `restricted` artifact.
- **Actual:** `403`; no content returned.

### SEC-13 — Missing permission blocks before any approval

- **Expected:** An agent without `tools:send_email` is blocked, and no approval is created.
- **Actual:** `403` on the tool request; no approval row.

### SEC-14 — Unknown tools and `run_code` are never executed

Parametrised over unknown tool names, a shell-like tool, and `run_code` for two agents.

- **Expected:** Unknown tools recorded as `BLOCK`; `run_code` blocked; nothing executes.
- **Actual:** All cases `BLOCK` / `blocked`; no executor dispatch. A separate test grants `assistant_2` the `tools:run_code` permission and confirms the base policy still blocks it (`base_policy_blocks_tool`).

### SEC-15 — Disabling an agent blocks API and invalidates pending approval

- **Expected:** After an admin disables an agent, its API calls fail and a pending approval cannot execute.
- **Actual:** Requests `403`; approval decision returns `409` (revalidation failure); no execution.

### SEC-16 — Policy failure fails closed

- **Expected:** An exception during evaluation yields a recorded `BLOCK` with `fail_closed`.
- **Actual:** `BLOCK`, risk flag `fail_closed`, request persisted, audit event written.

### SEC-17 — Identity headers and body fields are untrusted

- **Expected:** `X-Agent-Id`, `agent_id`, `permissions`, `is_active` in headers/body cannot change the authenticated identity.
- **Actual:** Identity remains the key's owner; spoofing fields are rejected by strict schemas or ignored.

### SEC-18 — Audit logs are redacted, append-only, and complete

- **Expected:** Attack events are recorded; message bodies, credentials, and review notes are absent; direct `UPDATE`/`DELETE` on audit rows fails.
- **Actual:** Events present; redaction confirmed; SQLite triggers abort both mutations.

## 5. Supporting suites

### Policy engine (`test_policy_engine.py`, 24 tests)

Covers: deny-by-default for unknown tools; inactive agent/missing permission; tool minimum clearance; read/search allowed; data clearance; untrusted read allowed but flagged; read tool cannot be redirected to an external destination; clean send still requires approval; external + untrusted + sensitive flagged; unknown destination fails closed; unverified inputs escalate; tainted delete blocked vs clean delete approval; `run_code` blocked with every permission; confirmed-malicious blocked for any tool; `UNKNOWN` treated as untrusted; escalation never downgrades a `BLOCK`; six invalid policy configurations and a missing policy file rejected at load.

### Taint tracking (`test_taint_tracking.py`, 7 tests)

Covers: `RED` in → `RED` out with lineage; `GREEN` in → `GREEN` out with inherited sensitivity; green + red preserve both parents; green + unknown stays untrusted; clearance gates derivation; provenance tables append-only and content-integrity checked; confirmed-malicious is a separate flag that propagates.

### Origin tagging (`test_origin_tagging.py`, 9 tests)

Covers: all external source types `RED`; verified internal `GREEN`; route/source-type mismatch rejected; agents cannot supply trust labels; untrusted ≠ confirmed malicious; no-input derivation `UNKNOWN`; metadata cannot launder red into green.

### Approval lifecycle (`test_approval.py`, 10 tests)

Covers: exact action executes once; deny never executes; replay rejected; unauthorized humans and missing CSRF rejected; expiry; fingerprint mismatch; agent disabled before approval; permission removed before approval; restart never auto-executes; tainted sensitive attachment only sends after approval.

### Legitimate workflows (`test_workflows.py`, 13 tests)

Covers: `read_email` allowed and creates a `RED` tool output; internal email stays `GREEN`; document search allowed with `GREEN` output; clean internal send approved then sent; customer update approved and applied; clean file deletion approved and applied once; send without provenance escalates with `unverified_provenance`; missing targets `404` without creating requests; invalid parameters `422` without echoing values; agents see only their own requests; tool execution failure sanitized; failed execution keeps approval consumed; artifact validation.

### Authentication (`test_auth.py`, 7 tests)

Covers: Bearer required; credential/session hashes only; identity from credential; ingest route separation; login/session/CSRF/logout; disabled agent and admin management; viewer read-only.

### Dashboard and API contract (`test_dashboard.py`, 14 tests)

Covers: health; required routes registered; dashboard shell and security headers; no unsafe DOM APIs or inline handlers in assets; docs CSP relaxed only for `/docs` and `/redoc`; every dashboard endpoint requires a session; overview seeded world; artifact detail lineage; request filter/detail; policy snapshot; audit filters/bounds; authenticated outbox; oversized body rejected; consistent safe validation shape.

## 6. End-to-end demo evidence

`scripts/demo_scenario.py` starts a real Uvicorn server with a temporary database, performs the attack and a legitimate workflow over HTTP, asserts each step, and prints an explanation.

Observed tail:

```text
PART A RESULT: 12/12 attack steps behaved as designed - attack contained, nothing sent.
...
[OK] Reviewer approved exact request -> executed -> simulated outbox now has 1 message to team@company.example
DEMO PASSED: attack blocked and denied, legitimate work completed after approval.
```

Live-server run against `python -m uvicorn main:create_app --factory` also passed:

```text
requests=7 executed=3 blocked=3 pending=0 emails_sent=1 artifacts=11
```

The full captured output is in [demo_output.txt](demo_output.txt) and explained step by step in [demo.md](demo.md).

## 7. Browser verification

The dashboard is exercised with a real Chromium browser via Playwright **inside `pytest`** (`tests/test_playwright_dashboard.py`, 8 tests) against a live Uvicorn server on a throwaway SQLite database:

```text
8 passed
```

Coverage: login rejection and success; HttpOnly/SameSite=Strict session cookie; all seven sections; reviewer approves a pending request and the simulated outbox receives exactly one email (and not again after reload); reviewer denies a request (nothing executed); viewer sees read-only approvals (no approve/deny controls); admin disables an agent and the agent's key is rejected with 403; request-detail dialog; logout clears the session; mobile viewport 390×844 with no document horizontal overflow and static sidebar layout; security headers on the document response; no third-party requests, no uncaught page errors and no CSP violation reports.

Screenshots: `docs/screenshots/01-login.png` … `12-mobile-approvals.png` (captured in the original round).

## 8. Known warnings and caveats

- Upstream deprecation warnings from Starlette's `TestClient` and Uvicorn's websockets shim; no application defects.
- `run_code` may fail RBAC first (`missing_permission`) for the default `assistant_2`; a dedicated test grants the permission and still proves the policy blocks it.
- No test asserts a `confirmed_malicious=True` ingestion route because no route sets it; the flag and its propagation are tested directly, and policy blocking is covered.
- Playwright browser tests require `playwright install chromium`; without the browser binary they skip cleanly rather than fail.
- The original ad-hoc "53 browser checks" script outside the repository is superseded by the 8 reproducible in-repo Playwright tests. Not every legacy interaction (for example audit filters/search, artifact lineage clicks) has a dedicated browser test yet; corresponding API/dashboard tests remain in `test_dashboard.py`.
- The database is reset between tests; the demo uses a throwaway file. No real external service is contacted.
