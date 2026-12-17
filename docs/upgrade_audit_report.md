# Upgrade Audit Report — Security Bouncer (Prompts 1–9)

Date: 2026-12-17
Scope: Incremental security upgrade of the existing project. No rebuild, no feature removal.
Backup taken before any change: `C:\Users\Lenovo\AppData\Local\Temp\security-bouncer-backup-20261216-094221.zip`

## 1. Final verification evidence

| Check | Command | Observed result |
| --- | --- | --- |
| Full test suite | `.\.venv\Scripts\python.exe -m pytest -q` | **157 passed, 3 warnings in 35.70s** |
| Lint | `.\.venv\Scripts\python.exe -m ruff check .` | **All checks passed!** |
| End-to-end demo | `.\.venv\Scripts\python.exe scripts\demo_scenario.py` | **PART A: 12/12 attack steps contained; DEMO PASSED** |
| Dependency pins | `pip list` | fastapi 0.124.4, starlette 0.49.3, uvicorn 0.34.2, pydantic 2.11.4, SQLAlchemy 2.0.41, pytest 8.3.5, httpx 0.28.1, playwright 1.51.0, ruff 0.11.7 |

The 3 warnings are upstream deprecations (Starlette `TestClient` `anyio.abc.BlockingPortal`; uvicorn/websockets shims during the live Playwright tests). The Playwright tests require `playwright install chromium` and skip cleanly when the browser binary is absent.

## 2. Status matrix

| # | Upgrade item | Status | Evidence |
| --- | --- | --- | --- |
| 1 | Starlette CVE-2025-62727 dependency fix, compatible pins, dev/lock files, Range regression tests | **PASS** | Starlette 0.49.3 + FastAPI 0.124.4 in `requirements.txt`; `requirements-dev.txt`, `requirements.lock.txt`; `tests/test_dependencies.py` (9 tests: FileResponse, StaticFiles, normal/invalid Range, ReDoS payload, version constraints); benchmark 6.72s → 0.0002s; OSV review in `docs/dependency_upgrade_report.md` |
| 1a | Remaining Starlette 1.x-only advisories | **PARTIAL** | Not fixed while pinned to the 0.49.x line FastAPI 0.124.x accepts. Documented and assessed in `docs/dependency_upgrade_report.md`; JSON-only API and request.form limits are not applicable. Requires a future FastAPI/Starlette major migration. |
| 2 | Approval bound to target snapshot (artifact ID + SHA-256), detect replacement/edit, execute exact reviewed target, regression tests | **PASS** | `request_handler._snapshot` computes SHA-256 from content; HMAC fingerprint includes `target_snapshot`; `_revalidate` compares fresh resolution; `_execute_authorized` has a last-moment `_targets_changed` guard; `tools/mock_files.py` has explicit `replace()` for swap simulation; `tests/test_toctou.py` (5 tests: unchanged/once, same-filename replacement, content edit with artifact trigger bypass, execution guard, missing target). HMAC-tamper tests updated to simulate a DB owner dropping triggers, and a dedicated trigger test was added. |
| 3 | Gateway-managed task context and conservative provenance | **PASS** | `security/task_context.py`, `task_contexts`/`task_artifact_access` tables, `X-Task-Context` handling, policy unions declared + gateway-resolved + task artifacts; `tests/test_task_context.py` (9 tests) |
| 4 | Content-level DLP for outbound email | **PASS (pattern rules)** / **PARTIAL (production-grade DLP)** | `security/dlp.py`, `config/dlp_policy.json`, policy integration; secrets block, confidential/PII/attachment rules escalate; no matched secret values stored in findings/audit; `tests/test_dlp.py` (6 tests). Not ML/entropy detection, not applied to non-email tools, bypassable by encoding/paraphrase. |
| 5 | HTTP/auth hardening: declared + chunked body cap, headers on all statuses, login/API rate limits, dummy PBKDF2, gated local-only docs, secure cookies in production | **PASS** | `gatekeeper/middleware.py` (pure ASGI), `security/rate_limit.py`, `main.py` wiring, `tests/test_hardening.py` (body/chunked 413, 500 headers, login/API 429, timing parity, production cookie requirement, 13 tests total) and `tests/test_auth.py` |
| 6 | Playwright dashboard tests | **PASS** | `tests/test_playwright_dashboard.py` (8 real Chromium tests inside pytest against a live Uvicorn server: bad/good login + cookie flags, all sections load, approve executes once, deny executes nothing, viewer read-only, admin disables agent + detail dialog, logout, mobile 390×844 no overflow, headers + no third-party requests + no CSP violations) |
| 6a | Legacy ad-hoc browser interactions (audit filter/search, artifact lineage clicks, request status filter, refresh, outbox view) | **NOT TESTED in Chromium** | API/dashboard equivalents exist in `tests/test_dashboard.py`; old external "53 checks" script is not in the repository and its claim was removed from docs. |
| 7 | Audit/DB improvements: recursive redaction, WAL, session cleanup, last_seen throttling, credential rotation, request state-history HMAC | **PASS** | `security/audit_logger.py` recursive redaction (+ nested test); `database/db.py` WAL pragma; `gatekeeper/agent_auth.py` rotation + `cleanup_sessions`; throttled `last_seen_at`; `security/state_history.py` HMAC per transition with tamper test; `tests/test_hardening.py` (rotation revokes sessions, cleanup, throttle, WAL) and `tests/test_task_context.py` (state history) |
| 8 | Mock-service conflicts, N+1 cleanup, lint | **PASS** | `tools/conflicts.py` + conflict checks in email/file/document mocks + 409 mapping; test for conflicting file ingest; `request_summaries` batched serializer + fixed-query-count regression test; `ruff check .` clean. |
| 9 | Final re-audit and documentation | **PARTIAL** | This matrix and evidence were produced, README/testing report/limitations/dependency report/interview guide updated. Limitation: this is a self-audit by the implementation agent, not an independent third-party assessor. `docs/architecture.md`, `docs/api.md` and `docs/database.md` were not fully rewritten for every new table/setting (see §5). |

Legend: **PASS** = implemented and exercised by executed tests; **PARTIAL** = delivered within a stated boundary or with a documented limitation; **FAIL** = expected control not working; **NOT TESTED** = not exercised (implementation may or may not exist).

No item in this round is **FAIL**.

## 3. Detailed prompt notes

### Prompt 1 — Dependency upgrade
- Confirmed GHSA-7f5h-v6xp-fcq8 / CVE-2025-62727 affected `<0.49.1`, fixed `0.49.1`.
- Chosen minimal compatible set: FastAPI 0.124.4 + Starlette 0.49.3. Jumping to Starlette 1.x would require a newer FastAPI line and a larger migration; documented instead of attempted.
- `requirements.txt` carries runtime pins only; dev tools moved to `requirements-dev.txt`; `requirements.lock.txt` records the tested environment.
- Regression tests reproduce the vulnerable `Range` parsing path (many leading zeros) plus normal/invalid ranges and FileResponse/StaticFiles behavior.

### Prompt 2 — TOCTOU approval protection
- `_snapshot` records `{artifact_id, sha256}` where `sha256` is computed from artifact content, not read from the stored hash column, so direct content edits are detected (tested by dropping the artifact update trigger in a test).
- The HMAC approval fingerprint includes the internally sorted snapshot. Revalidation re-resolves targets and compares snapshots.
- `_execute_authorized` performs one more `_targets_changed` check immediately before calling the executor. If targets changed (e.g., a filename was rebound after revalidation), the request is marked `blocked`, an audit event `tool.target_changed` is written, and HTTP 409 is returned.
- Filenames remain the agent-facing parameter, but an approval is never bound to a filename alone.

### Prompt 3 — Task context / provenance
- Task IDs are server-generated (`tsk_<hex>`), owned by one agent, closed/unknown contexts are rejected.
- Artifacts returned by executed tools are recorded to the task; subsequent policy evaluation unions declared, resolved and task artifacts, including conservatively tainted task artifacts. Policy reasons/flags cover missing task artifacts and tainted task context.
- This closes the "omit `input_artifact_ids`" omission for artifacts the gateway returned; it cannot observe influences that never passed through the gateway.

### Prompt 4 — DLP
- Rules in `config/dlp_policy.json`: private key, generic API keys, Google keys, bearer tokens, password assignments (decision BLOCK); SSN, email address, confidentiality markers for external recipients and restricted/confidential attachments (decision REQUIRE_APPROVAL). Card numbers use Luhn (in `security/dlp.py`).
- Findings store rule ID/field/severity/decision/description only; the matched value is not persisted. Audit assertions confirm the secret never appears in audit logs.
- DLP only scans `send_email` parameters and resolved artifacts. It is not a general DLP product.

### Prompt 5 — HTTP and authentication hardening
- Pure ASGI middleware (below Starlette's HTTP layer) enforces the body limit for declared `Content-Length` and streamed/chunked bodies, including requests that never reach route validation.
- Security headers are applied by the outermost ASGI middleware so 413/429/500 responses carry them too.
- Login and `/api/*` rate limits use bounded sliding-window dictionaries; `Retry-After` is returned with 429.
- Unknown-username logins perform dummy PBKDF2 work so timing does not distinguish unknown vs wrong-password in the tested scenario.
- `/docs`, `/redoc`, `/openapi.json` are disabled by default; when enabled they are localhost-only unless `BOUNCER_DOCS_ALLOW_REMOTE=true`, with a separate CSP that permits only the CDN assets those pages need.
- Session cookie is `HttpOnly`, `SameSite=Strict`; production configuration requires `BOUNCER_SESSION_COOKIE_SECURE=true`.

### Prompt 6 — Playwright
- Tests start the real app through `uvicorn.Server` in a worker thread on an ephemeral loopback port with an isolated temp SQLite DB per test, then drive Chromium headless.
- Browser prerequisite is documented; missing browser causes clean skips rather than false failures.
- Coverage gaps are listed in the matrix (6a).

### Prompt 7 — Audit / database
- Redaction now recurses through nested dictionaries and lists, truncates long values while keeping structured shape, and still redacts sensitive keys.
- File-backed SQLite selects WAL; verified by `journal_mode()` in tests.
- Request state transitions are stored with an HMAC; tampering is reported through `integrity_ok=false` on the request detail.
- Password rotation during startup identity sync re-hashes and revokes that user's sessions; expired sessions are revoked and old revoked rows purged per retention setting. Agent `last_seen_at` writes are throttled.

### Prompt 8 — Mock services / performance / lint
- Simulated service registries reject conflicting re-registration with `MockResourceConflict`, mapped to HTTP 409 at ingestion rather than silently replacing a resource.
- List serializers batch artifact/agent/approval lookups; a regression test asserts the SELECT count for `/api/v1/dashboard/requests` does not grow between 2 and 8 requests.
- Ruff passes with zero issues. Demo scenario remains green.

### Prompt 9 — Re-audit
- This report is the audit artefact. Honest limitation: it was performed by the same agent that completed the work; an external reviewer should re-run the commands in §1.

## 4. Files changed vs backup

Added:
- `requirements-dev.txt`, `requirements.lock.txt`
- `config/dlp_policy.json`
- `gatekeeper/middleware.py`
- `security/dlp.py`, `security/rate_limit.py`, `security/state_history.py`, `security/task_context.py`
- `tools/conflicts.py`
- `tests/test_dependencies.py`, `tests/test_dlp.py`, `tests/test_hardening.py`, `tests/test_playwright_dashboard.py`, `tests/test_task_context.py`, `tests/test_toctou.py`
- `docs/dependency_upgrade_report.md`, `docs/upgrade_audit_report.md`

Modified:
- `.env.example`, `README.md`, `requirements.txt`, `main.py`
- `database/db.py`, `database/models.py`
- `gatekeeper/agent_auth.py`, `gatekeeper/config.py`, `gatekeeper/request_handler.py`
- `security/approval_manager.py`, `security/audit_logger.py`, `security/policy_engine.py`, `security/provenance.py`, `security/serializers.py`
- `tools/mock_documents.py`, `tools/mock_email.py`, `tools/mock_files.py`
- `scripts/demo_scenario.py`
- `tests/conftest.py`, `tests/helpers.py`, `tests/test_approval.py`, `tests/test_dashboard.py`, `tests/test_gateway.py`, `tests/test_workflows.py`
- `docs/limitations.md`, `docs/security_testing_report.md`, `docs/interview_guide.md`

Removed: no application or test source files. (Only Python bytecode caches and generated logs differ.)

## 5. Residual risks, limitations and NOT TESTED items

1. **Dependency advisories beyond the fix**: Starlette 0.49.3 still has advisories fixed only in Starlette 1.x. FastAPI 0.124.x does not allow Starlette 1.x. Documented; not tested against Starlette 1.x. Mitigation relies on API being JSON-only and not using `request.form()`.
2. **Independent audit**: self-review only; no external penetration test was performed in this round.
3. **In-process rate limits**: sliding windows are per-process memory; not shared across workers and reset on restart. Not tested under multi-worker deployment.
4. **DLP scope**: pattern/regex and Luhn only, email only. Encoded, obfuscated or non-email exfiltration is NOT TESTED / not covered.
5. **Playwright gaps**: 8 browser tests pass; legacy interactions listed in row 6a are NOT TESTED in Chromium this round (covered only by TestClient/API tests).
6. **Database owner / compromised gateway**: an attacker who owns the DB file can drop triggers; content edits are caught by computed digests for approvals, but audit logs themselves are append-only via triggers, not hash-chained. An attacker with the HMAC key is out of scope.
7. **Task context**: covers only data observed by the gateway; model influence through other channels is not observable.
8. **Documentation drift**: `docs/architecture.md`, `docs/api.md`, `docs/database.md` and `docs/threat_model.md` pre-date several new tables/settings (DLP, task contexts, state history, middleware, new env vars). They remain useful for core design but were not fully rewritten; treat this report, README and `docs/dependency_upgrade_report.md` as the current state for the upgrade items.
9. **Playwright browser download**: tests depend on `playwright install chromium` (Chromium 134 / build 1161 for Playwright 1.51.0). On a machine without that browser they skip rather than fail.
