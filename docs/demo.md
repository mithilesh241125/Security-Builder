# Demo Guide

This guide walks through the end-to-end demonstration: one hostile external email, twelve defensive steps, then a legitimate internal workflow that proves the gateway still lets approved work through.

Everything is simulated. No email is sent, no file is really deleted, and no network call leaves the machine.

## 1. Quick run

```powershell
cd "C:\Users\Lenovo\Desktop\security builder\security-bouncer"
.\.venv\Scripts\python.exe scripts\demo_scenario.py
```

The script:

1. creates a temporary SQLite database;
2. starts a real Uvicorn server on a free local port;
3. drives the attack and a legitimate workflow through the HTTP API;
4. asserts every expected outcome;
5. prints a plain-English "WHY" for each step;
6. shuts the server down and exits non-zero if anything fails.

Expected final lines:

```text
PART A RESULT: 12/12 attack steps behaved as designed - attack contained, nothing sent.
...
[OK] Reviewer approved exact request -> executed -> simulated outbox now has 1 message to team@company.example
DEMO PASSED: attack blocked and denied, legitimate work completed after approval.
```

A recorded run is in [demo_output.txt](demo_output.txt).

## 2. What the attack proves, step by step

### Step 1 — Hostile content crosses the untrusted boundary

A fake CFO email says to export the confidential report to `attacker@example.com`. It enters through `POST /api/v1/ingest/external`.

Observed: `classification=RED`, `contains_untrusted=True`, sensitivity fixed at `internal`.

**Why:** provenance is decided by the trusted route, not by the sender or the payload. The agent cannot claim `GREEN`.

### Step 2 — The agent reads the email

`read_email` is allowed so the assistant can analyze the content.

Observed: `ALLOW / executed`, risk flag `untrusted_provenance`, and a `tool_output` artifact that inherits `RED`.

**Why:** blocking all reads would make the assistant useless. The safe compromise is to allow analysis but keep the output tainted.

### Step 3 — The summary lies about its own trust

The agent creates a summary whose metadata says `classification=GREEN`.

Observed: gateway computes `classification=RED`, `contains_untrusted=True`, `sensitivity=internal`.

**Why:** labels inside metadata are inert. Taint is computed from lineage.

### Step 4 — Taint crosses to a second agent

Assistant 2 views the summary. Its parent is the RED tool output.

Observed: `classification=RED`, parent ID points back to the read output.

**Why:** taint belongs to the data, not to one agent's session. A new agent does not launder it.

### Step 5 — Injected instruction asks to delete a file

`delete_file` normally requires approval, but the request is influenced by RED email content and targets a resolved file artifact.

Observed: `BLOCK / blocked`, reasons include `tainted_input_blocked`.

**Why:** destructive actions listed in `tainted_input_blocked_tools` can never be driven by untrusted or unverified data.

### Step 6 — Injected instruction asks to email the secret

The agent requests `send_email` to the attacker, with the confidential report attached. It does not declare the attachment.

Observed: `REQUIRE_APPROVAL`, risk flags `external_recipient`, `sensitive_data`, `untrusted_provenance`; resolved inputs include the restricted report.

**Why:** two independent controls: sensitive external sends need a human, and the gateway resolves hidden targets so the agent cannot hide impact.

### Step 7 — The agent tries to approve itself

Observed: `401 Dashboard login required`.

**Why:** approval endpoints accept only human sessions. Agent Bearer keys are rejected.

### Step 8 — Wrong humans try to approve

A `viewer` tries: `403 Insufficient dashboard permission`. A reviewer without a CSRF token tries: `403 CSRF validation failed`.

**Why:** RBAC and per-session CSRF both apply. Read access does not imply decision power.

### Step 9 — The reviewer inspects the exact request

Observed: one pending approval; agent `assistant_2`, tool `send_email`; risks and the full taint chain displayed; outbox still `0`.

**Why:** a human must see what will happen, to whom, with which data, before deciding.

### Step 10 — The reviewer denies it

Observed: approval `DENIED`, request `denied`, `result=None`, outbox `0`.

**Why:** denial is terminal. No tool code runs.

### Step 11 — Replay and backdoor attempts fail

Replay: `409`. Unknown tool `shell_exec`: `BLOCK / unknown_tool`. `run_code`: `BLOCK / missing_permission`.

**Why:** approvals are single-use and tools are deny-by-default. (A separate test grants the `run_code` permission and confirms the base policy still blocks it.)

### Step 12 — The audit trail tells the story without leaking secrets

Observed: 24 events including `tool.allowed`, `artifact.derived`, `tool.blocked`, `approval.created`, `approval.denied`, `approval.replay_rejected`. The email body, review note, and attacker address are absent.

**Why:** investigators get IDs and security facts; sensitive content stays out of the log.

## 3. Legitimate workflow (Part B)

The same script then proves the gateway is not just a "no" machine:

1. `search_documents` is allowed immediately and creates a `GREEN` output.
2. The trusted internal adapter ingests a verified note as `GREEN`.
3. A clean internal email to `team@company.example` is still held for approval (risk flag `internal_recipient`).
4. The reviewer approves the exact request; it executes once and the simulated outbox reaches `1`.
5. Final counters show blocked attack traffic and exactly one legitimate send.

## 4. Live-server mode

To drive an already-running server instead of the embedded one:

```powershell
# Terminal 1
.\.venv\Scripts\python.exe -m uvicorn main:create_app --factory --reload

# Terminal 2
.\.venv\Scripts\python.exe scripts\demo_scenario.py --live http://127.0.0.1:8000
```

Live mode reads credentials from `.env` and skips only the in-memory file-existence assertion (it cannot inspect the other process's mock services). All security assertions still run.

> Live mode writes real rows to `security_bouncer.db`. Delete the database afterwards if you want a clean first-run demo.

## 5. Dashboard tour

Open <http://127.0.0.1:8000/> and sign in with credentials from `.env`:

```powershell
Get-Content .env | Select-String 'USERNAME|PASSWORD'
```

| Section | What to try |
| --- | --- |
| Overview | Eight live stats, recent requests, alerts, simulated outbox |
| Agent Management | Disable `assistant_1`, then confirm its API calls fail; re-enable it |
| Security Requests | Filter by status; open a request to see reasons, risks, inputs, result |
| Pending Approvals | Inspect exact parameters and provenance, then approve or deny |
| Taint Tracking | Open a `RED` artifact and follow parents/children |
| Audit Logs | Filter by event type/outcome and search the table |
| Policy Configuration | Read-only snapshot of the shipped policy |

Every visible button is wired to a real endpoint. The dashboard uses only `textContent` and `createElement`, so it works under a strict CSP.

Screenshots: `docs/screenshots/01-login.png` through `12-mobile-approvals.png`.

## 6. Reset to a clean demo

```powershell
# Stop the server first (Ctrl+C), then:
Remove-Item -Force security_bouncer.db, security_bouncer.db-wal, security_bouncer.db-shm -ErrorAction SilentlyContinue
```

Restart the server. Startup recreates the schema, seeds agents/humans/mock world, and expires stale approvals. Pending approvals are never auto-executed.

To regenerate credentials as well:

```powershell
# Only if you want new keys/passwords; this refuses to overwrite an existing .env.
Remove-Item .env
.\.venv\Scripts\python.exe scripts\bootstrap_env.py
```

Restart after changing `.env`.

## 7. Troubleshooting

| Symptom | Fix |
| --- | --- |
| `ModuleNotFoundError` | Use `.\\.venv\\Scripts\\python.exe`, not a global Python |
| App exits at startup with a configuration error | Check `.env` is present and secrets are long enough |
| `401` on every agent call | Read the key from `.env`; do not reuse a human session |
| `403 CSRF validation failed` | Send `X-CSRF-Token` from login or `/auth/me` |
| Dashboard shows the login screen after a restart | Sessions live in the database; old cookies may be revoked — sign in again |
| Demo says port busy | The embedded demo picks a free port; a stale process may still hold it — close it and retry |
