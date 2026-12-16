# Architecture

This document explains how Security Bouncer is put together, why each boundary exists, and what happens on the wire. It is written to be readable without prior security background, while still naming the concepts precisely.

## 1. Design goals

1. **Do not trust the model.** An AI agent may be prompt-injected, confused, or actively malicious. Security decisions must live outside the model.
2. **Track data, not conversations.** Taint belongs to an artifact and its lineage, so it survives summaries, hand-offs between agents, and process restarts.
3. **Deny by default.** Unknown tools, missing permissions, failed policy evaluation, and unverifiable destinations all resolve to `BLOCK`.
4. **Make high-impact actions human-gated.** Sending email, deleting files, and changing customer records always need an authorised human.
5. **Bind approval to the exact action.** A human approves one immutable request, not a vague intent.
6. **Fail closed and leave evidence.** Every request, including blocked ones, is recorded; internal errors produce a safe failure and an audit event.
7. **Keep the demo honest.** No real email, file system deletion, or external network access. No claim that prompt injection is prevented.

Non-goals: model alignment, prompt sanitisation as a primary control, a production DLP engine, malware scanning, sandboxing arbitrary code, or multi-tenant isolation.

## 2. Component map

```mermaid
flowchart TB
    subgraph Clients
        AG[AI agents / source adapters<br/>Bearer API key]
        HU[Humans<br/>dashboard session + CSRF]
    end

    subgraph "FastAPI application"
        MW[Security middleware<br/>CSP, headers, body limit]
        AUTH[Authentication dependencies<br/>agent key hash lookup / session lookup]
        ROUTES[API routes]
        HANDLER[RequestHandler<br/>orchestration]
        PDP[PolicyEngine<br/>pure, deterministic]
        PROV[ProvenanceService]
        TAINT[TaintTracker]
        APPR[ApprovalManager]
        EXEC[ToolExecutor<br/>allowlist]
        AUDIT[AuditLogger]
        SER[Serializers]
    end

    subgraph Storage
        DB[(SQLite<br/>agents, users, sessions,<br/>artifacts, lineage,<br/>requests, approvals, audit)]
        POLICY[config/policies.json]
    end

    subgraph "In-memory simulations"
        MAIL[MockEmailService]
        FILES[MockFileService]
        DOCS[MockDocumentService]
        CRM[MockCompanyDB]
    end

    AG --> MW --> AUTH --> ROUTES
    HU --> MW --> AUTH --> ROUTES
    ROUTES --> HANDLER
    HANDLER --> PROV & TAINT & PDP & APPR & EXEC & AUDIT
    PDP --> POLICY
    PROV & TAINT & APPR & EXEC & AUDIT --> DB
    EXEC --> MAIL & FILES & DOCS & CRM
    HANDLER --> SER
    SER --> ROUTES
```

Key modules:

| Module | Responsibility |
| --- | --- |
| `main.py` | App factory, route definitions, middleware, exception shapes, static dashboard, OpenAPI |
| `gatekeeper/config.py` | Environment parsing and safety validation; no usable secret defaults |
| `gatekeeper/agent_auth.py` | API-key hashing, identity lookup, human login/session/CSRF, RBAC dependencies |
| `gatekeeper/request_handler.py` | The only orchestration path for ingestion, artifact creation, tool decisions, approvals |
| `gatekeeper/tool_executor.py` | Validates parameters, resolves hidden targets, executes only allowlisted tools |
| `security/origin_tagger.py` | Maps trusted route + allowed source type to `GREEN`/`RED`/`UNKNOWN`; sensitivity ordering |
| `security/taint_tracker.py` | Computes classification, untrusted flags, malicious propagation, max sensitivity, lineage |
| `security/provenance.py` | Persists source records and artifacts, hashes content, reads lineage |
| `security/policy_engine.py` | Validates the policy document and evaluates requests; escalation only |
| `security/approval_manager.py` | Fingerprints, TTL, expiry sweeps, atomic state transitions |
| `security/audit_logger.py` | Redacts details and writes structured audit rows |
| `security/serializers.py` | Stable response shapes; omits secrets |
| `database/db.py` | Engine, sessions, SQLite WAL/foreign keys, append-only triggers |
| `database/bootstrap.py` | Seed identities, simulated world, restart recovery |
| `tools/*` | In-memory mock services with no external side effects |

## 3. Trust boundaries

```mermaid
flowchart LR
    subgraph B1["Boundary 1: untrusted content"]
        EXT[External email/web/doc]
    end
    subgraph B2["Boundary 2: AI agent"]
        LLM[LLM + agent runtime<br/>can be prompt-injected]
    end
    subgraph B3["Boundary 3: gateway"]
        GW[Security Bouncer]
    end
    subgraph B4["Boundary 4: human plane"]
        HUMAN[Authenticated reviewer]
    end
    subgraph B5["Boundary 5: simulated tools"]
        TOOLS[Email / files / docs / CRM]
    end

    EXT -->|trusted ingest route| GW
    LLM -->|Bearer key + request| GW
    GW -->|only after policy/approval| TOOLS
    HUMAN -->|session + CSRF| GW
```

- Crossing **Boundary 1** is the only way external data enters. The route, not the payload, decides `RED`.
- Crossing **Boundary 2** requires an agent key. The key maps to a database identity; any `agent_id` in the request body is rejected by strict Pydantic models.
- Crossing **Boundary 3** is centralized. Agents do not hold the mock services, and only `ToolExecutor` can call them.
- Crossing **Boundary 4** requires a human session with the right permission and a per-session CSRF token for mutations.
- Crossing **Boundary 5** happens only after an `ALLOW` decision or a successful approval and revalidation.

## 4. Provenance and taint model

### Labels

| Label | Meaning | How it is produced |
| --- | --- | --- |
| `GREEN` | Authenticated internal source | `POST /api/v1/ingest/internal` by an identity with `ingest:internal`, using an allowed internal source type |
| `RED` | Untrusted external source | `POST /api/v1/ingest/external` using an allowed external source type |
| `UNKNOWN` | Provenance cannot be verified | Derived artifact with zero declared inputs |

The source classification is computed by `origin_tagger.classify_source(route, source_type)`. Pydantic rejects extra fields, so a request cannot include `classification`, `trust_label`, `agent_id`, or `verified`. A derived artifact's metadata may contain anything, but it is stored as inert metadata and never consulted for trust.

External ingestion always fixes sensitivity at `internal`. Internal ingestion may choose `public`, `internal`, `confidential`, or `restricted`.

### Derivation rules

For a derived artifact with inputs:

- classification = worst input label (`RED` > `UNKNOWN` > `GREEN`);
- `contains_untrusted` = true if any input is `RED`/`UNKNOWN`/untrusted;
- sensitivity = maximum input sensitivity (`restricted` > `confidential` > `internal` > `public`);
- `contains_confirmed_malicious` = true if any input is confirmed malicious or contains confirmed malicious content;
- every input edge is written to `artifact_lineage`, preserving **all** inputs, not just the worst one.

With no inputs:

- classification = `UNKNOWN`;
- `contains_untrusted` = true;
- sensitivity = `public`;
- the artifact is treated as unverifiable and escalates non-read tools.

Taint is artifact-level. It does **not** mark an entire agent session; the same agent can handle clean and tainted artifacts, and each action is judged by the artifacts it references.

### Target discovery

An agent could try to hide a target by omitting it from `input_artifact_ids`. The gateway resolves trusted targets through the mock services:

- `read_email` → message artifact;
- `send_email` with `attachment` → file artifact;
- `delete_file` → file artifact;
- `update_customer_record` → existence check (no artifact target).

Resolved IDs are added to the declared input IDs before policy evaluation. The request stores the union, and the dashboard shows the full set.

## 5. Tool request lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant G as Gateway
    participant DB as SQLite
    participant P as Policy engine
    participant H as Human
    participant X as Executor / mocks

    A->>G: POST /tool-requests (Bearer key)
    G->>G: Authenticate key hash, look up agent identity
    G->>G: Strict schema + tool parameter validation
    G->>X: Resolve hidden targets (message, attachment, file)
    X-->>G: Target artifact IDs
    G->>DB: Load all input artifacts + provenance facts
    G->>P: evaluate(agent, tool, destination, artifacts)
    P-->>G: decision + reasons + risk flags
    alt BLOCK
        G->>DB: Persist request (blocked) + audit
        G-->>A: 201 {decision: BLOCK, status: blocked, result: null}
    else ALLOW
        G->>X: Execute allowlisted tool
        X->>DB: Create tool_output artifact with lineage
        G->>DB: Persist request (executed) + audit
        G-->>A: 201 {decision: ALLOW, status: executed, result}
    else REQUIRE_APPROVAL
        G->>DB: Persist request + PENDING approval (HMAC fingerprint, TTL)
        G->>DB: Audit approval.created
        G-->>A: 201 {decision: REQUIRE_APPROVAL, status: pending_approval}
        H->>G: POST /approvals/{id}/decision (session + CSRF)
        G->>G: Permission + CSRF + TTL + fingerprint checks
        G->>G: Revalidate agent, parameters, targets, artifacts, policy
        alt APPROVE and valid
            G->>DB: Atomic PENDING -> APPROVED, consumed_at
            G->>X: Execute the stored request once
            G->>DB: Persist execution result + audits
            G-->>H: 200 {status: APPROVED, request: executed}
        else DENY
            G->>DB: PENDING -> DENIED, request denied + audit
            G-->>H: 200 {status: DENIED, request: denied}
        else expired / tampered / revalidation failed
            G->>DB: PENDING -> EXPIRED/INVALIDATED, request blocked/expired
            G-->>H: 409
        end
    end
```

Statuses used by `ToolRequest.status`:

`evaluating` → `blocked` | `pending_approval` → (`executed` | `denied` | `expired` | `failed`) | `authorized` → `executed` | `failed`.

`ALLOW` executes immediately only for low-impact tools (`read_email`, `search_documents`). High-impact tools cannot have a base `ALLOW` decision; the policy model rejects that at startup.

## 6. Policy decision point

The policy engine is pure and deterministic. It takes facts, not ORM objects:

```python
EvaluationContext(
    agent=ActorFact(id, is_active, clearance, permissions),
    tool_name="send_email",
    destination_type="external",
    destination="attacker@example.com",
    artifacts=(ArtifactFact(...), ...),
    unverified_inputs=False,
)
```

It returns a `PolicyResult(decision, reasons, risk_flags)`.

### Evaluation order

1. **Unknown tool** → `BLOCK`.
2. **Agent inactive** → `BLOCK`.
3. **Missing RBAC permission** → `BLOCK`.
4. **Insufficient agent clearance for the tool** → `BLOCK`.
5. **Base policy** contributes `ALLOW`, `REQUIRE_APPROVAL`, or `BLOCK`.
6. **No inputs for send/update** → `unverified_provenance`, escalate to approval.
7. **Per-artifact facts**:
   - confirmed malicious → `BLOCK`;
   - not `GREEN` / contains untrusted → untrusted flag;
   - `UNKNOWN` → unknown flag;
   - agent clearance below artifact sensitivity → `BLOCK`;
   - `confidential`/`restricted` → `sensitive_data`.
8. **Untrusted influence**:
   - `delete_file` → `BLOCK` (`tainted_input_blocked`);
   - read tools → allowed, reason `untrusted_input_read_only` (the output stays tainted);
   - any other tool → escalate to `REQUIRE_APPROVAL`.
9. **Email destination**:
   - external domain → `external_recipient`, approval;
   - internal domain → `internal_recipient`;
   - unknown → `BLOCK`;
   - sensitive data → approval reason.
10. **Approval-required tools** (`send_email`, `update_customer_record`) → approval.
11. **Read tools must return only to the requesting agent** (`destination_type == "agent"`), otherwise `BLOCK`.

### Escalation lattice

```
ALLOW  <  REQUIRE_APPROVAL  <  BLOCK
```

`escalate()` only raises the decision. No contextual rule can make a decision more permissive. The engine also adds reason codes for allowed decisions so the audit trail explains *why* an action was allowed.

### Fail closed

`RequestHandler` wraps `policy_engine.evaluate` in `try/except Exception`. Any exception produces:

```json
{
  "decision": "BLOCK",
  "reasons": [{"code": "policy_evaluation_failed", "message": "Policy evaluation failed; the request was blocked as a precaution."}],
  "risk_flags": ["fail_closed"]
}
```

An invalid or missing policy file stops startup (`PolicyConfigurationError`). `default_decision` must remain `BLOCK`.

## 7. Approval state machine

```mermaid
stateDiagram-v2
    [*] --> PENDING: policy REQUIRE_APPROVAL
    PENDING --> APPROVED: authorised human + valid fingerprint + revalidation
    PENDING --> DENIED: authorised human chooses DENY
    PENDING --> EXPIRED: TTL passed (decision attempt or startup sweep)
    PENDING --> INVALIDATED: fingerprint mismatch / revalidation failure
    APPROVED --> [*]: exact request executed once; consumed_at set
    DENIED --> [*]: nothing executed
    EXPIRED --> [*]
    INVALIDATED --> [*]: request blocked
```

Properties:

- **Fingerprint**: `HMAC-SHA256(key, canonical JSON of {request_id, agent_id, tool_name, parameters, sorted input IDs})`. The key is `BOUNCER_APPROVAL_HMAC_KEY`; it is never stored in SQLite.
- **Single use**: transitions use `UPDATE ... WHERE id = ? AND status = 'PENDING'`. A second decision affects zero rows and returns `409`.
- **Concurrency**: an application-level re-entrant lock serialises decisions in the single-process demo; the conditional update still protects the database invariant.
- **Expiry**: checked on decision and at startup. Startup only expires; it never resumes execution.
- **Revalidation before execution**: agent still active, permissions/clearance still sufficient, parameters unchanged, targets still exist, artifacts unchanged, fresh policy result is not `BLOCK`.
- **Execution failure**: approval remains `APPROVED` and consumed; the request becomes `failed`. It cannot be retried by re-approving.
- **Denial**: terminal. No tool code runs.

## 8. Human authentication and authorization

- Passwords are hashed with PBKDF2-HMAC-SHA256 and a per-user random salt; iteration count comes from `BOUNCER_PASSWORD_ITERATIONS`.
- A successful login creates a random opaque token; only its SHA-256 hash is stored in `human_sessions`.
- The raw token is sent as an `HttpOnly`, `SameSite=Strict` cookie (`bouncer_session`), with `Secure` controlled by configuration.
- Each session has its own CSRF token, returned by login and `/auth/me`. All human mutations require `X-CSRF-Token`.
- Role permissions:
  - `admin`: `dashboard:read`, `approvals:decide`, `agents:manage`, `audit:read`
  - `reviewer`: `dashboard:read`, `approvals:decide`, `audit:read`
  - `viewer`: `dashboard:read`, `audit:read`
- Agent Bearer credentials are never accepted on human endpoints. The dependency used by approval routes requires a human session, not an agent key.

## 9. Tool executor isolation

Only `ToolExecutor.execute` can operate the simulated services. It:

1. refuses tools outside `ALLOWED_TOOLS`;
2. re-validates canonical parameters with a strict Pydantic model (`extra="forbid"`);
3. dispatches to a small private method for each tool;
4. creates `tool_output` artifacts for read operations with correct lineage;
5. raises `ToolExecutionError` on a safe failure.

`run_code` has a parameter schema so the policy engine can evaluate it cleanly, but it is deliberately absent from `ALLOWED_TOOLS` and has no implementation. There is no `eval`, `exec`, subprocess, or shell path.

## 10. Audit and redaction

`AuditLogger.log` writes a row with `event_type`, `outcome`, `severity`, `actor_type`, `actor_id`, optional resource/correlation IDs, and `details`.

Before storage, details keys containing any of `password`, `secret`, `token`, `api_key`, `content`, `body`, `note`, `code`, or `authorization` are replaced with `[redacted]` (case-insensitive). Strings are truncated (200 chars for scalars, 100 for list items), lists are capped at 20 entries, and nested structured values become `[structured]`.

Artifact content and review notes are therefore not copied into the audit log. Review notes remain on the approval row for the dashboard's approval history, which is a deliberate, permissioned exception.

SQLite triggers installed at database creation reject `UPDATE` and `DELETE` on `artifacts`, `provenance_sources`, `artifact_lineage`, and `audit_logs`. This makes accidental or application-level tampering fail loudly. It is not a cryptographic guarantee against a database owner.

Content integrity is separate: every artifact stores `content_sha256`, and the dashboard compares it on read. An out-of-band edit to the content is visible as `integrity_ok: false`.

## 11. Security headers and dashboard

- Strict CSP for all app pages: `default-src 'self'`, `script-src 'self'`, no `unsafe-inline`, no `unsafe-eval`, `object-src 'none'`, `frame-ancestors 'none'`.
- `/docs` and `/redoc` get a relaxed CSP only because Swagger UI uses a CDN; the rest of the app keeps the strict policy.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, COOP/CORP, and `Cache-Control: no-store`.
- Request bodies over 1.5 MB get `413` before processing.
- The dashboard builds all dynamic DOM with `document.createElement` and `textContent`. There is no `innerHTML`, no inline event handler, no `eval`, and no third-party assets.
- The dashboard is served as static files; all data comes from authenticated JSON endpoints.

## 12. Failure behaviour summary

| Failure | Behaviour |
| --- | --- |
| Missing/weak startup secret | App refuses to start |
| Invalid policy file | App refuses to start |
| Invalid request body | `422` with safe field errors, input values not echoed |
| Bad/missing agent key | `401` |
| Disabled agent / missing permission / low clearance | `403` |
| Missing artifact, message, file, customer | `404`; no request/approval created |
| Unknown tool | Recorded request with `BLOCK` |
| Policy evaluation exception | Recorded request with `BLOCK`, `fail_closed` |
| Tool execution exception | `500` with `"Tool execution failed safely"`, request `failed`, audit `tool.failed` |
| Approval already decided/expired/tampered | `409` |
| Oversized body | `413` |
| Restart with pending approvals | Expire stale ones; never auto-execute |

## 13. Why these choices

- **Artifact-level taint** instead of session labels: agents legitimately mix clean and untrusted content. Session taint would either over-block ordinary work or be trivially laundered by a new session. Artifact lineage survives hand-offs and is auditable.
- **Route-derived provenance** instead of payload labels: any label supplied by an agent is attacker-controlled. The route and the authenticated source adapter are trusted infrastructure.
- **A deterministic PDP** instead of LLM-based judging: policy must be testable, explainable, and reproducible. An LLM judge could itself be injected.
- **Approval fingerprints** instead of "agent said X, human approved X": the human approves the exact stored parameters and target artifacts. Database or TOCTOU tampering invalidates the approval.
- **Read-only tools allowed on tainted input**: if reading external content always required approval, the system would be unusable. The safe compromise is to allow analysis, keep the result tainted, and gate every side effect.
- **No tool access in agent code**: the agent only ever sees HTTP responses. The executor is the single choke point, which is easy to audit and test.
