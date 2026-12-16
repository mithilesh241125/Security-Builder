# Database Design

The database is the system of record for identities, sessions, provenance, lineage, tool requests, approvals, and audit events. The lab uses SQLite; the schema and access patterns are deliberately portable to PostgreSQL for a production build.

Default location: `sqlite:///./security_bouncer.db` (set by `BOUNCER_DATABASE_URL`). The file is created and seeded on first startup.

## 1. Entity-relationship diagram

```mermaid
erDiagram
    AGENTS {
        string id PK
        string name
        string role
        string identity_type
        string clearance
        string api_key_hash UK
        json permissions
        bool is_active
        datetime created_at
        datetime last_seen_at
    }

    HUMAN_USERS {
        int id PK
        string username UK
        string display_name
        string password_hash
        string role
        bool is_active
        datetime created_at
        datetime last_login_at
    }

    HUMAN_SESSIONS {
        string token_hash PK
        int user_id FK
        string csrf_token
        datetime created_at
        datetime expires_at
        datetime revoked_at
    }

    PROVENANCE_SOURCES {
        int id PK
        string source_type
        string classification
        bool verified
        string origin_agent_id FK
        string source_identifier
        datetime captured_at
        json details
    }

    ARTIFACTS {
        string id PK
        string artifact_type
        string title
        text content
        string content_sha256
        string classification
        bool contains_untrusted
        bool confirmed_malicious
        bool contains_confirmed_malicious
        string sensitivity
        string source_type
        string created_by_agent_id FK
        int provenance_source_id FK
        datetime created_at
        json metadata
    }

    ARTIFACT_LINEAGE {
        int id PK
        string parent_artifact_id FK
        string child_artifact_id FK
        string relationship_type
        datetime created_at
    }

    TOOL_REQUESTS {
        string id PK
        string agent_id FK
        string tool_name
        json parameters
        json input_artifact_ids
        string destination
        string destination_type
        string policy_decision
        string status
        json reasons
        json risk_flags
        json result
        datetime created_at
        datetime decided_at
        datetime executed_at
    }

    APPROVALS {
        string id PK
        string tool_request_id FK,UK
        string status
        string request_fingerprint
        datetime created_at
        datetime expires_at
        int decided_by_user_id FK
        string decided_by_username
        datetime decided_at
        datetime consumed_at
        string decision_note
    }

    AUDIT_LOGS {
        int id PK
        datetime timestamp
        string event_type
        string outcome
        string severity
        string actor_type
        string actor_id
        string resource_type
        string resource_id
        string correlation_id
        json details
    }

    HUMAN_USERS ||--o{ HUMAN_SESSIONS : has
    AGENTS ||--o{ PROVENANCE_SOURCES : captures
    PROVENANCE_SOURCES ||--o| ARTIFACTS : describes
    AGENTS ||--o{ ARTIFACTS : creates
    ARTIFACTS ||--o{ ARTIFACT_LINEAGE : "parent edge"
    ARTIFACTS ||--o{ ARTIFACT_LINEAGE : "child edge"
    AGENTS ||--o{ TOOL_REQUESTS : submits
    TOOL_REQUESTS ||--o| APPROVALS : "may require"
    HUMAN_USERS ||--o{ APPROVALS : decides
    TOOL_REQUESTS ||--o{ AUDIT_LOGS : correlates
    ARTIFACTS ||--o{ AUDIT_LOGS : references
```

Human sessions belong to `HUMAN_USERS`, not agents. In the schema itself:

- `human_sessions.user_id` → `human_users.id`
- `provenance_sources.origin_agent_id` → `agents.id`
- `artifacts.created_by_agent_id` → `agents.id`
- `artifacts.provenance_source_id` → `provenance_sources.id` (unique, nullable)
- `artifact_lineage.parent_artifact_id` / `child_artifact_id` → `artifacts.id`
- `tool_requests.agent_id` → `agents.id`
- `approvals.tool_request_id` → `tool_requests.id` (unique)
- `approvals.decided_by_user_id` → `human_users.id`

## 2. Required tables

The project brief requires seven core tables. Two additional tables support human authentication.

### `agents`

Authenticated AI agents and source adapters.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | string PK | Stable identity, e.g. `assistant_1` |
| `name` | string | Display name |
| `role` | string | Human-readable role |
| `identity_type` | string | `ai_agent` or `source_adapter` |
| `clearance` | string | `public` < `internal` < `confidential` < `restricted` |
| `api_key_hash` | string unique | SHA-256 of the Bearer key; raw key never stored |
| `permissions` | JSON list | RBAC permissions |
| `is_active` | bool | Disabled agents cannot authenticate |
| `created_at`, `last_seen_at` | datetime | Timestamps |

Agent keys are synchronised from `.env` on startup. `is_active` is preserved across restarts so an admin disable action is not undone by a restart.

### `artifacts`

Every ingested or derived data object.

| Column | Notes |
| --- | --- |
| `id` | `art_<32 hex>` |
| `artifact_type` | `email`, `file`, `document`, `generated_output`, `summary`, `analysis`, `tool_output`, … |
| `content` | Full text; never copied into audit details |
| `content_sha256` | SHA-256 of `content`; used for integrity display |
| `classification` | `GREEN`, `RED`, `UNKNOWN` (computed, never client-supplied) |
| `contains_untrusted` | Taint flag |
| `confirmed_malicious` | Direct malicious verdict (no current route sets this) |
| `contains_confirmed_malicious` | Propagated from lineage |
| `sensitivity` | `public`, `internal`, `confidential`, `restricted` |
| `source_type` | External/internal subtype |
| `created_by_agent_id` | Creator |
| `provenance_source_id` | Set only for direct ingestion |
| `extra_data` mapped to column `metadata` | Metadata supplied by the client, inert for trust |

### `provenance_sources`

One row per direct ingestion event. A derived artifact has `provenance_source_id = NULL`; it is trusted only through lineage.

| Column | Notes |
| --- | --- |
| `classification` | `GREEN` or `RED`, computed by the trusted ingestion route |
| `verified` | True for trusted adapter ingestion |
| `origin_agent_id` | Adapter/agent that captured the content |
| `source_identifier` | Sender, URL, internal URI |
| `details` | Capture rule and context |
| `captured_at` | Timestamp |

### `artifact_lineage`

Directed edges, one per parent/child pair, unique per edge. Derived artifacts preserve **all** inputs, not only the worst one. The relationship type defaults to `derived_from`.

### `tool_requests`

One row per evaluated tool call, including blocked and failed calls.

| Column | Notes |
| --- | --- |
| `tool_name` | Requested tool |
| `parameters` | Canonical validated parameters (fingerprint input) |
| `input_artifact_ids` | Declared + resolved targets |
| `destination`, `destination_type` | e.g. external email, requesting agent, internal system |
| `policy_decision` | `ALLOW`, `REQUIRE_APPROVAL`, `BLOCK` |
| `status` | `evaluating`, `blocked`, `pending_approval`, `authorized`, `executed`, `denied`, `expired`, `failed` |
| `reasons` | List of `{code, message}` explaining the decision |
| `risk_flags` | e.g. `untrusted_provenance`, `external_recipient`, `sensitive_data` |
| `result` | Tool output or sanitized failure object; `NULL` until executed |
| `created_at`, `decided_at`, `executed_at` | Lifecycle timestamps |

### `approvals`

One optional approval per tool request.

| Column | Notes |
| --- | --- |
| `status` | `PENDING`, `APPROVED`, `DENIED`, `EXPIRED`, `INVALIDATED` |
| `request_fingerprint` | HMAC-SHA256 over request facts; key is not in the DB |
| `expires_at` | TTL from `BOUNCER_APPROVAL_TTL_SECONDS` |
| `decided_by_user_id`, `decided_by_username` | Human attribution |
| `decided_at` | Decision time |
| `consumed_at` | Set at approval/execution time; prevents reuse |
| `decision_note` | Reviewer comment; not copied to audit details |

### `audit_logs`

Append-only structured events.

| Column | Notes |
| --- | --- |
| `event_type` | e.g. `artifact.ingested`, `tool.blocked`, `approval.approved` |
| `outcome` | `SUCCESS`, `ALLOWED`, `BLOCKED`, `DENIED`, `PENDING_REVIEW`, `APPROVED`, `EXPIRED`, `INVALIDATED`, `REJECTED`, `FAILED`, `UPDATED`, `RECEIVED` |
| `severity` | `info`, `warning`, `error`, `critical` |
| `actor_type`, `actor_id` | Human, agent, source adapter, system |
| `resource_type`, `resource_id` | Optional resource reference |
| `correlation_id` | Usually the request ID |
| `details` | Redacted/truncated structured facts |

### `human_users` and `human_sessions`

Human dashboard identities and opaque sessions.

- Password hashes use PBKDF2-HMAC-SHA256 with a per-user salt and configurable iterations.
- `human_sessions.token_hash` is the SHA-256 of the cookie token; the raw token exists only in the browser.
- Each session has its own CSRF token.
- Logout sets `revoked_at`; expiry is checked on every authenticated request.

## 3. Indexes and constraints

| Object | Purpose |
| --- | --- |
| `agents.api_key_hash` unique | Fast, collision-safe key lookup |
| `artifact_lineage` unique `(parent, child)` | No duplicate edges |
| `ix_lineage_parent`, `ix_lineage_child` | Forward/reverse lineage traversal |
| `ix_tool_requests_created` | Dashboard ordering |
| `tool_requests.status` | Status filters |
| `ix_approvals_status_expires` | Expiry sweeps and pending queue |
| `approvals.tool_request_id` unique | One approval per request |
| `ix_audit_timestamp`, `ix_audit_event`, `ix_audit_correlation` | Audit search/filter |
| `human_sessions.user_id` | Session lookup by user |

SQLite is configured with:
- `PRAGMA foreign_keys=ON`
- WAL journal mode for concurrent readers
- append-only triggers (below)

## 4. Append-only enforcement

At database initialization, triggers reject `UPDATE` and `DELETE` on:

- `artifacts`
- `provenance_sources`
- `artifact_lineage`
- `audit_logs`

Example:

```sql
CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;
```

The security tests issue direct SQL updates/deletes and assert the trigger aborts. This is a guardrail against application bugs and casual tampering, not a cryptographic guarantee: a database owner can drop triggers. For production, use a restricted DB role, a separate append-only audit sink, and ideally hash-chained or WORM storage.

## 5. Integrity model

- **Content integrity**: `content_sha256` is recalculated on read. The dashboard shows `verified` or `MISMATCH`.
- **Provenance integrity**: classification and sensitivity are stored on the artifact and derived from lineage at creation. They are not accepted from clients.
- **Approval integrity**: HMAC fingerprint binds request ID, agent, tool, canonical parameters, and sorted input artifact IDs. The HMAC key is in the environment, not the database.
- **Audit integrity**: application-level append-only plus DB triggers; audit details are redacted before insertion.

## 6. Seed data

On first startup (or after deleting the DB), `bootstrap_simulated_world` creates:

| Artifact | Type | Classification | Sensitivity |
| --- | --- | --- | --- |
| Project Aurora Financial Report (Simulated) | file | GREEN | restricted |
| Company Public Handbook (Simulated) | file | GREEN | public |
| Remote Work Policy | document | GREEN | internal |
| Expense Guidelines | document | GREEN | internal |
| Incident Response Guide | document | GREEN | confidential |
| Public Code of Conduct | document | GREEN | public |

It also seeds:
- 4 agents (`assistant_1..3`, `internal_adapter`)
- 3 humans (`admin`, `reviewer`, `viewer`) from `.env`
- 2 customers (`cust_001` gold, `cust_002` standard)
- mock inbox/files/documents restored from artifacts into memory
- seed audit events

Startup is idempotent: existing artifacts/requests/approvals are not duplicated. Pending approvals past their TTL are expired; **nothing is auto-executed**.

## 7. Useful queries

Recent blocked requests:

```sql
SELECT id, agent_id, tool_name, created_at
FROM tool_requests
WHERE policy_decision = 'BLOCK'
ORDER BY created_at DESC
LIMIT 20;
```

Pending approvals and their requests:

```sql
SELECT a.id, a.expires_at, r.id AS request_id, r.agent_id, r.tool_name, r.risk_flags
FROM approvals a
JOIN tool_requests r ON r.id = a.tool_request_id
WHERE a.status = 'PENDING'
ORDER BY a.expires_at;
```

Lineage for an artifact (both directions):

```sql
SELECT parent_artifact_id, child_artifact_id
FROM artifact_lineage
WHERE parent_artifact_id = 'art_...' OR child_artifact_id = 'art_...';
```

Tainted artifacts and sensitivity:

```sql
SELECT id, title, classification, sensitivity
FROM artifacts
WHERE contains_untrusted = 1
ORDER BY created_at DESC;
```

Approval decisions by reviewer:

```sql
SELECT decided_by_username, status, COUNT(*) AS total
FROM approvals
WHERE decided_at IS NOT NULL
GROUP BY decided_by_username, status;
```

## 8. Retention and production notes

- The lab keeps all requests, approvals, artifacts, and audit events. There is no automatic retention job.
- Artifact content may contain sensitive data; use disk encryption and access controls in a real deployment.
- For production:
  - PostgreSQL or another server database with least-privilege roles;
  - separate write path and read replicas;
  - an external append-only audit sink (e.g. object lock/WORM);
  - encrypted backups and tested restore;
  - secrets in a managed vault, not `.env`;
  - row-level security or tenant partitioning if multi-tenant;
  - retention/erasure policy that respects legal requirements while preserving audit integrity.
- SQLite JSON columns are stored as text; the application treats them as structured data and validates on write.
