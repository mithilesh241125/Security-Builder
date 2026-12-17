# Limitations and Honest Security Statement

Security Bouncer is a teaching and portfolio project. It demonstrates a defensible control pattern, but it is **not** a production security product. This page lists what it does not do, so the design is not oversold.

## 1. The most important limitation

**Prompt injection is not prevented.**

The gateway assumes the model can be manipulated. It does not try to detect malicious instructions, sanitize prompts, or make the LLM obey policy. Instead it:

- treats external content as untrusted data;
- tracks taint through lineage;
- enforces authorization outside the model;
- gates high-impact actions behind human review;
- records evidence.

A sufficiently creative attacker, a careless reviewer, or a compromised component can still cause harm. The claim is **risk reduction and impact limitation**, not immunity.

## 2. No real external services

- Email, files, documents, and customer records are in-memory mocks.
- There is no SMTP, IMAP, cloud storage, database connector, or web fetch.
- Nothing leaves the machine.
- Restarting restores simulated state from artifacts; a file deleted in the mock reappears after restart because the provenance artifact remains. This is deliberate for the demo, not production behavior.

## 3. Model output is not mediated

If an agent prints phishing text, secrets, or injected content back into a chat with a user, that output never passes through the gateway. Output filtering and rendering safety are out of scope. The gateway's DLP only inspects outbound `send_email` requests (subject, body and resolved attachment content) with pattern rules; it does not inspect model chat output or other tools.

## 4. Single-process assumptions

- Approval decisions are serialized with an in-process `RLock`.
- The conditional `UPDATE ... WHERE status='PENDING'` protects the database invariant across processes, but there is no distributed lock, queue, or transaction manager.
- SQLite is used with WAL; it is not a multi-node production store.
- There is no horizontal scaling, leader election, or job recovery beyond expiry.

## 5. Authentication gaps

- No MFA or persistent account lockout. Login and API rate limits are in-process sliding windows only: they reset on restart and are not shared across workers.
- No password reset UI or session management screen. Changing a configured human password rotates the stored hash and revokes that user's sessions on the next startup (credential sync); expired sessions are revoked and stale revoked rows purged.
- Sessions are opaque bearer cookies; theft of a cookie plus its CSRF token allows decisions until expiry.
- Agent keys are long-lived environment values; rotation requires editing `.env` and restarting.
- `Secure` cookies are configurable and may be off for local HTTP (production configuration refuses to start with `BOUNCER_SESSION_COOKIE_SECURE=false`).

## 6. Authorization gaps

- RBAC has three fixed roles; there is no policy administration UI or approval workflow for policy changes.
- Policy is a local JSON file, not a signed or versioned bundle. A valid but overly permissive edit is a governance failure the code cannot detect.
- There is no per-tenant isolation or row-level security.
- Clearance is a simple ordered label; there are no compartments or need-to-know groups.

## 7. Audit limitations

- Append-only is enforced by SQLite triggers at the application/database level, not cryptographic chaining of audit rows.
- Tool-request state transitions are recorded in a separate table with an HMAC per row; this detects row tampering but does not prevent a database owner from dropping triggers.
- A database owner can drop triggers or edit the file.
- There is no external WORM sink, log shipping, or SIEM integration.
- Audit details are recursively redacted and truncated, which is good for secrets but can reduce forensic depth.
- Review notes are stored on the approvals table for dashboard history; they are permissioned but not immutable.

## 8. Content and data-protection gaps

- No malware scanning, ML-based DLP, content moderation, or automatic classification of free text.
- The built-in DLP is pattern-based (regex markers, Luhn credit cards, API-key/password patterns) and scans only outbound `send_email` parameters and resolved artifacts; encoded, paraphrased, split or unseen formats can bypass it, and other tools are not scanned for data content.
- Sensitivity is assigned at ingestion; the gateway does not infer it from content.
- No automatic redaction of secrets inside stored artifacts.
- No data retention, legal hold, or erasure workflow.
- Artifact content is stored in plaintext in SQLite; use disk encryption in any real deployment.

## 9. Tool and integration gaps

- Only six tools exist; five are executable and `run_code` is intentionally unavailable.
- Target resolution is hand-written per tool. A new integration that omits it could under-evaluate a request.
- Egress destinations are classified by a domain allowlist; a lookalike or compromised internal domain is not detected.
- No sandbox, container, or seccomp profile is needed because arbitrary code is disabled, but that also means the gateway cannot run code-based tools.

## 10. Availability and abuse

- Login/API rate limiting and the 1.5 MB body cap are in-process, per-worker and reset on restart; there are no distributed quotas, circuit breakers, or backpressure.
- Sustained flooding within the configured limits can still exhaust a single process.
- No high-availability deployment, health-based failover, or backup automation.

## 11. Operational gaps

- Secrets live in `.env`; production needs a managed vault.
- No metrics, tracing, or alerting pipeline; the dashboard is a demo view.
- No migration framework; schema changes require recreation or manual migration.
- Logging is local and rotating; no centralized collection.
- Interactive docs are disabled by default. When enabled with `BOUNCER_ENABLE_DOCS=true`, Swagger/ReDoc load assets from a CDN and use a relaxed CSP, and are reachable from localhost only unless `BOUNCER_DOCS_ALLOW_REMOTE=true`. The dashboard and APIs always keep the strict CSP.

## 12. Threat-model exclusions

Out of scope by design:

- a compromised gateway process or host;
- a stolen approval HMAC key combined with database write access;
- a malicious database administrator;
- side channels, timing attacks, and physical access;
- supply-chain compromise of Python packages;
- browser zero-days or a compromised reviewer device;
- social engineering of a reviewer who approves a harmful action.

## 13. What a production version would add

1. A hardened server database with least-privilege roles and row-level security.
2. A secrets manager and automated key rotation.
3. MFA, distributed rate limiting, and session anomaly detection.
4. An external append-only audit sink with hash chaining.
5. Connector-level isolation: separate credentials, network egress policy, and per-tool sandboxes.
6. Production-grade DLP and content classification before egress, beyond the built-in regex/Luhn rules.
7. A policy service with review, signing, and staged rollout.
8. Metrics, tracing, and SIEM alerting.
9. Distributed approval coordination and idempotent execution.
10. Regular red-team exercises and reviewer training.

## 14. Responsible framing

Use this project to discuss **architecture and trade-offs**, not to claim a solved problem. The strongest honest statement is:

> External content is treated as hostile, its taint is preserved through derivation, side effects are authorized outside the model, destructive actions are denied by default, sensitive actions require a human bound to the exact request, and every decision leaves evidence. This limits the blast radius of a successful prompt injection; it does not make injection impossible.
