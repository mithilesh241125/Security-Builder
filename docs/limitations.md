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

If an agent prints phishing text, secrets, or injected content back into a chat with a user, that output never passes through the gateway. Output filtering, DLP, and rendering safety are out of scope.

## 4. Single-process assumptions

- Approval decisions are serialized with an in-process `RLock`.
- The conditional `UPDATE ... WHERE status='PENDING'` protects the database invariant across processes, but there is no distributed lock, queue, or transaction manager.
- SQLite is used with WAL; it is not a multi-node production store.
- There is no horizontal scaling, leader election, or job recovery beyond expiry.

## 5. Authentication gaps

- No MFA, account lockout, or login rate limiting.
- No password reset, rotation UI, or session management screen.
- Sessions are opaque bearer cookies; theft of a cookie plus its CSRF token allows decisions until expiry.
- Agent keys are long-lived environment values; rotation requires editing `.env` and restarting.
- `Secure` cookies are configurable and may be off for local HTTP.

## 6. Authorization gaps

- RBAC has three fixed roles; there is no policy administration UI or approval workflow for policy changes.
- Policy is a local JSON file, not a signed or versioned bundle. A valid but overly permissive edit is a governance failure the code cannot detect.
- There is no per-tenant isolation or row-level security.
- Clearance is a simple ordered label; there are no compartments or need-to-know groups.

## 7. Audit limitations

- Append-only is enforced by SQLite triggers at the application/database level, not cryptographic chaining.
- A database owner can drop triggers or edit the file.
- There is no external WORM sink, log shipping, or SIEM integration.
- Audit details are redacted and truncated, which is good for secrets but can reduce forensic depth.
- Review notes are stored on the approvals table for dashboard history; they are permissioned but not immutable.

## 8. Content and data-protection gaps

- No malware scanning, DLP, content moderation, or classification of free text.
- Sensitivity is assigned at ingestion; the gateway does not infer it from content.
- No automatic redaction of secrets inside artifacts.
- No data retention, legal hold, or erasure workflow.
- Artifact content is stored in plaintext in SQLite; use disk encryption in any real deployment.

## 9. Tool and integration gaps

- Only six tools exist; five are executable and `run_code` is intentionally unavailable.
- Target resolution is hand-written per tool. A new integration that omits it could under-evaluate a request.
- Egress destinations are classified by a domain allowlist; a lookalike or compromised internal domain is not detected.
- No sandbox, container, or seccomp profile is needed because arbitrary code is disabled, but that also means the gateway cannot run code-based tools.

## 10. Availability and abuse

- No rate limiting, request quotas, circuit breaker, or backpressure.
- An oversized body is rejected at 1.5 MB, but sustained flooding can still exhaust the process.
- No high-availability deployment, health-based failover, or backup automation.

## 11. Operational gaps

- Secrets live in `.env`; production needs a managed vault.
- No metrics, tracing, or alerting pipeline; the dashboard is a demo view.
- No migration framework; schema changes require recreation or manual migration.
- Logging is local and rotating; no centralized collection.
- Swagger UI at `/docs` loads assets from a CDN, so it uses a relaxed CSP. The dashboard and APIs keep the strict policy.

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
3. MFA, login rate limiting, and session anomaly detection.
4. An external append-only audit sink with hash chaining.
5. Connector-level isolation: separate credentials, network egress policy, and per-tool sandboxes.
6. DLP and content classification before egress.
7. A policy service with review, signing, and staged rollout.
8. Metrics, tracing, and SIEM alerting.
9. Distributed approval coordination and idempotent execution.
10. Regular red-team exercises and reviewer training.

## 14. Responsible framing

Use this project to discuss **architecture and trade-offs**, not to claim a solved problem. The strongest honest statement is:

> External content is treated as hostile, its taint is preserved through derivation, side effects are authorized outside the model, destructive actions are denied by default, sensitive actions require a human bound to the exact request, and every decision leaves evidence. This limits the blast radius of a successful prompt injection; it does not make injection impossible.
