# Interview Guide

Use this page to talk about the project confidently and honestly. It contains a résumé description, a 60-second pitch, and likely questions with strong answers.

## 1. Résumé description

**Security Bouncer — Provenance-Aware Security Gateway for Multi-Agent AI**
Built a FastAPI/SQLite security gateway that mediates every AI-agent tool call. Implemented trusted-boundary provenance tagging (`GREEN`/`RED`/`UNKNOWN`), artifact-level taint propagation with lineage, a deny-by-default policy engine combining RBAC and clearance ABAC, and HMAC-bound single-use human approvals whose fingerprint covers a computed-SHA-256 target snapshot. Added pattern-based outbound DLP, server-managed task context, append-only audit/state-history triggers, body-size/rate-limit/security-header middleware and SQLite WAL. Upgraded FastAPI/Starlette to close CVE-2025-62727. Validated with 157 automated tests (including 8 real-browser Playwright dashboard tests), 18 labelled attack scenarios and a 12-step prompt-injection exfiltration simulation.

**Short version (one line):**
Built a provenance-aware security gateway that blocks prompt-injection-driven tool abuse in multi-agent AI systems, with taint tracking, deny-by-default policy, and human-approved high-impact actions.

## 2. 60-second pitch

> Multi-agent AI systems have a confused-deputy problem. An assistant reads an external email, summarizes it, hands the summary to another agent, and then calls a tool. If the email contains an injected instruction, a prompt filter may miss it, and the tool call looks legitimate.
>
> Security Bouncer puts a gateway between agents and tools. External content is tagged `RED` at the trusted ingestion boundary, and that taint follows every derived artifact through explicit lineage, so relabeling or summarizing cannot launder it. A deterministic policy engine combines RBAC, clearance, provenance, and destination checks; decisions can only escalate, and unknown tools or policy failures fail closed. Destructive actions driven by untrusted data are blocked, and sensitive sends pause for a human. The approval is bound to the exact request by an HMAC fingerprint, expires, and is single-use, so it cannot be replayed or tampered with. Agents never touch tools directly.
>
> I validated it with 157 tests, 18 labelled attack scenarios, a 12-step exfiltration demo, and 8 real-browser Playwright tests inside pytest. It does not claim to prevent prompt injection - it limits the blast radius and leaves an audit trail.

## 3. Architecture questions

### "Why put a gateway between agents and tools?"

Because security decisions must not live inside the model. A prompt-injected model is an unreliable authorizer. A gateway gives one choke point for identity, policy, approvals, execution, and audit. It also means agents never hold service credentials.

### "Why artifact-level taint instead of marking a whole session?"

Sessions mix clean and untrusted data. Session taint either over-blocks ordinary work or is laundered by opening a new session. Artifact lineage survives summaries, agent hand-offs, and restarts, and it is auditable: you can show exactly which external input influenced an action.

### "How does taint survive summarization?"

Every derived artifact declares its inputs. The gateway computes classification as the worst input label, propagates `contains_untrusted` and `contains_confirmed_malicious`, and takes the maximum sensitivity. Metadata is stored but never consulted for trust. All input edges are persisted, not just the worst one.

### "Why is `GREEN` trusted?"

Only the internal ingestion route can produce it, and only for an authenticated source adapter with `ingest:internal` using an allowed internal source type. External routes always produce `RED`. A derived artifact is trusted only through lineage from `GREEN` inputs.

### "What does `UNKNOWN` mean?"

A derived artifact with no declared inputs cannot be verified. It is treated as untrusted and escalates side-effecting tools. This prevents "I forgot to declare inputs" from becoming a trust bypass.

### "Why are read tools allowed on tainted data?"

If reading external content required approval, the system would be unusable. The compromise is: allow read-only analysis, keep the output tainted, and gate every side effect. The policy engine explicitly labels this `untrusted_input_read_only`.

## 4. Policy questions

### "Why a deterministic engine instead of an LLM judge?"

An LLM judge can itself be prompt-injected, is hard to test, and gives inconsistent answers. Policy must be explainable and reproducible. The engine is pure: facts in, decision plus reason codes out.

### "What is the escalation lattice?"

`ALLOW < REQUIRE_APPROVAL < BLOCK`. Contextual rules can only raise the decision. No rule can make a decision more permissive. That invariant is tested.

### "What happens if policy evaluation throws?"

The request is recorded as `BLOCK` with reason `policy_evaluation_failed` and risk flag `fail_closed`. Invalid policy configuration stops startup entirely.

### "Why deny by default?"

Unknown tools, missing permissions, insufficient clearance, unknown email destinations, and missing policy all resolve to `BLOCK`. A new tool cannot become usable by accident.

### "How do you stop agents from hiding a target?"

The executor resolves trusted targets from the mock services — the email message, attachment file, or file to delete — and adds them to the evaluated input set. Parameter schemas use `extra="forbid"`, so an agent cannot add `cc`, `bcc`, `path`, or `force`.

### "RBAC vs ABAC here?"

RBAC is the permission list (`tools:send_email`, `approvals:decide`, `ingest:internal`). ABAC is the clearance-versus-sensitivity check and context (destination, provenance, taint). Both are needed: permission says *what* an identity may do; attributes say *whether this specific action is acceptable*.

## 5. Approval questions

### "Why fingerprint the request?"

A human approves an exact action, not an intent. The HMAC covers request ID, agent, tool, canonical parameters, and sorted input IDs. If anyone changes the stored request, the fingerprint fails, the approval is invalidated, and the request is blocked.

### "Why HMAC instead of a plain hash?"

The key lives in the environment, not the database. An attacker with database write access cannot forge a matching fingerprint without the key. It is not perfect — protect the key — but it raises the bar.

### "How do you prevent replay?"

State transitions use `UPDATE ... WHERE id = ? AND status = 'PENDING'`. `APPROVED` is terminal and records `consumed_at` before execution. A second decision affects zero rows and returns `409` with an `approval.replay_rejected` audit event.

### "Why revalidate before execution?"

Time passes between request and approval. The agent may be disabled, permissions removed, targets deleted, or policy changed. Revalidation re-checks all of it and refuses to execute if anything is now unsafe.

### "What if execution fails after approval?"

The approval stays consumed and the request becomes `failed`. You cannot fix a bug and silently retry an old approval; the agent must submit a new request. That keeps the human decision bound to what they reviewed.

### "What happens on restart?"

Startup expires stale approvals and never auto-executes. Pending work must be re-reviewed.

### "Who can approve?"

Only humans with `approvals:decide` and a valid session plus CSRF token. Agents get `401`; viewers get `403`. There is no self-approval path.

## 6. Authentication and session questions

### "How are agent keys stored?"

Only a SHA-256 hash is stored. The raw key is in `.env`. Authentication hashes the presented Bearer token and looks up the identity. The identity is never taken from the body or a header.

### "How are human passwords stored?"

PBKDF2-HMAC-SHA256 with a per-user random salt and configurable iterations. Sessions are opaque random tokens stored only as SHA-256 hashes. The cookie is `HttpOnly`, `SameSite=Strict`, with `Secure` configurable.

### "Why CSRF if SameSite=Strict?"

Defense in depth. SameSite is browser-dependent and can be bypassed in some flows. Every human mutation also requires a per-session `X-CSRF-Token`, and the token is checked server-side.

## 7. Audit and integrity questions

### "How is the audit log protected?"

SQLite triggers reject `UPDATE` and `DELETE` on `audit_logs`, `artifacts`, `provenance_sources`, and `artifact_lineage`. The logger redacts sensitive detail keys, truncates strings, caps lists, and replaces structured values. Tests attempt both tampering and leakage.

### "Is that cryptographically tamper-proof?"

No. A database owner can drop triggers. It is a guardrail, not a security boundary. Production would use a restricted DB role, an external WORM sink, and hash chaining.

### "How do you verify artifact integrity?"

Each artifact stores `content_sha256`. The dashboard and artifact detail endpoint recompute it and expose `integrity_ok`. An out-of-band content edit becomes visible.

## 8. Testing questions

### "How did you test it?"

- A unit-level policy suite (24 tests) for rules and configuration validation.
- Taint and provenance suites for lineage and classification.
- An approval suite for replay, expiry, tampering, revalidation, and restart.
- 18 labelled end-to-end attack scenarios plus legitimate workflows.
- A 12-step HTTP demo against a real server.
- 8 Playwright browser tests in `tests/test_playwright_dashboard.py` against a live Uvicorn server: login, all sections, approve/deny execution, viewer RBAC, admin agent toggle, detail dialog, logout, mobile layout, CSP and no third-party requests.

### "What was the most valuable test?"

The taint-laundering test. It proves the core claim: an agent can label its own output `GREEN`, and the gateway still computes `RED` from lineage. If that failed, the whole model would be cosmetic.

### "How do you test fail-closed behavior?"

Inject a policy evaluation exception and assert the request is recorded as `BLOCK` with `fail_closed`. Also load invalid policy files and assert startup fails.

### "What is not covered?"

Prompt-injection prevention, production-grade DLP beyond the built-in regex/Luhn rules for outbound email, malware scanning, distributed rate limiting, MFA, distributed approval coordination, and protection from a compromised gateway or database owner. The limitations page lists these explicitly.

## 9. Design trade-off questions

### "What are the main false positives?"

Read tools are allowed on tainted data by design, so that is not a block. The bigger friction is that every `send_email` and `update_customer_record` needs approval, even clean internal ones. That is deliberate: high-impact actions are human-gated. A production system could add low-risk allowlists with stronger DLP.

### "Why not just sanitize prompts?"

Sanitization is brittle and adversarial. It can help, but it cannot be the primary control. Provenance and authorization are structural: they hold even when the model is fooled.

### "Why not sandbox and allow `run_code`?"

Arbitrary code execution is a much larger attack surface: escapes, resource abuse, network access. For this project, disabling it is the honest default. A production version would need a hardened sandbox with no credentials and strict egress.

### "How would you scale this?"

Move to PostgreSQL, run multiple gateway instances behind a load balancer, use database transactions or a distributed lock for approval state, put policy in a versioned service, ship audit events to an append-only sink, and add rate limiting and MFA.

## 10. Behavioral / ownership questions

### "What was the hardest part?"

Keeping the security invariant honest: every path had to fail closed, and approvals had to stay bound to exactly one reviewed action. The subtle part was hidden targets and revalidation — an agent must not be able to omit an attachment, and time-of-check must equal time-of-use.

### "What would you do with more time?"

Add connector-level isolation and egress policy, DLP classification before sends, a policy review/signing workflow, MFA and rate limiting, and hash-chained audit export. Also a proper migration framework and metrics.

### "What did you learn?"

That AI security is mostly classic security applied to a new confused deputy: identity, authorization, data flow, least privilege, and audit. The model is just another untrusted component.

## 11. Demo script for an interview

1. Open the dashboard; point out the seven sections.
2. Run `scripts/demo_scenario.py` and narrate the 12 steps.
3. Show the pending approval, its risk flags, and the taint chain.
4. Deny it; show the outbox stays empty.
5. Approve a clean internal email; show it executes once.
6. Show the audit log contains events but not the email body or note.
7. Open `docs/limitations.md` and state clearly what is out of scope.

That last step matters: senior reviewers trust candidates who can name their own system's limits.
