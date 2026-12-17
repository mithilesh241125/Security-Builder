# Dependency upgrade report — Starlette CVE-2025-62727

Date: 2026-12-16

## 1. Finding

| Field | Value |
| --- | --- |
| Advisory | GHSA-7f5h-v6xp-fcq8 / CVE-2025-62727 / PYSEC-2026-1942 |
| Component | `starlette` (`FileResponse`, `StaticFiles`) |
| Installed before | Starlette 0.46.2, FastAPI 0.115.12 |
| Severity | High — CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (7.5) |
| Impact | Unauthenticated CPU exhaustion / denial of service through a crafted `Range` header |
| Fixed in | Starlette 0.49.1 |

The vulnerable regular expression (`(\d*)-(\d*)`) is applied to attacker-controlled
`Range` values. A payload such as `bytes=000...000a-` causes quadratic
backtracking. The merge loop is also quadratic for many disjoint ranges.

## 2. Upgrade decision

Minimal, compatibility-preserving upgrade:

| Package | Before | After | Reason |
| --- | --- | --- | --- |
| `starlette` | 0.46.2 | **0.49.3** | 0.49.x patch line contains the CVE fix (0.49.1+) and later 0.49.x fixes |
| `fastapi` | 0.115.12 | **0.124.4** | 0.115.x requires `starlette<0.47`; 0.124.4 allows `starlette>=0.40,<0.51` |
| `annotated-doc` | — | 0.0.7 | New transitive dependency of FastAPI 0.124.4 |

Why not the newest Starlette 1.x: FastAPI 0.124.x (and every FastAPI 0.x
release at the time of the upgrade) caps Starlette below 1.0. Jumping to the
latest FastAPI 0.168.x would be a large, unnecessary framework migration with
a much higher regression risk. The CVE fix is available inside the supported
0.49.x line, so the minimal upgrade is the safer engineering choice.

## 3. Verification evidence

### Installed versions

```text
fastapi   0.124.4
starlette 0.49.3
uvicorn   0.34.2
Python    3.12.10
```

FastAPI metadata: `starlette<0.51.0,>=0.40.0` — satisfied.

### CVE regression benchmark

Direct call to `FileResponse._parse_range_header()` with the advisory payload:

| Payload zeros | Starlette 0.46.2 | Starlette 0.49.3 |
| --- | ---: | ---: |
| 5,000 | 0.0995 s | 0.0000 s |
| 10,000 | 0.4027 s | 0.0001 s |
| 20,000 | 1.7345 s | 0.0001 s |
| 40,000 | **6.7173 s** | **0.0002 s** |

The regression test `tests/test_dependencies.py::test_crafted_range_header_is_not_quadratic`
sends the same payload through `StaticFiles` and requires completion under 1 second.

### Functional checks

- `GET /` (`FileResponse`) → 200, HTML.
- `GET /static/style.css` (`StaticFiles`) → 200, CSS.
- Normal `Range: bytes=0-99` → 206, 100 bytes.
- Invalid ranges → 200/400/416, never 500.
- Full suite: **115 passed** at the Prompt 1 checkpoint (106 original + 9 new dependency tests). After the remaining upgrade prompts the full suite is **157 passed** — see `upgrade_audit_report.md` for the final record.

## 4. Remaining dependency advisories (honest limitations)

Starlette 0.49.3 still appears in OSV for advisories fixed only in Starlette
1.x. They are tracked here instead of being silently ignored:

| Advisory | Issue | Applies to this project? | Mitigation / plan |
| --- | --- | --- | --- |
| GHSA-82w8-qh3p-5jfq / CVE-2026-54283 | `request.form()` limits ignored for urlencoded forms | No — the API accepts JSON only and does not call `request.form()` | Upgrade when FastAPI permits Starlette 1.3.1+ |
| GHSA-86qp-5c8j-p5mr / CVE-2026-48710 | Host header poisons `request.url.path` | Low — `request.url.path` is used only to choose CSP/Cache-Control, never for authorization | Add host validation / trusted-proxy configuration; upgrade later |
| GHSA-jp82-jpqv-5vv3 / CVE-2026-54282 | Request path poisons `request.url.hostname` | Low — hostname is not used for security decisions | Same as above |
| GHSA-wqp7-x3pw-xc5r / CVE-2026-48818 | UNC path SSRF via `StaticFiles` on Windows | **Potentially** — the app mounts `StaticFiles` and runs on Windows | Reject UNC/backslash static paths in a hardened `StaticFiles` subclass (see gateway hardening) |
| GHSA-x746-7m8f-x49c / CVE-2026-48817 | Arbitrary method dispatch in `HTTPEndpoint` | No — the app does not use `HTTPEndpoint` | Upgrade later |
| GHSA-mf9w-mj56-hr94 / CVE-2026-28684 | `python-dotenv.set_key()` symlink overwrite | No — only `load_dotenv()` is used, never `set_key()`/`unset_key()` | Pin python-dotenv ≥1.2.2 when compatible |

`pytest` advisories affect the test runner only, not the deployed service.

## 5. Reproducible dependency strategy

- `requirements.txt` — production/runtime pins only.
- `requirements-dev.txt` — test/browser/lint tools, includes `-r requirements.txt`.
- `requirements.lock.txt` — `pip freeze` of the exact environment used for this
  verification. It is platform-specific (Windows / CPython 3.12); regenerate it
  on the target platform when building an artifact.
- CI should run `pip-audit` / OSV scanning against `requirements.txt`.

## 6. Files changed for this prompt

| File | Change |
| --- | --- |
| `requirements.txt` | Pinned FastAPI 0.124.4 and Starlette 0.49.3; removed dev-only `pytest`/`httpx` |
| `requirements-dev.txt` | New: test, browser and lint dependencies |
| `requirements.lock.txt` | New: frozen tested environment |
| `tests/test_dependencies.py` | New: version, FileResponse, StaticFiles and CVE regression tests |
| `gatekeeper/request_handler.py` | Replaced deprecated 422 constant |
| `main.py` | Replaced deprecated 422 constant |
