"""Pure ASGI hardening middleware.

These middleware classes operate below Starlette's HTTP layer so they still
apply to malformed requests, chunked bodies, unhandled exceptions and error
responses. They do not buffer request bodies.
"""
from __future__ import annotations

import json
import logging

logger = logging.getLogger("bouncer.middleware")

STRICT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
DOCS_CSP = (
    "default-src 'self' https://cdn.jsdelivr.net; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'none'"
)
DOCS_PATHS = frozenset({"/docs", "/redoc", "/openapi.json"})


class _BodyTooLarge(BaseException):
    """Deliberately not an Exception so application exception handlers cannot swallow it."""


def _header_value(scope: dict, name: bytes) -> bytes | None:
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            return value
    return None


def _json_response(status: int, payload: dict, extra_headers: list[tuple[bytes, bytes]] | None = None):
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        *(extra_headers or []),
    ]
    return status, headers, body


class BodySizeLimitMiddleware:
    """Count actual received body bytes, including chunked bodies."""

    def __init__(self, app, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_length = _header_value(scope, b"content-length")
        if raw_length is not None:
            try:
                declared = int(raw_length)
            except (TypeError, ValueError):
                status, headers, body = _json_response(400, {"detail": "Invalid Content-Length header"})
                await send({"type": "http.response.start", "status": status, "headers": headers})
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return
            if declared < 0:
                status, headers, body = _json_response(400, {"detail": "Invalid Content-Length header"})
                await send({"type": "http.response.start", "status": status, "headers": headers})
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return
            if declared > self.max_bytes:
                status, headers, body = _json_response(413, {"detail": "Request body is too large"})
                await send({"type": "http.response.start", "status": status, "headers": headers})
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return

        received = 0
        response_started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        async def tracking_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if response_started:
                return
            status, headers, body = _json_response(413, {"detail": "Request body is too large"})
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body, "more_body": False})
        except Exception:
            logger.exception("Unhandled ASGI application error")
            if response_started:
                return
            status, headers, body = _json_response(500, {"detail": "Internal server error"})
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body, "more_body": False})


class SecurityHeadersMiddleware:
    """Add security headers to every response, including unhandled 500s."""

    def __init__(self, app, *, production: bool = False) -> None:
        self.app = app
        self.production = production

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")

        async def header_send(message):
            if message.get("type") == "http.response.start":
                # Preserve repeated headers (notably multiple Set-Cookie values).
                replacements: dict[bytes, bytes] = {
                    b"x-content-type-options": b"nosniff",
                    b"x-frame-options": b"DENY",
                    b"referrer-policy": b"no-referrer",
                    b"permissions-policy": b"geolocation=(), camera=(), microphone=()",
                    b"cross-origin-opener-policy": b"same-origin",
                    b"cross-origin-resource-policy": b"same-origin",
                    b"content-security-policy": (
                        DOCS_CSP if path in {"/docs", "/redoc"} else STRICT_CSP
                    ).encode("latin-1"),
                }
                if path.startswith("/api/") or path.startswith("/auth/") or path in {"/", "/docs", "/redoc", "/openapi.json"}:
                    replacements[b"cache-control"] = b"no-store"
                if self.production:
                    replacements[b"strict-transport-security"] = b"max-age=31536000; includeSubDomains"
                preserved = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() not in replacements
                ]
                message = {**message, "headers": preserved + list(replacements.items())}
            await send(message)

        try:
            await self.app(scope, receive, header_send)
        except Exception:
            # Starlette normally converts this to a 500 response. If a lower
            # layer raised before sending, emit a safe response with headers.
            logger.exception("Unhandled ASGI application error")
            status, headers, body = _json_response(500, {"detail": "Internal server error"})
            await header_send({"type": "http.response.start", "status": status, "headers": headers})
            await header_send({"type": "http.response.body", "body": body, "more_body": False})


class DocsAccessMiddleware:
    """Restrict enabled API documentation to local/test clients by default."""

    ALLOWED_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}

    def __init__(self, app, *, allow_remote: bool = False) -> None:
        self.app = app
        self.allow_remote = allow_remote

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("path") not in DOCS_PATHS or self.allow_remote:
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        host = str(client[0]) if client and client[0] else "unknown"
        if host not in self.ALLOWED_CLIENTS:
            status, headers, body = _json_response(404, {"detail": "Not Found"})
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body, "more_body": False})
            return
        await self.app(scope, receive, send)
