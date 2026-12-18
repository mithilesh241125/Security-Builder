"""In-memory rate limiting for a single-process prototype.

Limitations (documented in docs/limitations.md):
* State is per process and is lost on restart.
* Multiple workers/replicas do not share counters.
* Production should use Redis or another shared store behind a trusted proxy.

Client identity defaults to the ASGI peer address. ``X-Forwarded-For`` is
ignored unless ``trusted_proxy_headers`` is explicitly enabled, because any
client can forge that header when the app is directly exposed.
"""
from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from typing import Callable

LOGIN_PATH = "/api/v1/auth/login"
RATE_LIMITED_PREFIXES = ("/api/",)


def client_identity(scope: dict, *, trusted_proxy_headers: bool) -> str:
    if trusted_proxy_headers:
        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        forwarded = headers.get(b"x-forwarded-for")
        if forwarded:
            try:
                first = forwarded.decode("latin-1").split(",", 1)[0].strip()
                if first:
                    return first[:64]
            except (AttributeError, UnicodeDecodeError):
                pass
    client = scope.get("client")
    if client and client[0]:
        return str(client[0])[:64]
    return "unknown"


class SlidingWindowLimiter:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.RLock()
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = self._clock()
        cutoff = now - window_seconds
        with self._lock:
            events = self._events[key]
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                retry_after = max(1, int(window_seconds - (now - events[0])) + 1)
                return False, retry_after
            events.append(now)
            return True, 0

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


class LoginFailureLimiter:
    """Counts failed logins without permanently locking an account."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.RLock()
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    @staticmethod
    def _key(client_ip: str, username: str) -> str:
        return f"{client_ip}|{username.casefold()[:80]}"

    def is_blocked(self, client_ip: str, username: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = self._clock()
        cutoff = now - window_seconds
        with self._lock:
            events = self._failures[self._key(client_ip, username)]
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                retry_after = max(1, int(window_seconds - (now - events[0])) + 1)
                return True, retry_after
            return False, 0

    def record_failure(self, client_ip: str, username: str) -> None:
        with self._lock:
            self._failures[self._key(client_ip, username)].append(self._clock())

    def reset(self, client_ip: str, username: str) -> None:
        with self._lock:
            self._failures.pop(self._key(client_ip, username), None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()


class RateLimitMiddleware:
    """Pure ASGI middleware so 429 responses still pass through header middleware."""

    def __init__(self, app, *, limiter: SlidingWindowLimiter, login_limit: int,
                 login_window: int, api_limit: int, api_window: int,
                 trusted_proxy_headers: bool = False) -> None:
        self.app = app
        self.limiter = limiter
        self.login_limit = login_limit
        self.login_window = login_window
        self.api_limit = api_limit
        self.api_window = api_window
        self.trusted_proxy_headers = trusted_proxy_headers

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if not any(path.startswith(prefix) for prefix in RATE_LIMITED_PREFIXES):
            await self.app(scope, receive, send)
            return

        identity = client_identity(scope, trusted_proxy_headers=self.trusted_proxy_headers)
        if path == LOGIN_PATH:
            key = f"login:{identity}"
            allowed, retry_after = self.limiter.allow(key, self.login_limit, self.login_window)
        else:
            key = f"api:{identity}"
            allowed, retry_after = self.limiter.allow(key, self.api_limit, self.api_window)

        if not allowed:
            body = json.dumps({"detail": "Too many requests; retry later"}).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"retry-after", str(retry_after).encode("ascii")),
            ]
            await send({"type": "http.response.start", "status": 429, "headers": headers})
            await send({"type": "http.response.body", "body": body, "more_body": False})
            return

        await self.app(scope, receive, send)
