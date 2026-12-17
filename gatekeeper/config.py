"""Application configuration loaded from environment variables.

No credential has a usable default. Missing or weak secrets stop the
application at startup with a clear error instead of falling back to an
insecure development value.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class ConfigurationError(RuntimeError):
    """Raised when required configuration is missing or unsafe."""


def _env(name: str, default: str | None = None) -> str:
    value = os.getenv(name)
    if value is None:
        if default is None:
            raise ConfigurationError(f"Missing required environment variable: {name}")
        return default
    return value.strip()


def _int_env(name: str, default: int) -> int:
    raw = _env(name, str(default))
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc


def _bool_env(name: str, default: bool) -> bool:
    raw = _env(name, "true" if default else "false").lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"{name} must be true or false")


def _resolve_path(value: str | None) -> Path | None:
    if not value:
        return None
    path = Path(value)
    return path if path.is_absolute() else (PROJECT_ROOT / path)


@dataclass(frozen=True)
class Settings:
    database_url: str
    policy_path: Path
    dashboard_dir: Path
    log_file: Path | None
    log_level: str
    assistant_1_key: str
    assistant_2_key: str
    assistant_3_key: str
    internal_adapter_key: str
    admin_username: str
    admin_password: str
    reviewer_username: str
    reviewer_password: str
    viewer_username: str
    viewer_password: str
    approval_hmac_key: str
    session_ttl_seconds: int = 3600
    approval_ttl_seconds: int = 900
    session_cookie_secure: bool = False
    password_iterations: int = 600_000
    environment: str = "development"
    enable_docs: bool = False
    docs_allow_remote: bool = False
    dlp_policy_path: Path = PROJECT_ROOT / "config" / "dlp_policy.json"
    max_request_body_bytes: int = 1_500_000
    login_rate_limit_attempts: int = 5
    login_rate_limit_window_seconds: int = 300
    api_rate_limit_requests: int = 300
    api_rate_limit_window_seconds: int = 60
    trusted_proxy_headers: bool = False
    agent_last_seen_throttle_seconds: int = 60
    session_cleanup_retention_days: int = 30

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "Settings":
        load_dotenv(dotenv_path=env_file or (PROJECT_ROOT / ".env"), override=False)
        environment = _env("BOUNCER_ENV", "development").lower()
        settings = cls(
            database_url=_env("BOUNCER_DATABASE_URL", "sqlite:///./security_bouncer.db"),
            policy_path=_resolve_path(_env("BOUNCER_POLICY_PATH", "config/policies.json")) or Path("config/policies.json"),
            dashboard_dir=PROJECT_ROOT / "dashboard",
            log_file=_resolve_path(_env("BOUNCER_LOG_FILE", "logs/security-bouncer.log")),
            log_level=_env("BOUNCER_LOG_LEVEL", "INFO").upper(),
            assistant_1_key=_env("BOUNCER_ASSISTANT_1_KEY"),
            assistant_2_key=_env("BOUNCER_ASSISTANT_2_KEY"),
            assistant_3_key=_env("BOUNCER_ASSISTANT_3_KEY"),
            internal_adapter_key=_env("BOUNCER_INTERNAL_ADAPTER_KEY"),
            admin_username=_env("BOUNCER_ADMIN_USERNAME", "admin"),
            admin_password=_env("BOUNCER_ADMIN_PASSWORD"),
            reviewer_username=_env("BOUNCER_REVIEWER_USERNAME", "reviewer"),
            reviewer_password=_env("BOUNCER_REVIEWER_PASSWORD"),
            viewer_username=_env("BOUNCER_VIEWER_USERNAME", "viewer"),
            viewer_password=_env("BOUNCER_VIEWER_PASSWORD"),
            approval_hmac_key=_env("BOUNCER_APPROVAL_HMAC_KEY"),
            session_ttl_seconds=_int_env("BOUNCER_SESSION_TTL_SECONDS", 3600),
            approval_ttl_seconds=_int_env("BOUNCER_APPROVAL_TTL_SECONDS", 900),
            # Secure cookies are the production default, but local HTTP
            # development may explicitly opt out.
            session_cookie_secure=_bool_env("BOUNCER_SESSION_COOKIE_SECURE", environment == "production"),
            password_iterations=_int_env("BOUNCER_PASSWORD_ITERATIONS", 600_000),
            environment=environment,
            enable_docs=_bool_env("BOUNCER_ENABLE_DOCS", False),
            docs_allow_remote=_bool_env("BOUNCER_DOCS_ALLOW_REMOTE", False),
            dlp_policy_path=_resolve_path(_env("BOUNCER_DLP_POLICY_PATH", "config/dlp_policy.json")) or Path("config/dlp_policy.json"),
            max_request_body_bytes=_int_env("BOUNCER_MAX_REQUEST_BODY_BYTES", 1_500_000),
            login_rate_limit_attempts=_int_env("BOUNCER_LOGIN_RATE_LIMIT_ATTEMPTS", 5),
            login_rate_limit_window_seconds=_int_env("BOUNCER_LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300),
            api_rate_limit_requests=_int_env("BOUNCER_API_RATE_LIMIT_REQUESTS", 300),
            api_rate_limit_window_seconds=_int_env("BOUNCER_API_RATE_LIMIT_WINDOW_SECONDS", 60),
            trusted_proxy_headers=_bool_env("BOUNCER_TRUSTED_PROXY_HEADERS", False),
            agent_last_seen_throttle_seconds=_int_env("BOUNCER_AGENT_LAST_SEEN_THROTTLE_SECONDS", 60),
            session_cleanup_retention_days=_int_env("BOUNCER_SESSION_RETENTION_DAYS", 30),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        secrets_to_check = {
            "BOUNCER_ASSISTANT_1_KEY": self.assistant_1_key,
            "BOUNCER_ASSISTANT_2_KEY": self.assistant_2_key,
            "BOUNCER_ASSISTANT_3_KEY": self.assistant_3_key,
            "BOUNCER_INTERNAL_ADAPTER_KEY": self.internal_adapter_key,
            "BOUNCER_APPROVAL_HMAC_KEY": self.approval_hmac_key,
        }
        for name, value in secrets_to_check.items():
            if len(value) < 32:
                raise ConfigurationError(f"{name} must contain at least 32 characters of high-entropy data")

        passwords = {
            "BOUNCER_ADMIN_PASSWORD": self.admin_password,
            "BOUNCER_REVIEWER_PASSWORD": self.reviewer_password,
            "BOUNCER_VIEWER_PASSWORD": self.viewer_password,
        }
        for name, value in passwords.items():
            if len(value) < 12:
                raise ConfigurationError(f"{name} must be at least 12 characters long")

        usernames = [self.admin_username, self.reviewer_username, self.viewer_username]
        if any(not item for item in usernames) or len(set(usernames)) != len(usernames):
            raise ConfigurationError("Dashboard usernames must be non-empty and unique")
        if self.session_ttl_seconds < 60 or self.approval_ttl_seconds < 1:
            raise ConfigurationError("Session TTL must be >= 60s and approval TTL must be >= 1s")
        if self.password_iterations < 1_000:
            raise ConfigurationError("Password iteration count is too low")
        if self.environment not in {"development", "test", "production"}:
            raise ConfigurationError("BOUNCER_ENV must be development, test or production")
        if self.environment == "production" and not self.session_cookie_secure:
            raise ConfigurationError("Production requires BOUNCER_SESSION_COOKIE_SECURE=true (HTTPS)")
        if self.max_request_body_bytes < 1_024:
            raise ConfigurationError("MAX_REQUEST_BODY_BYTES is unrealistically small")
        if self.login_rate_limit_attempts < 1 or self.login_rate_limit_window_seconds < 1:
            raise ConfigurationError("Login rate limit settings must be positive")
        if self.api_rate_limit_requests < 1 or self.api_rate_limit_window_seconds < 1:
            raise ConfigurationError("API rate limit settings must be positive")
        if self.agent_last_seen_throttle_seconds < 0:
            raise ConfigurationError("Agent last-seen throttle cannot be negative")
        if self.session_cleanup_retention_days < 1:
            raise ConfigurationError("Session retention must be at least one day")
        if not self.policy_path.exists():
            raise ConfigurationError(f"Policy file not found: {self.policy_path}")
        if not self.dlp_policy_path.exists():
            raise ConfigurationError(f"DLP policy file not found: {self.dlp_policy_path}")
        if not self.dashboard_dir.exists():
            raise ConfigurationError(f"Dashboard directory not found: {self.dashboard_dir}")
