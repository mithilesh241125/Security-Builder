"""Generate a local .env with high-entropy development credentials.

Usage:
    python scripts/bootstrap_env.py            # create .env (refuses to overwrite)
    python scripts/bootstrap_env.py --force    # rotate and overwrite .env

Agent keys are synchronized from .env into SQLite at application startup.
Human passwords are only used when a user is first created in the database.
"""
from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def generate() -> dict[str, str]:
    def password() -> str:
        return secrets.token_urlsafe(18) + "!Aa1"

    return {
        "BOUNCER_DATABASE_URL": "sqlite:///./security_bouncer.db",
        "BOUNCER_POLICY_PATH": "config/policies.json",
        "BOUNCER_LOG_FILE": "logs/security-bouncer.log",
        "BOUNCER_LOG_LEVEL": "INFO",
        "BOUNCER_SESSION_TTL_SECONDS": "3600",
        "BOUNCER_APPROVAL_TTL_SECONDS": "900",
        "BOUNCER_SESSION_COOKIE_SECURE": "false",
        # nosec B105 - PBKDF2 iteration count, not a secret credential.
        "BOUNCER_PASSWORD_ITERATIONS": "600000",
        "BOUNCER_ASSISTANT_1_KEY": "sb_agent1_" + secrets.token_urlsafe(36),
        "BOUNCER_ASSISTANT_2_KEY": "sb_agent2_" + secrets.token_urlsafe(36),
        "BOUNCER_ASSISTANT_3_KEY": "sb_agent3_" + secrets.token_urlsafe(36),
        "BOUNCER_INTERNAL_ADAPTER_KEY": "sb_adapter_" + secrets.token_urlsafe(36),
        "BOUNCER_ADMIN_USERNAME": "admin",
        "BOUNCER_ADMIN_PASSWORD": password(),
        "BOUNCER_REVIEWER_USERNAME": "reviewer",
        "BOUNCER_REVIEWER_PASSWORD": password(),
        "BOUNCER_VIEWER_USERNAME": "viewer",
        "BOUNCER_VIEWER_PASSWORD": password(),
        "BOUNCER_APPROVAL_HMAC_KEY": secrets.token_urlsafe(48),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a local Security Bouncer .env file")
    parser.add_argument("--force", action="store_true", help="overwrite an existing .env (rotates secrets)")
    args = parser.parse_args()

    env_path = ROOT / ".env"
    if env_path.exists() and not args.force:
        print(f"{env_path} already exists. Use --force to overwrite and rotate secrets.")
        return 1

    values = generate()
    lines = [
        "# Generated locally by scripts/bootstrap_env.py. DO NOT COMMIT THIS FILE.",
        "# For production use a real secrets manager and HTTPS (set BOUNCER_SESSION_COOKIE_SECURE=true).",
    ]
    for key, value in values.items():
        lines.append(f"{key}={value}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Created {env_path}")
    print("Dashboard logins (local development only):")
    print(f"  admin    : {values['BOUNCER_ADMIN_USERNAME']} / {values['BOUNCER_ADMIN_PASSWORD']}")
    print(f"  reviewer : {values['BOUNCER_REVIEWER_USERNAME']} / {values['BOUNCER_REVIEWER_PASSWORD']}")
    print(f"  viewer   : {values['BOUNCER_VIEWER_USERNAME']} / {values['BOUNCER_VIEWER_PASSWORD']}")
    print("Agent API keys are in .env (BOUNCER_ASSISTANT_1_KEY, _2_KEY, _3_KEY, BOUNCER_INTERNAL_ADAPTER_KEY).")
    if args.force:
        print("If a database already exists, existing human passwords were NOT changed; delete the SQLite file to re-seed users.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
