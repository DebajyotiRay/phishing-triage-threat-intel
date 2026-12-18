"""Central configuration, read from environment variables.

Design rules (see master instructions, section 3):
- Secrets come ONLY from environment variables / a local .env file, never from code.
- The app must run with no keys at all; every key is optional.
- Secret values are never returned for display; only "configured / not configured".
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Load a local .env if present. Real environment variables take precedence.
load_dotenv(PROJECT_ROOT / ".env", override=False)

# Names of optional secrets. Listed once so the health check and UI never
# need to know the values.
SECRET_ENV_VARS: tuple[str, ...] = (
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "URLSCAN_API_KEY",
    "SPLUNK_HEC_TOKEN",
)


def _int_env(name: str, default: int) -> int:
    """Read an integer env var, falling back to a default on bad input."""
    raw = os.getenv(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Non-secret runtime settings plus a record of which secrets exist."""

    max_upload_bytes: int = 5 * 1024 * 1024
    request_timeout_seconds: int = 10
    # Off by default: submitting URLs to a scanner can expose private data.
    urlscan_submit_enabled: bool = False
    splunk_hec_url: str = ""
    configured_secrets: dict[str, bool] = field(default_factory=dict)


def load_settings() -> Settings:
    """Build Settings from the current environment.

    Secret values are inspected only to see whether they are non-empty and are
    never stored on the Settings object.
    """
    configured = {
        name: bool(os.getenv(name, "").strip()) for name in SECRET_ENV_VARS
    }
    return Settings(
        max_upload_bytes=_int_env("MAX_UPLOAD_BYTES", 5 * 1024 * 1024),
        request_timeout_seconds=_int_env("REQUEST_TIMEOUT_SECONDS", 10),
        urlscan_submit_enabled=_bool_env("URLSCAN_SUBMIT_ENABLED", False),
        splunk_hec_url=os.getenv("SPLUNK_HEC_URL", "").strip(),
        configured_secrets=configured,
    )
