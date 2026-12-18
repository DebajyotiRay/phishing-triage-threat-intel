"""Basic application health check.

Reports what the environment looks like without touching the network and
without ever revealing secret values.
"""

from __future__ import annotations

import importlib
import platform
import sys
from dataclasses import dataclass, asdict
from importlib import metadata

from src import __version__
from src.config import Settings, load_settings

# Packages the Phase 1 app needs. Later phases extend this list as they add
# dependencies, so the health check always matches requirements.txt.
REQUIRED_PACKAGES: tuple[str, ...] = ("streamlit", "dotenv", "pytest")

# import name -> distribution name, for version lookup
_DIST_NAMES = {"dotenv": "python-dotenv"}


@dataclass(frozen=True)
class PackageStatus:
    name: str
    installed: bool
    version: str | None


def check_packages(names: tuple[str, ...] = REQUIRED_PACKAGES) -> list[PackageStatus]:
    """Check that each package imports, and report its installed version."""
    results: list[PackageStatus] = []
    for name in names:
        try:
            importlib.import_module(name)
        except ImportError:
            results.append(PackageStatus(name, False, None))
            continue
        try:
            version = metadata.version(_DIST_NAMES.get(name, name))
        except metadata.PackageNotFoundError:
            version = None
        results.append(PackageStatus(name, True, version))
    return results


def run_health_check(settings: Settings | None = None) -> dict:
    """Return a JSON-serialisable health report."""
    settings = settings or load_settings()
    packages = check_packages()
    all_ok = all(p.installed for p in packages)
    return {
        "status": "ok" if all_ok else "degraded",
        "app_version": __version__,
        "python_version": sys.version.split()[0],
        "platform": platform.system(),
        "packages": [asdict(p) for p in packages],
        # Only booleans: whether a key is configured, never the key itself.
        "optional_services_configured": dict(settings.configured_secrets),
        "limits": {
            "max_upload_bytes": settings.max_upload_bytes,
            "request_timeout_seconds": settings.request_timeout_seconds,
        },
        "urlscan_submit_enabled": settings.urlscan_submit_enabled,
    }
