"""Tests for configuration loading and the health check."""

import json

from src.config import SECRET_ENV_VARS, load_settings
from src.health import check_packages, run_health_check


def test_health_report_is_json_serialisable_and_ok():
    report = run_health_check()
    json.dumps(report)  # must not raise
    assert report["status"] == "ok"
    assert report["app_version"]


def test_missing_package_reports_degraded(monkeypatch):
    monkeypatch.setattr(
        "src.health.REQUIRED_PACKAGES", ("streamlit", "definitely_not_a_real_pkg")
    )
    monkeypatch.setattr(
        "src.health.check_packages",
        lambda: check_packages(("streamlit", "definitely_not_a_real_pkg")),
    )
    report = run_health_check()
    assert report["status"] == "degraded"
    missing = [p for p in report["packages"] if not p["installed"]]
    assert [p["name"] for p in missing] == ["definitely_not_a_real_pkg"]


def test_app_works_with_no_secrets(monkeypatch):
    for name in SECRET_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    settings = load_settings()
    assert not any(settings.configured_secrets.values())
    assert run_health_check(settings)["status"] == "ok"


def test_secret_values_never_appear_in_report(monkeypatch):
    secret = "FAKE-TEST-SECRET-VALUE-123"
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret)
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", secret)
    report = run_health_check(load_settings())
    assert secret not in json.dumps(report)
    assert report["optional_services_configured"]["VIRUSTOTAL_API_KEY"] is True


def test_bad_integer_env_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "not-a-number")
    assert load_settings().max_upload_bytes == 5 * 1024 * 1024


def test_urlscan_submission_is_off_by_default(monkeypatch):
    monkeypatch.delenv("URLSCAN_SUBMIT_ENABLED", raising=False)
    assert load_settings().urlscan_submit_enabled is False
