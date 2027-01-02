"""Tests for src/enrich.py. No test here uses the network, a real key or any quota."""

from __future__ import annotations

import ast
import json
import urllib.request
from pathlib import Path

import pytest

import src.config  # noqa: F401  (imported first, so a local .env is loaded before the tests clear the keys)
from src import enrich
from src.threat_intel import KEY_ENV, HttpResponse

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = sorted((ROOT / "data" / "samples").glob("synthetic*/*.eml"))
ONE = ROOT / "data" / "samples" / "synthetic_v2" / "syn-1002.eml"
KEY = "FAKEKEYFORTESTS0123456789abcdef"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in KEY_ENV.values():
        monkeypatch.delenv(name, raising=False)

    def refuse(*a, **k):
        raise AssertionError("a test tried to use the real network")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)


class Fake:
    def __init__(self, response=None):
        self.calls = []
        self.response = response or HttpResponse(404, {}, b"{}")

    def __call__(self, req):
        self.calls.append(req)
        return self.response


def run(capsys, *argv, transport=None):
    code = enrich.main([str(a) for a in argv], transport=transport)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_samples_exist():
    assert len(SAMPLES) >= 64


def test_preview_is_the_default_and_sends_nothing(capsys):
    code, out, err = run(capsys, ONE)
    doc = json.loads(out)
    assert code == 0 and doc["mode"] == "preview" and doc["lookups"] == [] and doc["plan"]
    assert doc["report_type"] == "threat_intel_enrichment" and doc["schema_version"] == "0.1"
    assert all(p["would_send"] is False for p in doc["plan"])
    assert {v["key"] for v in doc["providers"].values()} == {"missing"}


def test_preview_shows_which_keys_are_set_without_showing_them(capsys, monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", KEY)
    monkeypatch.setenv("URLSCAN_API_KEY", "bad key!")
    code, out, _ = run(capsys, ONE)
    doc = json.loads(out)
    assert doc["providers"]["virustotal"]["key"] == "configured"
    assert doc["providers"]["urlscan"]["key"] == "key_format_invalid"
    assert doc["providers"]["abuseipdb"]["key"] == "missing"
    assert KEY not in out and "bad key" not in out
    sendable = [p for p in doc["plan"] if p["would_send"]]
    assert sendable and all(p["provider"] == "virustotal" and "KEY" not in p["url"] for p in sendable)


def test_mock_mode_is_offline_and_labelled(capsys):
    code, out, _ = run(capsys, ONE, "--mock")
    doc = json.loads(out)
    assert code == 0 and doc["mode"] == "mock" and doc["lookups"]
    assert all(r["provider"] == "mock" and r["synthetic"] is True for r in doc["lookups"])
    assert all("Synthetic mock result" in r["note"] for r in doc["lookups"])
    assert doc["summary"]["looked_up"] == 0 and doc["providers"]["mock"]["key"] == "not_needed"
    assert "statement" in doc and "not proof that an indicator is safe" in doc["statement"]


def test_send_without_keys_reports_missing_key_and_sends_nothing(capsys):
    fake = Fake()
    code, out, _ = run(capsys, ONE, "--send", transport=fake)
    doc = json.loads(out)
    assert code == 0 and doc["mode"] == "live" and not fake.calls
    assert {r["status"] for r in doc["lookups"]} <= {"missing_key", "not_eligible"}
    assert "missing_key" in {r["status"] for r in doc["lookups"]}


def test_send_with_keys_uses_only_the_transport_and_never_prints_a_key(capsys, monkeypatch):
    for name in KEY_ENV.values():
        monkeypatch.setenv(name, KEY + name[:3])
    fake = Fake(HttpResponse(404, {}, b"{}"))
    code, out, _ = run(capsys, ONE, "--send", transport=fake)
    doc = json.loads(out)
    assert code == 0 and KEY not in out
    assert doc["summary"]["looked_up"] == len(fake.calls) >= 1
    assert all(c.method == "GET" and c.url.startswith("https://www.virustotal.com/api/v3/files/") for c in fake.calls)
    assert {r["status"] for r in doc["lookups"]} <= {"no_report_found", "not_eligible"}


def test_no_synthetic_domain_or_address_is_ever_sent_even_with_all_keys(capsys, monkeypatch):
    """All 64 synthetic messages use reserved names and documentation addresses."""
    for name in KEY_ENV.values():
        monkeypatch.setenv(name, KEY + name[:3])
    fake = Fake(HttpResponse(404, {}, b"{}"))
    for sample in SAMPLES:
        code, out, _ = run(capsys, sample, "--send", transport=fake)
        assert code == 0
        doc = json.loads(out)
        for r in doc["lookups"]:
            if r["indicator_type"] in ("domain", "ip"):
                assert r["status"] in ("not_eligible", "missing_key", "not_queried", "rate_limited"), (sample.name, r)
    for call in fake.calls:
        assert "/api/v3/files/" in call.url, call.url  # only attachment hashes can leave, and only to VirusTotal
    assert len(fake.calls) >= 1


def test_every_synthetic_sample_runs_in_preview_and_mock(capsys):
    for sample in SAMPLES:
        assert run(capsys, sample)[0] == 0
        assert run(capsys, sample, "--mock")[0] == 0


def test_a_message_that_cannot_be_analysed_gets_no_lookups(capsys, tmp_path):
    empty = tmp_path / "empty.eml"
    empty.write_bytes(b"")
    code, out, _ = run(capsys, empty, "--mock")
    doc = json.loads(out)
    assert code == 1 and doc["lookups"] == [] and doc["indicators"] == [] and "could not be analysed" in doc["note"]


def test_several_inputs_need_out_and_write_hash_named_files(capsys, tmp_path):
    other = ROOT / "data" / "samples" / "synthetic_v2" / "syn-1008.eml"
    assert run(capsys, ONE, other)[0] == 2
    out_dir = tmp_path / "out"
    code, out, _ = run(capsys, ONE, other, "--mock", "--out", out_dir)
    files = sorted(p.name for p in out_dir.iterdir())
    assert code == 0 and len(files) == 2 and all(n.endswith(".enrich.json") and len(n) == 64 + len(".enrich.json") for n in files)
    assert "syn-1002" not in "".join(files)
    assert all(json.loads((out_dir / n).read_text())["mode"] == "mock" for n in files)


def test_output_is_ascii_json(capsys):
    _, out, _ = run(capsys, ONE, "--mock")
    out.encode("ascii")


def test_refused_inputs(capsys, tmp_path):
    raw_file = ROOT / "data" / "raw" / "refused-test.eml"
    raw_dir = ROOT / "data" / "raw"
    if raw_dir.exists():
        assert run(capsys, raw_file)[0] == 2
    assert run(capsys, tmp_path)[0] == 2  # a folder
    assert run(capsys, tmp_path / "missing.eml")[0] == 2


def test_a_symbolic_link_is_refused(capsys, tmp_path):
    link = tmp_path / "link.eml"
    try:
        link.symlink_to(ONE)
    except OSError:
        pytest.skip("symbolic links are not allowed here")
    assert run(capsys, link)[0] == 2


def test_the_raw_data_folder_is_refused_even_when_it_does_not_exist(capsys):
    assert run(capsys, ROOT / "data" / "raw" / "anything.eml")[0] == 2


def test_out_inside_raw_is_refused(capsys):
    assert run(capsys, ONE, "--mock", "--out", ROOT / "data" / "raw" / "x")[0] == 2


def test_mock_and_send_cannot_be_combined(capsys):
    assert run(capsys, ONE, "--mock", "--send")[0] == 2


def test_a_bad_command_line_is_refused(capsys):
    assert run(capsys)[0] == 2
    assert run(capsys, ONE, "--nope")[0] == 2


def test_the_env_file_is_loaded_in_one_place_and_never_for_mock():
    tree = ast.parse((ROOT / "src" / "enrich.py").read_text(encoding="utf-8"))
    top_level = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert not any(a.name == "config" or (getattr(n, "module", None) or "").endswith("config")
                   for n in top_level for a in n.names)
    homes = [f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
             for n in ast.walk(f) if isinstance(n, ast.ImportFrom) and n.module is None
             and any(a.name == "config" for a in n.names)]
    assert homes == ["_environment_config"]
    main_src = ast.get_source_segment((ROOT / "src" / "enrich.py").read_text(encoding="utf-8"),
                                      next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "main"))
    mock_branch = main_src.split("elif args.mock:")[1].split("else:")[0]
    assert "_environment_config" not in mock_branch
    assert "UrllibTransport" not in {a.name for n in top_level if isinstance(n, ast.ImportFrom) for a in n.names}


def test_the_default_transport_is_not_created_for_preview_or_mock(capsys, monkeypatch):
    import src.threat_intel as ti

    def boom(*a, **k):
        raise AssertionError("a transport was created")

    monkeypatch.setattr(ti, "UrllibTransport", boom)
    assert run(capsys, ONE)[0] == 0 and run(capsys, ONE, "--mock")[0] == 0


def test_the_documented_environment_variable_names_match_the_project_config():
    assert set(KEY_ENV.values()) <= set(src.config.SECRET_ENV_VARS)
