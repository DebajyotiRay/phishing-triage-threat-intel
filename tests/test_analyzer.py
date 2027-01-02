"""Tests for src/analyzer.py, src/triage.py and scripts/triage_fixtures.py (Phase 3b).

Synthetic and constructed inputs only. Real mail is never parsed here.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src import analyzer, dataset, triage
from src.analyzer import (
    CSV_COLUMNS,
    RULES,
    RULESET_VERSION,
    REPORT_SCHEMA_VERSION,
    analyze,
    csv_safe,
    indicator_csv,
    indicator_rows,
)
from src.email_parser import Limits
from src.ioc_extractor import IocLimits

ROOT = Path(__file__).resolve().parents[1]
ANALYZER_SRC = ROOT / "src" / "analyzer.py"
TRIAGE_SRC = ROOT / "src" / "triage.py"

HEAD = "From: Sam <sam@example.org>\nTo: you@example.net\nSubject: s\nMIME-Version: 1.0\n"


def plain(body: str, head: str = HEAD) -> bytes:
    return (head + 'Content-Type: text/plain; charset="utf-8"\n\n' + body).encode()


def html_mail(body: str, head: str = HEAD) -> bytes:
    return (head + 'Content-Type: text/html; charset="utf-8"\n\n' + body).encode()


def with_attachment(name: str) -> bytes:
    return (
        HEAD + 'Content-Type: multipart/mixed; boundary="B"\n\n--B\nContent-Type: text/plain\n\nx\n--B\n'
        f'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="{name}"\n\n'
        "data\n--B--\n"
    ).encode()


def states(report: dict) -> dict[str, str]:
    return {r["rule_id"]: r["state"] for r in report["rules"]}


SAMPLES = [(v, r) for v in dataset.VERSIONS for r in dataset.load_labels(v)["samples"]]
SAMPLE_BYTES = {(v, r["sample_id"]): (dataset.samples_path(v) / r["file"]).read_bytes() for v, r in SAMPLES}


# ----- every fixture -----------------------------------------------------------------------------


def test_the_fixture_set_is_what_we_think_it_is():
    assert len(SAMPLES) == 64


@pytest.mark.parametrize("key", sorted(SAMPLE_BYTES))
def test_every_fixture_gives_a_complete_report(key):
    report = analyze(SAMPLE_BYTES[key])
    assert report["status"] == "ok"
    assert report["schema_version"] == REPORT_SCHEMA_VERSION
    assert report["ruleset_version"] == RULESET_VERSION
    assert report["provisional_flag"] in ("flagged", "no_rule_fired")
    assert [r["rule_id"] for r in report["rules"]] == ["PR-01", "PR-02", "PR-03"]
    assert {r["state"] for r in report["rules"]} <= {"fired", "not_fired", "not_applicable"}
    assert report["fired_rule_ids"] == [r["rule_id"] for r in report["rules"] if r["state"] == "fired"]
    assert (report["provisional_flag"] == "flagged") == bool(report["fired_rule_ids"])
    assert report["input"]["sha256"] == hashlib.sha256(SAMPLE_BYTES[key]).hexdigest()
    assert report["input"]["size"] == len(SAMPLE_BYTES[key])
    text = json.dumps(report)  # must be JSON-ready
    assert json.loads(text) == report


def test_reports_are_deterministic():
    for data in SAMPLE_BYTES.values():
        assert analyze(data) == analyze(data)


def test_reports_link_to_labels_by_sha256():
    for v, r in SAMPLES:
        assert analyze(SAMPLE_BYTES[(v, r["sample_id"])])["input"]["sha256"] == r["sha256"]


def test_fired_rules_agree_with_the_findings_they_are_built_on():
    for data in SAMPLE_BYTES.values():
        report = analyze(data)
        findings = set(report["indicators"]["findings"])
        s = states(report)
        assert (s["PR-01"] == "fired") == ("risky_attachment_name" in findings)
        assert (s["PR-02"] == "fired") == ("display_href_mismatch" in findings)
        if s["PR-03"] == "fired":
            assert findings & {"reply_to_differs_from_from", "sender_returnpath_mismatch"}


# Descriptive snapshot on the DEV split of v2 only. It guards against an accidental change to a rule.
# It is not an accuracy claim. Update it deliberately, and never to fit the frozen test split.
DEV_SNAPSHOT = {
    "syn-1002": ["PR-01"], "syn-1003": [], "syn-1007": [], "syn-1008": ["PR-03"],
    "syn-1009": [], "syn-1014": [], "syn-1017": [], "syn-1018": ["PR-02"],
    "syn-1019": ["PR-03"], "syn-1021": ["PR-03"], "syn-1022": [], "syn-1023": [],
    "syn-1028": [], "syn-1029": ["PR-01"], "syn-1031": ["PR-02"], "syn-1032": [],
}


def test_dev_split_snapshot():
    dev = dataset.load_split("v2")["dev"]
    assert sorted(dev) == sorted(DEV_SNAPSHOT)
    for sid in dev:
        assert analyze(SAMPLE_BYTES[("v2", sid)])["fired_rule_ids"] == DEV_SNAPSHOT[sid], sid


# ----- rules on constructed mail -----------------------------------------------------------------


@pytest.mark.parametrize("name", ["invoice.pdf.exe", "run.js", "x.docm", "a\u202egpj.exe"])
def test_pr01_fires_on_risky_attachment_names(name):
    assert states(analyze(with_attachment(name)))["PR-01"] == "fired"


def test_pr01_does_not_fire_on_a_plain_document_and_not_applicable_without_one():
    assert states(analyze(with_attachment("report.pdf")))["PR-01"] == "not_fired"
    assert states(analyze(plain("hi")))["PR-01"] == "not_applicable"


def test_pr01_evidence_names_the_attachment_and_the_reason():
    [rule] = [r for r in analyze(with_attachment("invoice.pdf.exe"))["rules"] if r["rule_id"] == "PR-01"]
    assert "invoice.pdf.exe" in rule["evidence"][0] and "risky extension" in rule["evidence"][0]


def test_pr02_link_text_shows_other_host():
    bad = analyze(html_mail('<a href="https://evil.example/x">https://bank.example/login</a>'))
    assert states(bad)["PR-02"] == "fired"
    assert bad["rules"][1]["evidence"] == ["link text shows bank[.]example but points to evil[.]example"]
    ok = analyze(html_mail('<a href="https://bank.example/x">https://bank.example/login</a>'))
    assert states(ok)["PR-02"] == "not_fired"
    assert states(analyze(html_mail('<a href="https://bank.example/x">click here</a>')))["PR-02"] == "not_applicable"
    assert states(analyze(plain("https://bank.example/x")))["PR-02"] == "not_applicable"


def test_pr03_reply_to_on_another_domain():
    head = HEAD + "Reply-To: boss@other.example\n"
    assert states(analyze(plain("hi", head)))["PR-03"] == "fired"
    same = HEAD + "Reply-To: sam.assist@example.org\n"
    assert states(analyze(plain("hi", same)))["PR-03"] == "not_fired"


def test_pr03_return_path_on_another_domain():
    head = HEAD + "Return-Path: <bounce@elsewhere.example>\n"
    report = analyze(plain("hi", head))
    assert states(report)["PR-03"] == "fired"
    assert "elsewhere[.]example" in report["rules"][2]["evidence"][0]
    same = HEAD + "Return-Path: <bounce@example.org>\n"
    assert states(analyze(plain("hi", same)))["PR-03"] == "not_fired"


def test_pr03_ignores_a_return_path_on_a_known_bulk_mail_service():
    head = HEAD + "Return-Path: <bounce@mail.sendgrid.net>\n"
    report = analyze(plain("hi", head))
    assert report["indicators"]["return_path_is_bulk_service"] is True
    assert states(report)["PR-03"] == "not_fired"
    # a Reply-To mismatch still counts on bulk mail
    both = analyze(plain("hi", head + "Reply-To: x@other.example\n"))
    assert states(both)["PR-03"] == "fired"


def test_pr03_not_applicable_without_a_second_address():
    assert states(analyze(plain("hi")))["PR-03"] == "not_applicable"
    no_from = "To: you@example.net\nSubject: s\nReply-To: x@other.example\n"
    assert states(analyze(plain("hi", no_from)))["PR-03"] == "not_applicable"


def test_missing_data_never_raises_the_flag():
    report = analyze(plain("hello"))
    assert report["provisional_flag"] == "no_rule_fired"
    assert report["fired_rule_ids"] == []
    assert report["not_applicable_rule_ids"] == ["PR-01", "PR-02", "PR-03"]
    bare = analyze(b"Subject: only a subject\n\nbody\n")
    assert bare["provisional_flag"] == "no_rule_fired" and bare["fired_rule_ids"] == []


def test_every_rule_is_documented_in_code():
    assert [r.rule_id for r in RULES] == ["PR-01", "PR-02", "PR-03"]
    for r in RULES:
        assert r.description and r.needs and r.limitation


# ----- rejected, partial and failing input -------------------------------------------------------


def test_empty_input_is_rejected_with_a_report():
    report = analyze(b"")
    assert report["status"] == "rejected" and report["rejected_reason"] == "empty"
    assert report["provisional_flag"] == "not_analysed"
    assert report["indicators"] is None and report["rules"] == []


def test_a_non_bytes_input_gets_a_report_and_no_hash():
    report = analyze("a string")  # type: ignore[arg-type]
    assert report["status"] == "rejected" and report["rejected_reason"] == "not_bytes"
    assert report["input"] == {"sha256": None, "size": None}


def test_too_large_input_is_rejected():
    report = analyze(b"x" * 100, parse_limits=Limits(max_bytes=10))
    assert report["status"] == "rejected" and report["rejected_reason"] == "too_large"
    assert report["input"]["sha256"] == hashlib.sha256(b"x" * 100).hexdigest()


def test_a_limit_hit_makes_the_status_partial():
    body = " ".join(f"https://h{i}.example/p" for i in range(10))
    report = analyze(plain(body), ioc_limits=IocLimits(max_urls=3))
    assert report["status"] == "partial"
    assert report["parse"]["ioc_limits_hit"] == ["max_urls"]
    assert len(report["indicators"]["urls"]) == 3


def test_an_unexpected_error_gives_an_error_report_without_quoting_text(monkeypatch):
    def boom(parsed, limits):
        raise RuntimeError("SECRET BODY TEXT")

    monkeypatch.setattr(analyzer, "extract_iocs", boom)
    report = analyze(plain("hello"))
    assert report["status"] == "error" and report["error_type"] == "RuntimeError"
    assert "SECRET" not in json.dumps(report)
    assert report["provisional_flag"] == "not_analysed"


def test_random_bytes_never_raise():
    import random

    rng = random.Random(7)
    for _ in range(100):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 400)))
        report = analyze(data)
        assert report["status"] in ("ok", "partial", "rejected", "error")
        json.dumps(report)


# ----- privacy and display ----------------------------------------------------------------------


def test_report_holds_no_subject_or_body_text():
    head = HEAD.replace("Subject: s", "Subject: UNIQUE-SUBJECT-TOKEN-91")
    report = analyze(plain("UNIQUE-BODY-TOKEN-77 and https://a.example/x", head))
    dump = json.dumps(report)
    assert "UNIQUE-SUBJECT-TOKEN-91" not in dump and "UNIQUE-BODY-TOKEN-77" not in dump
    assert report["message"]["subject_sha256"] == hashlib.sha256(b"UNIQUE-SUBJECT-TOKEN-91").hexdigest()
    assert report["message"]["subject_chars"] == len("UNIQUE-SUBJECT-TOKEN-91")


def test_displayed_indicators_are_defanged_and_canonical_values_are_kept():
    report = analyze(
        html_mail('<a href="https://evil.example/x?a=1">https://bank.example/</a> mailto:me@evil.example',
                  HEAD + "Received: from x (x [192.0.2.7]) by y\n")
    )
    ind = report["indicators"]
    assert ind["urls"][0]["url"].startswith("https://evil.example/x")
    for u in ind["urls"]:
        assert not re.search(r"(?i)https?://", u["defanged"])
    for e in ind["email_addresses"]:
        assert "[@]" in e["defanged"] and "@" in e["address"] and "@" not in e["defanged"].replace("[@]", "")
    for i in ind["ips"]:
        assert "[.]" in i["defanged"] and "." in i["ip"] and "." not in i["defanged"].replace("[.]", "")
    for h in ind["hostnames"]:
        assert "[.]" in h["defanged"] and "." not in h["defanged"].replace("[.]", "")


def test_json_output_is_ascii_only_even_with_hiding_characters():
    text = triage.dumps(analyze(with_attachment("a\u202egpj.exe")))
    assert text.isascii()
    assert "\u202e" not in text


def test_json_output_is_ascii_even_when_a_file_name_is_not():
    report = analyze(with_attachment("r\u00e9sum\u00e9.exe"))
    assert report["indicators"]["attachments"][0]["filename"] == "r\u00e9sum\u00e9.exe"
    text = triage.dumps(report)
    assert text.isascii() and json.loads(text) == report


# ----- CSV indicator report ---------------------------------------------------------------------


def test_csv_safe_blocks_formulas():
    for cell in ("=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"):
        assert csv_safe(cell).startswith("'")
    assert csv_safe("plain") == "plain" and csv_safe(None) == ""


def test_csv_has_a_header_and_one_row_per_indicator():
    report = analyze(html_mail('<a href="https://evil.example/x">go</a>', HEAD + "Received: from x (x [192.0.2.7]) by y\n"))
    rows = list(csv.reader(io.StringIO(indicator_csv([report]))))
    assert tuple(rows[0]) == CSV_COLUMNS
    assert len(rows) - 1 == len(indicator_rows(report)) > 0
    assert {r[1] for r in rows[1:]} >= {"url", "hostname", "ip", "email"}
    assert all(r[0] == report["input"]["sha256"] for r in rows[1:])
    assert all(not re.search(r"(?i)https?://", r[2]) for r in rows[1:])


def test_csv_neutralises_a_file_name_that_starts_like_a_formula():
    text = indicator_csv([analyze(with_attachment("=HYPERLINK(1).exe"))])
    rows = list(csv.reader(io.StringIO(text)))
    cell = [r[2] for r in rows if r[1] == "attachment"][0]
    assert cell.startswith("'=")


def test_csv_of_a_rejected_report_is_only_the_header():
    assert indicator_csv([analyze(b"")]).strip() == ",".join(CSV_COLUMNS)


# ----- DATA-04: the analyzer never reads labels (behaviour, not just source) ----------------------

_EVENTS: list[str] = []
_ACTIVE = [False]
_WATCHED = ("open", "socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "ctypes.")


def _hook(event: str, args: tuple) -> None:
    if _ACTIVE[0] and event.startswith(_WATCHED):
        _EVENTS.append(event)


sys.addaudithook(_hook)


def _record(func):
    _EVENTS.clear()
    _ACTIVE[0] = True
    try:
        func()
    finally:
        _ACTIVE[0] = False
    return list(_EVENTS)


def test_the_audit_hook_really_sees_a_file_open():
    assert any(e.startswith("open") for e in _record(lambda: open(ANALYZER_SRC, "rb").close()))


def test_analysis_opens_no_file_socket_or_program():
    for data in SAMPLE_BYTES.values():  # warm up codecs and lazy imports
        analyze(data)
    assert _record(lambda: [analyze(d) for d in SAMPLE_BYTES.values()]) == []


def test_scrambled_labels_change_nothing(monkeypatch):
    before = {k: analyze(d) for k, d in SAMPLE_BYTES.items()}

    def junk(*args, **kwargs):
        raise AssertionError("the analyzer touched the dataset module")

    for name in ("load_labels", "load_split", "labels_path", "split_path", "samples_path", "joined_records"):
        monkeypatch.setattr(dataset, name, junk)
    after = {k: analyze(d) for k, d in SAMPLE_BYTES.items()}
    assert before == after


def test_a_copy_of_src_with_no_data_folder_gives_identical_reports(tmp_path):
    work = tmp_path / "work"
    shutil.copytree(ROOT / "src", work / "src", ignore=shutil.ignore_patterns("__pycache__"))
    inputs = tmp_path / "in"
    inputs.mkdir()
    for (v, sid), data in SAMPLE_BYTES.items():
        if v == "v2":
            (inputs / f"{sid}.eml").write_bytes(data)
    out = tmp_path / "out"
    run = subprocess.run(
        [sys.executable, "-m", "src.triage", *map(str, sorted(inputs.glob("*.eml"))), "--out", str(out)],
        cwd=work, capture_output=True, text=True, timeout=120,
    )
    assert run.returncode == 0, run.stderr
    assert not (work / "data").exists()
    files = sorted(out.glob("*.json"))
    assert len(files) == 32
    for f in files:
        report = json.loads(f.read_text(encoding="utf-8"))
        assert report == analyze(SAMPLE_BYTES[("v2", next(s for (v, s), d in SAMPLE_BYTES.items()
                                                          if v == "v2" and hashlib.sha256(d).hexdigest() == f.stem))])


ALLOWED_ANALYZER_IMPORTS = {"__future__", "csv", "hashlib", "io", "dataclasses", ".authentication", ".email_parser", ".ioc_extractor"}
ALLOWED_TRIAGE_IMPORTS = {"__future__", "argparse", "json", "re", "sys", "pathlib", ".analyzer", ".authentication", ".email_parser"}
BANNED = (
    "subprocess", "socket", "import os", "from os", "urllib", "requests", "urlopen", "eval(", "exec(",
    "__import__", "pickle", "shutil", "tempfile", "ctypes", "gethostbyname", "src.dataset", ".dataset",
    "labels", "'verdict'", '"verdict"', "splits", "data/labels",
)


def _code(path: Path) -> str:
    text = re.sub(r'""".*?"""', "", path.read_text(encoding="utf-8"), flags=re.S)
    return "\n".join(line.split("  #")[0] for line in text.splitlines())


def _imports(path: Path) -> set[str]:
    return set(re.findall(r"^\s*(?:import|from)\s+([\w.]+)", path.read_text(encoding="utf-8"), flags=re.M))


def test_analyzer_imports_only_allowed_modules_and_never_the_dataset():
    assert _imports(ANALYZER_SRC) <= ALLOWED_ANALYZER_IMPORTS, _imports(ANALYZER_SRC) - ALLOWED_ANALYZER_IMPORTS


def test_cli_imports_only_allowed_modules_and_never_the_dataset():
    assert _imports(TRIAGE_SRC) <= ALLOWED_TRIAGE_IMPORTS, _imports(TRIAGE_SRC) - ALLOWED_TRIAGE_IMPORTS


@pytest.mark.parametrize("path", [ANALYZER_SRC, TRIAGE_SRC])
def test_no_banned_tokens(path):
    code = _code(path)
    assert [t for t in BANNED if t in code] == []


def test_the_analyzer_has_no_way_to_open_a_file():
    assert "open(" not in _code(ANALYZER_SRC) and "pathlib" not in _code(ANALYZER_SRC)


# ----- documentation matches the code ------------------------------------------------------------


def test_triage_doc_lists_the_rules_and_versions():
    doc = (ROOT / "docs" / "triage.md").read_text(encoding="utf-8")
    for rule in RULES:
        assert f"`{rule.rule_id}`" in doc and f"`{rule.name}`" in doc
    assert f"`{REPORT_SCHEMA_VERSION}`" in doc and f"`{RULESET_VERSION}`" in doc


# ----- scripts/triage_fixtures.py ----------------------------------------------------------------


def _load_script():
    spec = importlib.util.spec_from_file_location("triage_fixtures", ROOT / "scripts" / "triage_fixtures.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fixture_script_links_dev_reports_to_labels_by_hash():
    script = _load_script()
    export = script.run("v2", "dev", allow_test=False)
    assert export["split"] == "dev" and len(export["records"]) == 16
    assert {r["sample_id"] for r in export["records"]} == set(dataset.load_split("v2")["dev"])
    assert all(r["split"] == "dev" and r["status"] == "ok" for r in export["records"])
    text = script.summary(export)
    assert "Not accuracy" in text


def test_fixture_script_refuses_the_test_split_without_the_flag():
    script = _load_script()
    for split in ("test", "all"):
        with pytest.raises(SystemExit):
            script.run("v2", split, allow_test=False)


def test_fixture_script_structure_on_all_fixtures_with_the_flag():
    # Structure only (hashes match, status ok). No rule result from the test split is read or used.
    script = _load_script()
    export = script.run("v2", "all", allow_test=True)
    assert len(export["records"]) == 32
    assert all(r["status"] == "ok" for r in export["records"])
