"""Tests for the synthetic labelled dataset (Phase 2).

Covers DATA-01 to DATA-05 and SEC-13. Standard library and pytest only.
Every general check runs on both dataset versions. v1 is kept unchanged and is
deprecated; v2 is current. Version-specific tests are at the end.
"""
from __future__ import annotations

import csv
import importlib.util
import ipaddress
import json
import re
import shutil
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from src import dataset as ds

ROOT = Path(__file__).resolve().parents[1]

# The digest of each frozen test set, written here on purpose: changing a test
# set means editing this constant, which shows up in the diff (DATA-05).
FROZEN_TEST_DIGESTS = {
    "v1": "e65d6f43554216e124377466b0045f14c41b181c40ca83f2f564f50b07e84c93",
    "v2": "d429e717e0795c344556500c94d90330080b2d407e59aa8622d04703b8fb7052",
}

# The bar for "no single structural feature separates the classes" on v2. It was
# fixed before v2 was generated: no one-feature rule may be perfect, and none may
# score above this on dev, test or all. Always guessing "malicious" scores 0.571.
SHORTCUT_CAP = 0.80

RESERVED_SUFFIXES = (".example", ".example.com", ".example.net", ".example.org")
RESERVED_HOSTS = {"example.com", "example.net", "example.org"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".docm", ".xlsm", ".iso", ".lnk"}
URL_RE = re.compile(r"https?://[^\s\"'<>]+")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FAIL_VALUES = {"fail", "softfail", "permerror", "temperror"}

# Label fields and paths that only src/dataset.py may mention (DATA-04).
FORBIDDEN_IN_ANALYZER = (
    "data/labels", "labels_v1", "labels_v2", "src.dataset", "from .dataset", "import dataset",
    "expected_findings", "expected_iocs", "expected_auth_claims", "group_id", "split_v1", "split_v2",
)


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def make_fixtures():
    return _load_script("make_fixtures")


@pytest.fixture(scope="module")
def probe():
    return _load_script("shortcut_probe")


@pytest.fixture(scope="module", params=ds.VERSIONS)
def version(request):
    return request.param


@pytest.fixture(scope="module")
def labels(version):
    return ds.load_labels(version)


@pytest.fixture(scope="module")
def split(version):
    return ds.load_split(version)


@pytest.fixture(scope="module")
def sdir(version):
    return ds.samples_path(version)


@pytest.fixture(scope="module")
def parsed(labels, sdir):
    out = {}
    for rec in labels["samples"]:
        raw = (sdir / rec["file"]).read_bytes()
        out[rec["sample_id"]] = (raw, BytesParser(policy=policy.default).parsebytes(raw))
    return out


def host_ok(host: str) -> bool:
    host = host.strip(".").lower()
    return host in RESERVED_HOSTS or host.endswith(RESERVED_SUFFIXES)


def text_parts(msg):
    return [p.get_content() for p in msg.walk() if p.get_content_type() in ("text/plain", "text/html")]


# ----- schema, counts, files ----------------------------------------------

def test_dataset_is_valid(labels, split, version):
    assert ds.validate_dataset(labels, split, version) == []


def test_design_counts(labels, split):
    recs = labels["samples"]
    assert len(recs) == 32
    counts = {v: sum(r["verdict"] == v for r in recs) for v in ds.VERDICTS}
    assert counts == {"malicious": 16, "suspicious": 4, "benign": 12}
    assert len(split["dev"]) == 16 and len(split["test"]) == 16
    for scenario in ds.SCENARIOS:
        in_scenario = [r["sample_id"] for r in recs if r["scenario"] == scenario]
        assert len(in_scenario) == 4
        assert sum(i in split["test"] for i in in_scenario) == 2


def test_schema_version_and_flags(labels):
    assert labels["schema_version"] == ds.SCHEMA_VERSION
    for rec in labels["samples"]:
        assert rec["schema_version"] == ds.SCHEMA_VERSION
        assert rec["synthetic"] is True
        assert re.fullmatch(r"syn-\d{4}", rec["sample_id"])


def test_file_names_carry_no_label(sdir):
    files = list(sdir.glob("*.eml"))
    assert len(files) == 32
    for p in files:
        assert re.fullmatch(r"syn-\d{4}\.eml", p.name)


def test_emls_use_crlf_only(parsed):
    for sid, (raw, _msg) in parsed.items():
        assert raw.count(b"\n") == raw.count(b"\r\n"), sid
        assert raw.isascii(), sid


def test_validate_record_rejects_bad_records(labels):
    good = dict(labels["samples"][0])
    assert ds.validate_record(good) == []
    assert ds.validate_record(dict(good, verdict="evil"))
    assert ds.validate_record({k: v for k, v in good.items() if k != "scenario"})
    malicious = next(r for r in labels["samples"] if r["verdict"] == "malicious")
    assert ds.validate_record(dict(malicious, attack_techniques=[]))
    benign = next(r for r in labels["samples"] if r["verdict"] == "benign")
    assert ds.validate_record(dict(benign, attack_techniques=["T1566.002"]))
    assert ds.validate_record(dict(good, expected_findings=["made_up_code"]))


# ----- safety of the fixtures (SEC-13) -------------------------------------

def test_only_reserved_names_and_documentation_ips(parsed):
    for sid, (raw, msg) in parsed.items():
        text = raw.decode("ascii")
        hosts = set()
        for hdr in ("From", "To", "Reply-To", "Return-Path"):
            for value in msg.get_all(hdr, []):
                addr = parseaddr(str(value))[1]
                if addr:
                    hosts.add(addr.split("@")[1])
        for body in text_parts(msg):
            for url in URL_RE.findall(body):
                hosts.add(urlsplit(url).hostname)
        hosts.add(str(msg["Message-ID"]).strip("<>").split("@")[1])
        for value in msg.get_all("Received", []):
            hosts.update(re.findall(r"(?:from|by) ([A-Za-z0-9.-]+)", str(value)))
        for value in msg.get_all("Authentication-Results", []):
            hosts.update(re.findall(r"(?:smtp\.mailfrom|header\.d|header\.from)=([^\s;]+)", str(value)))
            hosts.add(str(value).split(";")[0].strip())
        unsub = msg.get("List-Unsubscribe")
        if unsub:
            hosts.add(re.search(r"@([^>]+)>", str(unsub)).group(1))
        for h in hosts:
            assert host_ok(h), f"{sid}: {h} is not a reserved name"
        for ip in IPV4_RE.findall(text):
            assert any(ipaddress.ip_address(ip) in net for net in DOC_NETS), f"{sid}: {ip}"


def test_attachments_hold_only_a_marker(labels, parsed):
    found = 0
    for sid, (_raw, msg) in parsed.items():
        for att in msg.iter_attachments():
            found += 1
            data = att.get_content()
            assert data.startswith(b"SYNTHETIC FIXTURE - NOT A REAL FILE"), sid
            assert len(data) < 200
    assert found == sum(len(r["expected_iocs"]["attachments"]) for r in labels["samples"]) >= 6


# ----- labels match the files (no silent mislabelling) ---------------------

def test_expected_fields_match_the_files(labels, parsed):
    for rec in labels["samples"]:
        sid = rec["sample_id"]
        raw, msg = parsed[sid]
        hdr = msg.get("Authentication-Results")
        if hdr is None:
            claims = {"spf": "absent", "dkim": "absent", "dmarc": "absent"}
        else:
            claims = {k: re.search(rf"\b{k}=(\w+)", str(hdr)).group(1) for k in ("spf", "dkim", "dmarc")}
        assert claims == rec["expected_auth_claims"], sid
        atts = [{"filename": a.get_filename(), "sha256": ds.sha256_bytes(a.get_content())}
                for a in msg.iter_attachments()]
        assert atts == rec["expected_iocs"]["attachments"], sid
        urls = []
        for body in text_parts(msg):
            for u in URL_RE.findall(body):
                if u not in urls:
                    urls.append(u)
        assert urls == rec["expected_iocs"]["urls"], sid
        hosts = []
        for u in urls:
            h = urlsplit(u).hostname
            if h not in hosts:
                hosts.append(h)
        assert hosts == rec["expected_iocs"]["hostnames"], sid
        ips = re.findall(r"\[(\d+\.\d+\.\d+\.\d+)\]", " ".join(str(v) for v in msg.get_all("Received")))
        assert ips == rec["expected_iocs"]["ips"], sid
        addrs = []
        for h in ("Return-Path", "From", "To", "Reply-To"):
            v = msg.get(h)
            if v:
                a = parseaddr(str(v))[1].lower()
                if a not in addrs:
                    addrs.append(a)
        assert addrs == rec["expected_iocs"]["email_addresses"], sid


def test_mechanical_finding_codes_match_the_files(labels, parsed):
    """Codes a script can check are checked in both directions; the rest are judgement."""
    for rec in labels["samples"]:
        sid = rec["sample_id"]
        _raw, msg = parsed[sid]
        findings = set(rec["expected_findings"])
        from_dom = parseaddr(str(msg["From"]))[1].split("@")[1]
        rp_dom = parseaddr(str(msg["Return-Path"]))[1].split("@")[1]
        reply = msg.get("Reply-To")
        names = [a.get_filename().lower() for a in msg.iter_attachments()]
        risky = any(Path(n).suffix in RISKY_EXT for n in names)
        html = next((p.get_content() for p in msg.walk() if p.get_content_type() == "text/html"), "")
        mismatch = any(
            urlsplit(text).hostname != urlsplit(href).hostname
            for href, text in re.findall(r'<a href="([^"]+)">(https?://[^<]+)</a>', html)
        )
        has_query = any("?" in u for u in rec["expected_iocs"]["urls"])
        checks = {
            "sender_returnpath_mismatch": from_dom != rp_dom,
            "reply_to_differs_from_from": bool(reply) and parseaddr(str(reply))[1].split("@")[1] != from_dom,
            "auth_fail_claimed": any(v in FAIL_VALUES for v in rec["expected_auth_claims"].values()),
            "auth_missing": msg.get("Authentication-Results") is None,
            "risky_attachment_name": risky,
            "display_href_mismatch": mismatch,
            "url_query_string": has_query,
        }
        for code, truth in checks.items():
            assert (code in findings) == truth, f"{sid}: {code}"


# ----- reproducibility ------------------------------------------------------

def test_generator_reproduces_committed_files(make_fixtures, version):
    files = make_fixtures.build_all(version)
    assert len(files) == 34
    for rel, data in files.items():
        assert (ROOT / rel).read_bytes() == data, rel


# ----- freeze (DATA-05) ------------------------------------------------------

def test_test_set_is_frozen(labels, split, version):
    assert ds.verify_freeze(labels, split, version) == []
    assert split["frozen"] is True
    assert split["test_digest_sha256"] == FROZEN_TEST_DIGESTS[version]


def test_freeze_check_detects_an_edited_email(labels, split, version, sdir, tmp_path):
    target = tmp_path / "synthetic"
    shutil.copytree(sdir, target)
    path = target / f"{split['test'][0]}.eml"
    path.write_bytes(path.read_bytes() + b"x")
    assert ds.verify_freeze(labels, split, version, samples_dir=target)


def test_freeze_check_detects_an_edited_label(labels, split, version):
    tampered = json.loads(json.dumps(labels))
    sid = split["test"][0]
    for rec in tampered["samples"]:
        if rec["sample_id"] == sid:
            rec["verdict"] = "benign" if rec["verdict"] != "benign" else "malicious"
    assert ds.verify_freeze(tampered, split, version)


def test_groups_do_not_straddle_the_split(labels, split):
    side = {i: "dev" for i in split["dev"]}
    side.update({i: "test" for i in split["test"]})
    sides = {}
    for rec in labels["samples"]:
        sides.setdefault(rec["group_id"], set()).add(side[rec["sample_id"]])
    assert all(len(s) == 1 for s in sides.values())


# ----- export (DATA-03) ------------------------------------------------------

def test_export_json_and_csv(labels, split, version, tmp_path):
    jpath = ds.export_json(tmp_path, labels, split)
    cpath = ds.export_csv(tmp_path, labels, split)
    assert jpath.name == f"dataset_{version}.json" and cpath.name == f"dataset_{version}.csv"
    doc = json.loads(jpath.read_text(encoding="utf-8"))
    assert doc["synthetic"] is True and doc["split_id"] == split["split_id"]
    assert doc["dataset_version"] == version
    assert len(doc["samples"]) == 32
    assert {s["split"] for s in doc["samples"]} == {"dev", "test"}
    with open(cpath, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert tuple(rows[0].keys()) == ds.CSV_COLUMNS
    assert len(rows) == 32
    assert sum(r["split"] == "test" for r in rows) == 16
    by_id = {r["sample_id"]: r for r in rows}
    for s in doc["samples"]:
        row = by_id[s["sample_id"]]
        assert row["verdict"] == s["verdict"]
        assert row["expected_findings"] == ";".join(s["expected_findings"])
        assert row["auth_spf"] == s["expected_auth_claims"]["spf"]


# ----- the analyzer never reads labels (DATA-04): static guard -------------

def test_no_module_except_dataset_mentions_labels():
    """A static guard: no source module other than src/dataset.py mentions label files or fields.

    The stronger, behavioural proof comes in Phase 3, when the analyzer's only
    input is the raw email bytes.
    """
    offenders = []
    files = [p for p in (ROOT / "src").glob("*.py") if p.name != "dataset.py"] + [ROOT / "app.py"]
    for path in files:
        text = path.read_text(encoding="utf-8")
        for word in FORBIDDEN_IN_ANALYZER:
            if word in text:
                offenders.append((path.name, word))
    assert offenders == []


# ===== version-specific: v1 (deprecated) and v2 (current) ====================

def test_default_version_is_the_current_one():
    assert ds.DEFAULT_VERSION == "v2"


def test_sample_ids_and_emails_are_not_shared_between_versions():
    ids = {v: {r["sample_id"] for r in ds.load_labels(v)["samples"]} for v in ds.VERSIONS}
    assert ids["v1"].isdisjoint(ids["v2"])
    hashes = {v: {r["sha256"] for r in ds.load_labels(v)["samples"]} for v in ds.VERSIONS}
    assert hashes["v1"].isdisjoint(hashes["v2"]), "an email appears in both versions"
    assert all(i.startswith("syn-1") for i in ids["v2"])


def test_v2_records_what_it_supersedes():
    labels, split = ds.load_labels("v2"), ds.load_split("v2")
    assert labels["supersedes"] == "v1" and split["supersedes"] == "split_v1"
    assert split["supersedes_reason"].strip()
    assert "supersedes" not in ds.load_labels("v1")


def test_v1_shortcut_is_on_record(probe):
    """v1 is deprecated because one structural feature separated the test set perfectly.

    This pins that fact, so the reason for v2 stays checkable and the probe is
    shown to detect a real shortcut.
    """
    res = probe.probe(probe.load("v1"))
    best_test, rules = res["best"]["test"]
    assert best_test == 1.0
    assert ("auth:all_pass", False) in rules
    assert res["dev_pick"][1] and all(acc == 1.0 for _rule, acc in res["dev_pick"][1])


def test_v2_has_no_structural_shortcut(probe):
    res = probe.probe(probe.load("v2"))
    for split in ("dev", "test", "all"):
        best, _rules = res["best"][split]
        assert res["perfect"][split] == [], split
        assert best <= SHORTCUT_CAP, (split, best)
    for _rule, acc in res["dev_pick"][1]:
        assert acc <= SHORTCUT_CAP


def test_v2_benign_and_malicious_share_the_same_oddities(probe):
    """The v2 design promise, checked directly: each of these is seen in both classes."""
    rows = probe.load("v2")

    def count(verdict, name):
        return sum(bool(r["f"].get(name)) for r in rows if r["verdict"] == verdict)

    for name in ("has_header:list-unsubscribe", "has_header:reply-to", "auth:header_absent",
                 "auth:any_fail", "returnpath_domain_differs_from_from", "body:has_html",
                 "body:has_attachment", "body:has_url", "auth:all_pass"):
        assert count("malicious", name) >= 1, f"no malicious sample has {name}"
        assert count("benign", name) >= 1, f"no benign sample has {name}"
    for name in ("body:has_url", "body:has_html", "auth:all_pass", "body:has_attachment"):
        assert sum(not r["f"].get(name) for r in rows if r["verdict"] == "malicious") >= 1
        assert sum(not r["f"].get(name) for r in rows if r["verdict"] == "benign") >= 1
