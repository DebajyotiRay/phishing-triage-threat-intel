"""Tests for scripts/real_probe.py (Phase 2c, Tier B confound probe).

Everything here uses small stand-in archives built from invented messages in a
temporary folder. No real corpus is needed or touched. The probe must (1) compute
the features it says it computes, (2) score them correctly, (3) never parse a
test-half message, (4) refuse unless the archives match the frozen manifest, and
(5) print counts and fixed feature names only.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "real_probe.py"

_pspec = importlib.util.spec_from_file_location("real_probe", SCRIPT)
probe = importlib.util.module_from_spec(_pspec)
_pspec.loader.exec_module(probe)

_tspec = importlib.util.spec_from_file_location("trc", ROOT / "tests" / "test_real_corpus.py")
trc = importlib.util.module_from_spec(_tspec)
_tspec.loader.exec_module(trc)
rc = trc.rc


# ---------------------------------------------------------------- builders

def pmsg(i: int, domain: str, year: int, extra: str = "") -> bytes:
    return (f"From: Person {i} <p{i}@{domain}>\r\nTo: rcpt@example.net\r\n"
            f"Date: Mon, 03 Mar {year} 10:00:00 +0000\r\nSubject: SUBJCANARY {i}\r\n"
            f"Message-ID: <{i}@{domain}>\r\n{extra}\r\nbody {i}\r\n").encode("ascii")


def build_set(tmp_path: Path, duplicate: bool = False):
    """24 'phishing' messages (DKIM on the even ones, X-Mailer on every third, year 2024) and
    30 'ham' messages (X-Spam-Status on every fourth, year 2002). Returns (root, truth)."""
    truth = {}                                           # sha -> (label, dkim, xmailer, xspam)
    pot = {}
    for i in range(24):
        extra = ("DKIM-Signature: v=1\r\n" if i % 2 == 0 else "") + ("X-Mailer: m\r\n" if i % 3 == 0 else "")
        data = pmsg(i, f"potdomain{i // 3}.example", 2024, extra)
        pot[f"repo-main/email/s{i}.eml"] = data
        truth[hashlib.sha256(data).hexdigest()] = ("malicious", i % 2 == 0, i % 3 == 0, False)
    if duplicate:                                        # every message again, under a second name
        for name in list(pot):
            pot[name.replace("/s", "/copy-of-s")] = pot[name]
    ham, n = {}, 0
    for group, count in (("easy_ham", 16), ("easy_ham_2", 8), ("hard_ham", 6)):
        members = {}
        for k in range(count):
            n += 1
            data = pmsg(1000 + n, f"hamdomain{n // 2}.example", 2002, "X-Spam-Status: No\r\n" if n % 4 == 0 else "")
            members[f"{group}/{trc.sa_name(k + 1, data)}"] = data
            truth[hashlib.sha256(data).hexdigest()] = ("benign", False, False, n % 4 == 0)
        ham[group] = members
    root = trc.make_root(tmp_path, pot=pot, ham=ham)
    with contextlib.redirect_stdout(io.StringIO()):       # the freeze report is not what these tests look at
        assert rc.main(["freeze", "--confirm", "--root", str(root)]) == 0
    return root, truth


def dev_shas(root: Path):
    doc = json.loads((root / "data" / "raw" / rc.MANIFEST_NAME).read_text(encoding="utf-8"))
    return {e["sha256"] for e in doc["entries"] if e["split"] == "dev"}, \
           {e["sha256"] for e in doc["entries"] if e["split"] == "test"}


def feats(headers: str):
    out, errors = probe.extract_features((headers + "\r\n\r\nbody\r\n").encode("ascii"))
    assert errors == 0
    return out


# ---------------------------------------------------------------- feature definitions

R3 = "".join(f"Received: from a{i}.example by b.example; Mon, 03 Mar 2024\r\n" for i in range(3))
R2 = "".join(f"Received: from a{i}.example by b.example; Mon, 03 Mar 2024\r\n" for i in range(2))
H20 = "".join(f"X-A{i}: v\r\n" for i in range(20))
H5 = "".join(f"X-A{i}: v\r\n" for i in range(5))
FROM = "From: a@x.example\r\n"

# name: (headers where it is True, headers where it is False, headers where it is not applicable or None)
TABLE = {
    "has_message_id": ("Message-ID: <1@x.example>", "Subject: s", None),
    "has_subject": ("Subject: s", "From: a@x.example", None),
    "has_date": ("Date: Mon, 03 Mar 2024 10:00:00 +0000", "Subject: s", None),
    "has_mime_version": ("MIME-Version: 1.0", "Subject: s", None),
    "has_return_path": ("Return-Path: <a@x.example>", "Subject: s", None),
    "has_delivered_to": ("Delivered-To: a@x.example", "Subject: s", None),
    "has_sender_header": ("Sender: a@x.example", "Subject: s", None),
    "has_reply_to": ("Reply-To: a@x.example", "Subject: s", None),
    "has_precedence": ("Precedence: bulk", "Subject: s", None),
    "has_list_unsubscribe": ("List-Unsubscribe: <mailto:a@x.example>", "Subject: s", None),
    "has_list_id": ("List-Id: <l.x.example>", "Subject: s", None),
    "has_x_mailer": ("X-Mailer: m", "Subject: s", None),
    "has_user_agent": ("User-Agent: u", "Subject: s", None),
    "has_x_originating_ip": ("X-Originating-IP: [192.0.2.1]", "Subject: s", None),
    "has_priority_header": ("Importance: high", "Subject: s", None),
    "has_received_spf": ("Received-SPF: pass", "Subject: s", None),
    "has_dkim_signature": ("DKIM-Signature: v=1", "Subject: s", None),
    "has_authentication_results": ("Authentication-Results: mx; dkim=pass", "Subject: s", None),
    "has_arc_headers": ("ARC-Seal: i=1", "Subject: s", None),
    "has_x_spam_headers": ("X-Spam-Status: No", "Subject: s", None),
    "has_x_google_headers": ("X-Google-Smtp-Source: abc", "Subject: s", None),
    "has_x_ms_headers": ("X-MS-Exchange-Organization-AuthAs: Anonymous", "Subject: s", None),
    "received_3_or_more": (R3, R2, None),
    "header_count_20_or_more": (H20, H5, None),
    "top_level_multipart": ("Content-Type: multipart/mixed; boundary=b", "Content-Type: text/plain", None),
    "top_level_text_html": ("Content-Type: text/html; charset=utf-8", "Content-Type: text/plain", None),
    "top_level_text_plain": ("Content-Type: text/plain", "Content-Type: text/html", None),
    "multipart_alternative": ("Content-Type: multipart/alternative; boundary=b",
                              "Content-Type: multipart/mixed; boundary=b", None),
    "multipart_mixed": ("Content-Type: multipart/mixed; boundary=b",
                        "Content-Type: multipart/alternative; boundary=b", None),
    "encoding_base64": ("Content-Transfer-Encoding: base64", "Content-Transfer-Encoding: 7bit", None),
    "encoding_quoted_printable": ("Content-Transfer-Encoding: quoted-printable",
                                  "Content-Transfer-Encoding: 7bit", None),
    "charset_utf8": ("Content-Type: text/plain; charset=utf-8", "Content-Type: text/plain; charset=iso-8859-1",
                     "Content-Type: text/plain"),
    "charset_ascii_or_latin1": ("Content-Type: text/plain; charset=us-ascii",
                                "Content-Type: text/plain; charset=utf-8", "Content-Type: text/plain"),
    "from_has_display_name": ("From: Person <a@x.example>", "From: a@x.example", "Subject: s"),
    "from_domain_has_digit_or_hyphen": ("From: a@my-bank.example", "From: a@mail.bank.example", "Subject: s"),
    "reply_to_domain_differs_from_from": (FROM + "Reply-To: b@y.example", FROM + "Reply-To: b@x.example", FROM),
    "message_id_domain_matches_from": (FROM + "Message-ID: <1@x.example>", FROM + "Message-ID: <1@y.example>", FROM),
    "date_year_2010_or_later": ("Date: Mon, 03 Mar 2024 10:00:00 +0000", "Date: Mon, 03 Mar 2002 10:00:00 +0000",
                                "Subject: s"),
}


def test_the_table_covers_every_feature_and_nothing_else():
    assert set(TABLE) == set(probe.FEATURES)


@pytest.mark.parametrize("name", sorted(TABLE))
def test_each_feature_is_true_false_and_not_applicable_where_it_should_be(name):
    yes, no, none_case = TABLE[name]
    assert feats(yes)[name] is True, name
    assert feats(no)[name] is False, name
    if none_case is not None:
        assert feats(none_case)[name] is None, name


def test_feature_edge_cases():
    assert feats("Date: garbage")["date_year_2010_or_later"] is None                 # unreadable date
    assert feats("Date: Mon, 03 Mar 1985 10:00:00 +0000")["date_year_2010_or_later"] is None   # outside 1990 to 2100
    assert feats("Date: Mon, 03 Mar 2033 10:00:00 +0000")["date_year_2010_or_later"] is True
    assert feats("From: a@bank1.example")["from_domain_has_digit_or_hyphen"] is True
    assert feats("From: a@mail.bank.example")["from_domain_has_digit_or_hyphen"] is False   # only the name before the last dot
    assert feats("Subject: s")["top_level_text_plain"] is True                      # the default when no Content-Type
    assert feats("From: <>")["from_has_display_name"] in (False, None)
    assert feats("From: nobody")["from_domain_has_digit_or_hyphen"] is None         # no address, no domain


def test_a_feature_that_raises_is_counted_and_treated_as_not_applicable(monkeypatch):
    def boom(_m):
        raise ValueError("odd header")
    monkeypatch.setitem(probe.FEATURES, "has_message_id", boom)
    out, errors = probe.extract_features(b"Subject: s\r\n\r\nbody")
    assert out["has_message_id"] is None and errors == 1 and out["has_subject"] is True


def test_headers_only_parsing_ignores_the_body():
    a, _ = probe.extract_features(b"Subject: s\r\n\r\nDKIM-Signature: v=1\r\nX-Mailer: m\r\n")
    assert a["has_dkim_signature"] is False and a["has_x_mailer"] is False


# ---------------------------------------------------------------- scoring

def test_score_rules_symmetric_and_exact():
    best = probe.score_rules(90, 100, 10, 100)
    assert best["rule"] == "true" and best["tpr"] == 0.9 and best["tnr"] == 0.9
    assert best["balanced"] == pytest.approx(0.9) and best["accuracy"] == pytest.approx(0.9)
    flipped = probe.score_rules(10, 100, 90, 100)
    assert flipped["rule"] == "false" and flipped["balanced"] == pytest.approx(0.9)


def test_score_rules_is_chosen_by_balanced_accuracy_not_plain_accuracy():
    best = probe.score_rules(50, 90, 6, 10)       # 'true' has higher accuracy (0.54), 'false' higher balanced
    assert best["rule"] == "false"
    assert best["balanced"] == pytest.approx((40 / 90 + 6 / 10) / 2)
    assert best["accuracy"] == pytest.approx((40 + 6) / 100)


def test_a_feature_every_message_has_is_no_better_than_a_constant():
    best = probe.score_rules(100, 100, 20, 20)
    assert best["balanced"] == pytest.approx(0.5)


def test_score_rules_without_both_classes_is_none():
    assert probe.score_rules(0, 0, 3, 10) is None
    assert probe.score_rules(3, 10, 0, 0) is None


# ---------------------------------------------------------------- the whole run

def test_probe_counts_match_an_independent_count_on_the_dev_half(tmp_path):
    root, truth = build_set(tmp_path)
    dev, test = dev_shas(root)
    assert dev and test
    res = probe.run_probe(root)
    exp = {"malicious": [0, 0, 0, 0], "benign": [0, 0, 0, 0]}        # n, dkim, xmailer, xspam
    for sha in dev:
        label, dkim, xm, xs = truth[sha]
        e = exp[label]
        e[0] += 1; e[1] += dkim; e[2] += xm; e[3] += xs
    assert res["sizes"]["malicious"] == exp["malicious"][0] and res["sizes"]["benign"] == exp["benign"][0]
    for name, idx in (("has_dkim_signature", 1), ("has_x_mailer", 2), ("has_x_spam_headers", 3)):
        row = res["rows"][name]
        assert row["mal_yes"] == exp["malicious"][idx] and row["mal_n"] == exp["malicious"][0], name
        assert row["ben_yes"] == exp["benign"][idx] and row["ben_n"] == exp["benign"][0], name
    year = res["rows"]["date_year_2010_or_later"]
    assert year["best"]["rule"] == "true" and year["best"]["balanced"] == 1.0     # era separates the stand-ins
    assert res["rows"]["has_message_id"]["best"]["balanced"] == pytest.approx(0.5)  # every message has one
    charset = res["rows"]["charset_utf8"]                       # no stand-in has a charset: not applicable, not 'false'
    assert charset["mal_n"] == 0 and charset["ben_n"] == 0 and charset["best"] is None
    assert res["errors"] == 0 and res["test_digest"] == json.loads(
        (root / "data" / "raw" / rc.MANIFEST_NAME).read_text(encoding="utf-8"))["test_digest"]


def test_test_half_messages_are_never_parsed(tmp_path, monkeypatch):
    root, truth = build_set(tmp_path)
    dev, test = dev_shas(root)
    seen = []
    real = probe.extract_features

    def spy(data):
        sha = hashlib.sha256(data).hexdigest()
        assert sha not in test, "a test-half message was parsed"
        seen.append(sha)
        return real(data)

    monkeypatch.setattr(probe, "extract_features", spy)
    probe.run_probe(root)
    assert set(seen) == dev and len(seen) == len(dev)


def test_exact_duplicate_messages_are_parsed_once(tmp_path, monkeypatch):
    root, truth = build_set(tmp_path, duplicate=True)
    dev, _test = dev_shas(root)
    assert dev and len(truth) == len(dev) + len(_test)
    calls = []
    real = probe.extract_features

    def spy(data):
        calls.append(hashlib.sha256(data).hexdigest())
        return real(data)

    monkeypatch.setattr(probe, "extract_features", spy)
    probe.run_probe(root)
    assert len(calls) == len(set(calls)) == len(dev)


def _all_members(root: Path):
    import zipfile
    with zipfile.ZipFile(next((root / "data" / "raw" / "phishing_pot").glob("*.zip"))) as zf:
        for info in zf.infolist():
            yield info.filename, zf.read(info)


def test_nothing_is_written_and_the_archives_are_untouched(tmp_path):
    root, _truth = build_set(tmp_path)
    before = trc.tree(root)
    probe.run_probe(root)
    assert trc.tree(root) == before


def test_no_manifest_means_refusal(tmp_path, capsys):
    root = trc.make_root(tmp_path)
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert "not frozen" in captured.err and captured.out == ""


def test_changed_archives_are_refused_and_no_table_is_printed(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    members = dict(_all_members(root))
    members["repo-main/email/extra.eml"] = pmsg(99, "extradomain.example", 2024)
    trc.write_zip(next((root / "data" / "raw" / "phishing_pot").glob("*.zip")), members)
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert "do not match" in captured.err and captured.out == ""


def test_a_changed_manifest_digest_is_refused(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    path = root / "data" / "raw" / rc.MANIFEST_NAME
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["test_digest"] = "0" * 64
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    assert capsys.readouterr().out == ""


def _edit_manifest(root, change):
    path = root / "data" / "raw" / rc.MANIFEST_NAME
    doc = json.loads(path.read_text(encoding="utf-8"))
    change(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")


def test_a_changed_entry_is_refused_even_if_the_digest_and_archives_match(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    _edit_manifest(root, lambda d: d["entries"][0].update(group="0" * 16))
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert "do not match" in captured.err and captured.out == ""


def test_changed_counts_are_refused_even_if_everything_else_matches(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    _edit_manifest(root, lambda d: d["counts"]["phishing_pot"].update(dev=d["counts"]["phishing_pot"]["dev"] + 1))
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert "do not match" in captured.err and captured.out == ""


def test_a_manifest_of_another_version_is_refused(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    path = root / "data" / "raw" / rc.MANIFEST_NAME
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["manifest_id"] = "real_v0"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    assert "expected version" in capsys.readouterr().err


def test_a_failure_while_reading_a_message_is_reported_without_its_text(tmp_path, monkeypatch, capsys):
    root, _truth = build_set(tmp_path)

    def boom(data):
        raise ValueError("SUBJCANARY leaked")
    monkeypatch.setattr(probe, "extract_features", boom)
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert "ValueError" in captured.err and "SUBJCANARY" not in captured.err + captured.out and captured.out == ""


def test_it_refuses_if_a_dev_message_was_not_read(tmp_path, monkeypatch, capsys):
    root, _truth = build_set(tmp_path)
    real_build = probe.rc.build
    monkeypatch.setattr(probe.rc, "build", lambda r, on_message=None: real_build(r))   # a build that never calls the hook
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    captured = capsys.readouterr()
    assert "not read" in captured.err and captured.out == ""


def test_only_the_headers_are_parsed(monkeypatch):
    calls = []

    class Spy(probe.BytesParser):
        def parsebytes(self, text, headersonly=False):
            calls.append(headersonly)
            return super().parsebytes(text, headersonly=headersonly)

    monkeypatch.setattr(probe, "BytesParser", Spy)
    probe.extract_features(b"Subject: s\r\n\r\nbody")
    assert calls == [True]


def test_the_printed_baseline_is_the_majority_share(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    res = probe.run_probe(root)
    mal, ben = res["sizes"]["malicious"], res["sizes"]["benign"]
    assert probe.main(["dev-probe", "--root", str(root)]) == 0
    assert f"accuracy {max(mal, ben) / (mal + ben):.4f}" in capsys.readouterr().out


def test_the_year_line_is_always_printed_even_when_it_ranks_low():
    rows = {}
    for name in probe.FEATURES:
        good = name != "date_year_2010_or_later"
        mal_yes, ben_yes = (95, 5) if good else (50, 50)
        rows[name] = {"best": probe.score_rules(mal_yes, 100, ben_yes, 100), "mal_yes": mal_yes, "mal_n": 100,
                      "ben_yes": ben_yes, "ben_n": 100}
    text = probe.render({"sizes": {"malicious": 100, "benign": 100}, "rows": rows, "errors": 0, "test_digest": "d" * 64})
    lines = [ln for ln in text.splitlines() if ln.startswith("date_year_2010_or_later |")]
    assert len(lines) == 1 and "0.5000" in lines[0]
    assert text.count(" | true | ") + text.count(" | false | ") == probe.TOP_SHOWN + 1


def test_a_changed_archive_with_the_same_messages_is_also_refused(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    members = dict(_all_members(root))
    members["repo-main/email/copy-of-s0.eml"] = members["repo-main/email/s0.eml"]      # an exact duplicate: same entries
    trc.write_zip(next((root / "data" / "raw" / "phishing_pot").glob("*.zip")), members)
    assert probe.main(["dev-probe", "--root", str(root)]) == 2
    assert "do not match" in capsys.readouterr().err


def test_without_the_gitignore_line_it_refuses(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    (root / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
    assert probe.main(["dev-probe", "--root", str(root)]) == 2


# ---------------------------------------------------------------- output and code hygiene

def test_output_is_counts_and_fixed_names_only(tmp_path, capsys):
    root, _truth = build_set(tmp_path)
    assert probe.main(["dev-probe", "--root", str(root)]) == 0
    captured = capsys.readouterr()
    text = captured.out + captured.err
    for forbidden in ("SUBJCANARY", "potdomain", "hamdomain", "example", "@", "repo-main", ".eml", "Person"):
        assert forbidden not in text, forbidden
    assert text.startswith("Tier B confound probe")
    assert "DEV half only" in text and "baselines:" in text
    assert "date_year_2010_or_later" in text
    names = {line.split(" | ")[0] for line in text.splitlines() if " | " in line}
    assert names - {"feature"} <= set(probe.FEATURES)


def test_it_runs_under_isolated_mode_as_the_user_will(tmp_path):
    root, _truth = build_set(tmp_path)
    done = subprocess.run([sys.executable, "-I", str(SCRIPT), "dev-probe", "--root", str(root)],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("Tier B confound probe")


def _code_without_docstrings(path: Path) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and ast.get_docstring(node):
            node.body = node.body[1:] or [ast.Pass()]
    return ast.unparse(tree)


def test_static_scan_imports_and_banned_calls():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported <= {"__future__", "argparse", "importlib.util", "json", "sys", "collections",
                        "email.parser", "email.policy", "email.utils", "pathlib"}, imported
    code = _code_without_docstrings(SCRIPT)
    for banned in ("subprocess", "socket", "urllib", "http", "requests", "os.system", "eval(", "exec(",
                   "open(", ".write(", "write_text", "write_bytes", "mkdir", "unlink", "rename", ".extract(", "extractall", "extractfile",
                   "shutil", "pickle", "input("):
        assert banned not in code, banned


def test_limits_are_documented():
    assert probe.YEAR_CUTOFF == 2010 and probe.HEADER_COUNT_CUTOFF == 20 and probe.RECEIVED_CUTOFF == 3
    assert len(probe.FEATURES) == len(TABLE) == 38
