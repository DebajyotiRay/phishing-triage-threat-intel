"""Tests for the command line in src/triage.py (Phase 3b). Constructed and synthetic input only."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src import dataset, triage
from src.analyzer import analyze

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = dataset.samples_path("v2") / "syn-1002.eml"
HEAD = "From: a@example.org\nTo: b@example.net\nSubject: s\n\n"


def eml(tmp_path: Path, name: str = "m.eml", text: str = HEAD + "hello https://a.example/x\n") -> Path:
    path = tmp_path / name
    path.write_bytes(text.encode())
    return path


def run(argv: list, capsys) -> tuple[int, str, str]:
    code = triage.main([str(a) for a in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_one_input_prints_the_same_json_as_the_analyzer(capsys):
    code, out, err = run([SAMPLE], capsys)
    assert code == 0 and err == ""
    assert json.loads(out) == analyze(SAMPLE.read_bytes())
    assert out.isascii()


def test_several_inputs_need_out(tmp_path, capsys):
    a, b = eml(tmp_path, "a.eml"), eml(tmp_path, "b.eml", HEAD + "other\n")
    code, out, err = run([a, b], capsys)
    assert code == 2 and "--out" in err and out == ""


def test_out_writes_one_hash_named_file_per_input(tmp_path, capsys):
    a, b = eml(tmp_path, "secret-name-a.eml"), eml(tmp_path, "b.eml", HEAD + "other\n")
    out_dir = tmp_path / "reports"
    code, out, _ = run([a, b, "--out", out_dir], capsys)
    assert code == 0
    names = sorted(p.name for p in out_dir.iterdir())
    assert names == sorted(f"{hashlib.sha256(p.read_bytes()).hexdigest()}.json" for p in (a, b))
    assert "secret-name" not in out and all("secret-name" not in n for n in names)
    for line in out.strip().splitlines():
        assert len(line.split()) >= 3  # hash prefix, status, flag, rules


def test_identical_inputs_give_identical_files(tmp_path, capsys):
    a = eml(tmp_path, "a.eml")
    first, second = tmp_path / "r1", tmp_path / "r2"
    run([a, "--out", first], capsys)
    run([a, "--out", second], capsys)
    f1, f2 = next(first.iterdir()), next(second.iterdir())
    assert f1.read_bytes() == f2.read_bytes()
    assert b"\r" not in f1.read_bytes()


def test_csv_is_written(tmp_path, capsys):
    a, out_csv = eml(tmp_path), tmp_path / "ind.csv"
    code, out, _ = run([a, "--csv", out_csv], capsys)
    assert code == 0
    rows = list(csv.reader(out_csv.open(encoding="utf-8", newline="")))
    assert rows[0] == ["sha256", "indicator_type", "value_defanged", "detail"]
    assert any(r[1] == "url" and r[2].startswith("hxxps://") for r in rows[1:])


def test_a_rejected_input_still_gets_a_report_and_exit_1(tmp_path, capsys):
    empty = tmp_path / "e.eml"
    empty.write_bytes(b"")
    out_dir = tmp_path / "r"
    code, out, _ = run([empty, "--out", out_dir], capsys)
    assert code == 1
    report = json.loads(next(out_dir.iterdir()).read_text(encoding="utf-8"))
    assert report["status"] == "rejected" and report["rejected_reason"] == "empty"


def test_a_folder_is_refused(tmp_path, capsys):
    code, _, err = run([tmp_path], capsys)
    assert code == 2 and "regular file" in err


def test_a_missing_file_is_refused(tmp_path, capsys):
    code, _, err = run([tmp_path / "nope.eml"], capsys)
    assert code == 2 and "regular file" in err


def test_a_symbolic_link_is_refused(tmp_path, capsys):
    target = eml(tmp_path)
    link = tmp_path / "link.eml"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError, AttributeError):
        pytest.skip("this system cannot make symbolic links here")
    code, _, err = run([link], capsys)
    assert code == 2 and "symbolic link" in err


def test_input_under_data_raw_is_refused(tmp_path, capsys, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    inside = eml(raw, "in.eml")
    monkeypatch.setattr(triage, "RAW_DIR", raw)
    code, _, err = run([inside], capsys)
    assert code == 2 and "data/raw" in err
    assert run([eml(tmp_path, "ok.eml")], capsys)[0] == 0  # the same command works outside it


def test_output_under_data_raw_is_refused(tmp_path, capsys, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    monkeypatch.setattr(triage, "RAW_DIR", raw)
    a = eml(tmp_path)
    assert run([a, "--out", raw / "reports"], capsys)[0] == 2
    assert run([a, "--csv", raw / "x.csv"], capsys)[0] == 2
    assert not (raw / "reports").exists() and not (raw / "x.csv").exists()


def test_the_real_data_raw_folder_is_the_one_guarded():
    assert triage.RAW_DIR == ROOT / "data" / "raw"


def test_out_that_is_a_file_is_refused(tmp_path, capsys):
    a, not_dir = eml(tmp_path), eml(tmp_path, "f.txt")
    code, _, err = run([a, "--out", not_dir], capsys)
    assert code == 2 and "not a folder" in err


def test_reading_is_capped_at_the_size_limit_plus_one(tmp_path):
    big = tmp_path / "big.eml"
    big.write_bytes(b"x" * 100)
    assert len(triage.read_input(big, max_bytes=10)) == 11


def test_an_oversized_input_is_reported_as_too_large(tmp_path, capsys, monkeypatch):
    big = tmp_path / "big.eml"
    big.write_bytes(b"A" * 64)
    from src.email_parser import Limits
    monkeypatch.setattr(triage, "analyze", lambda d, **kw: analyze(d, parse_limits=Limits(max_bytes=10)))
    code, out, _ = run([big], capsys)
    assert code == 1 and json.loads(out)["rejected_reason"] == "too_large"


def test_bad_arguments_exit_2(capsys):
    assert triage.main([]) == 2
    assert triage.main(["--nonsense"]) == 2
    capsys.readouterr()


def test_running_as_a_module_works_end_to_end(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "src.triage", str(SAMPLE)], cwd=ROOT, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["input"]["sha256"] == hashlib.sha256(SAMPLE.read_bytes()).hexdigest()
