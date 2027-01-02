"""Tests for src/score.py and scripts/score_fixtures.py (Phase 6). Constructed and synthetic input only."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from src import dataset, score, triage
from src.risk_scoring import score_email

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = dataset.samples_path("v2") / "syn-1002.eml"
HEAD = "From: a@example.org\nTo: b@example.net\nSubject: s\n\n"


def eml(tmp_path: Path, name: str = "m.eml", text: str = HEAD + "hello https://a.example/x\n") -> Path:
    path = tmp_path / name
    path.write_bytes(text.encode())
    return path


def run(argv: list, capsys) -> tuple[int, str, str]:
    code = score.main([str(a) for a in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_prints_the_same_report_as_the_library(capsys):
    code, out, _ = run([SAMPLE], capsys)
    assert code == 0
    assert json.loads(out) == score_email(SAMPLE.read_bytes())
    assert json.loads(out)["report_type"] == "risk_assessment"


def test_out_writes_one_hash_named_file(tmp_path, capsys):
    out_dir = tmp_path / "out"
    code, out, _ = run([SAMPLE, "--out", out_dir], capsys)
    sha = hashlib.sha256(SAMPLE.read_bytes()).hexdigest()
    assert code == 0
    assert [p.name for p in out_dir.iterdir()] == [f"{sha}.risk.json"]
    assert "score=" in out
    assert json.loads((out_dir / f"{sha}.risk.json").read_text(encoding="utf-8"))["input"]["sha256"] == sha


def test_identical_runs_give_identical_files(tmp_path, capsys):
    run([SAMPLE, "--out", tmp_path / "a"], capsys)
    run([SAMPLE, "--out", tmp_path / "b"], capsys)
    fa, fb = next((tmp_path / "a").iterdir()), next((tmp_path / "b").iterdir())
    assert fa.read_bytes() == fb.read_bytes()


def test_synthetic_brands_flag_changes_the_result_for_synthetic_mail(capsys):
    plain = json.loads(run([SAMPLE], capsys)[1])
    with_brands = json.loads(run([SAMPLE, "--synthetic-brands"], capsys)[1])
    assert with_brands["score"] > plain["score"]


def test_enrichment_file_is_read_and_scored(tmp_path, capsys):
    sha = hashlib.sha256(SAMPLE.read_bytes()).hexdigest()
    enrich = tmp_path / "e.json"
    enrich.write_text(json.dumps({"input": {"sha256": sha}, "lookups": [{"status": "detections_found", "indicator": "bad.example", "indicator_type": "domain", "provider": "p"}]}))
    base = json.loads(run([SAMPLE], capsys)[1])["score"]
    code, out, _ = run([SAMPLE, "--enrichment", enrich], capsys)
    assert code == 0 and json.loads(out)["score"] == base + 25


def test_enrichment_for_another_message_is_ignored(tmp_path, capsys):
    enrich = tmp_path / "e.json"
    enrich.write_text(json.dumps({"input": {"sha256": "0" * 64}, "lookups": [{"status": "detections_found", "indicator": "bad.example", "indicator_type": "domain", "provider": "p"}]}))
    base = json.loads(run([SAMPLE], capsys)[1])["score"]
    assert json.loads(run([SAMPLE, "--enrichment", enrich], capsys)[1])["score"] == base


@pytest.mark.parametrize("content", ["not json", "[1,2]", "5"])
def test_bad_enrichment_is_refused(tmp_path, capsys, content):
    enrich = tmp_path / "e.json"
    enrich.write_text(content)
    code, _, err = run([SAMPLE, "--enrichment", enrich], capsys)
    assert code == 2 and "enrichment" in err


def test_policy_file_changes_the_score_and_a_bad_one_is_refused(tmp_path, capsys):
    pol = tmp_path / "p.json"
    pol.write_text(json.dumps({"policy_id": "mine", "weights": {"RS-11": 5}}))
    code, out, _ = run([SAMPLE, "--policy", pol], capsys)
    assert code == 0 and json.loads(out)["policy"]["policy_id"] == "mine"
    assert json.loads(out)["score"] < json.loads(run([SAMPLE], capsys)[1])["score"]
    pol.write_text(json.dumps({"weights": {"RS-11": -5}}))
    code, _, err = run([SAMPLE, "--policy", pol], capsys)
    assert code == 2 and "policy not valid" in err
    pol.write_text(json.dumps({"typo": 1}))
    assert run([SAMPLE, "--policy", pol], capsys)[0] == 2


def test_a_rejected_input_gets_a_report_and_exit_1(tmp_path, capsys):
    empty = tmp_path / "empty.eml"
    empty.write_bytes(b"")
    code, out, _ = run([empty], capsys)
    data = json.loads(out)
    assert code == 1 and data["score"] is None and data["category"] == "inconclusive"


def test_input_under_data_raw_is_refused(tmp_path, capsys, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    inside = eml(raw, "in.eml")
    monkeypatch.setattr(triage, "RAW_DIR", raw)
    code, _, err = run([inside], capsys)
    assert code == 2 and "data/raw" in err
    assert run([eml(tmp_path, "ok.eml")], capsys)[0] == 0


def test_enrichment_and_policy_inside_data_raw_are_refused(tmp_path, capsys, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "e.json").write_text("{}")
    monkeypatch.setattr(triage, "RAW_DIR", raw)
    assert run([SAMPLE, "--enrichment", raw / "e.json"], capsys)[0] == 2
    assert run([SAMPLE, "--policy", raw / "e.json"], capsys)[0] == 2


def test_output_under_data_raw_is_refused(tmp_path, capsys, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    monkeypatch.setattr(triage, "RAW_DIR", raw)
    assert run([SAMPLE, "--out", raw / "reports"], capsys)[0] == 2
    assert not (raw / "reports").exists()


def test_folder_and_missing_file_are_refused(tmp_path, capsys):
    assert run([tmp_path], capsys)[0] == 2
    assert run([tmp_path / "nope.eml"], capsys)[0] == 2


def test_bad_trusted_host_is_refused(capsys):
    code, _, err = run([SAMPLE, "--trusted-authserv", "bad host!"], capsys)
    assert code == 2 and "host" in err


def test_bad_arguments_exit_2(capsys):
    assert score.main(["--nope"]) == 2
    capsys.readouterr()


def test_running_as_a_module_works_end_to_end():
    result = subprocess.run([sys.executable, "-B", "-m", "src.score", str(SAMPLE)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["input"]["sha256"] == hashlib.sha256(SAMPLE.read_bytes()).hexdigest()


def test_the_scorer_gets_bytes_only_and_never_imports_the_label_module():
    for name in ("risk_scoring.py", "lookalike.py", "score.py"):
        text = (ROOT / "src" / name).read_text(encoding="utf-8")
        assert "dataset" not in text and "labels" not in text.lower().replace("label_", "x")


def test_the_scorer_does_no_network_or_process_calls():
    for name in ("risk_scoring.py", "lookalike.py", "score.py"):
        text = (ROOT / "src" / name).read_text(encoding="utf-8")
        for word in ("socket", "urllib", "http.client", "subprocess", "requests", "os.system", "eval(", "exec("):
            assert word not in text, (name, word)


# ----- scripts/score_fixtures.py -----------------------------------------------------------------


def _load_script():
    spec = importlib.util.spec_from_file_location("score_fixtures", ROOT / "scripts" / "score_fixtures.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fixture_script_links_dev_reports_to_labels_by_hash():
    script = _load_script()
    export = script.run("v2", "dev", allow_test=False)
    assert export["split"] == "dev" and len(export["records"]) == 16
    assert {r["sample_id"] for r in export["records"]} == set(dataset.load_split("v2")["dev"])
    assert all(r["split"] == "dev" and r["status"] == "ok" for r in export["records"])
    assert all(isinstance(r["score"], int) for r in export["records"])
    text = script.summary(export)
    assert "Not accuracy" in text


def test_fixture_script_refuses_the_test_split_without_the_flag():
    script = _load_script()
    for split in ("test", "all"):
        with pytest.raises(SystemExit):
            script.run("v2", split, allow_test=False)


def test_fixture_export_has_no_message_text():
    script = _load_script()
    dump = json.dumps(script.run("v2", "dev", allow_test=False))
    assert "Subject" not in dump and "Received" not in dump


def test_fixture_script_stops_when_a_hash_does_not_match_its_label(monkeypatch):
    script = _load_script()
    real = script.score_email

    def tampered(data, **kw):
        report = real(data, **kw)
        report["input"] = {"sha256": "0" * 64}
        return report

    monkeypatch.setattr(script, "score_email", tampered)
    with pytest.raises(SystemExit):
        script.run("v2", "dev", allow_test=False)
