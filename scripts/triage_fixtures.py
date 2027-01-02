"""Run the provisional triage on the synthetic fixtures and link the results to labels.

    python scripts/triage_fixtures.py                    dev split of v2, summary only
    python scripts/triage_fixtures.py --out triage.json  also write the linked export
    python scripts/triage_fixtures.py --version v1       the deprecated v1 set

This is the evaluation side, so it is allowed to read the labels (src/dataset.py
is the only place that does). The analyzer itself gets bytes only. Each report is
linked to its label by the SHA-256 of the email, which must equal the label's
sha256; a mismatch stops the run.

The frozen test split is refused unless you pass --allow-test, and that flag is
for the final evaluation (Phase 12). No rule may be tuned on the test split.
The numbers printed are descriptive counts on 16 synthetic emails, not accuracy.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import dataset  # noqa: E402
from src.analyzer import REPORT_SCHEMA_VERSION, RULESET_VERSION, analyze  # noqa: E402


def run(version: str, split: str, allow_test: bool) -> dict:
    if split != "dev" and not allow_test:
        raise SystemExit("refused: the test split is only for the final evaluation; pass --allow-test to override")
    labels = dataset.load_labels(version)
    sp = dataset.load_split(version)
    wanted = set(sp["dev"]) if split == "dev" else set(sp["test"]) if split == "test" else set(sp["dev"]) | set(sp["test"])
    in_dev = set(sp["dev"])
    records = []
    for rec in sorted(labels["samples"], key=lambda r: r["sample_id"]):
        if rec["sample_id"] not in wanted:
            continue
        data = (dataset.samples_path(version) / rec["file"]).read_bytes()
        report = analyze(data)
        if report["input"]["sha256"] != rec["sha256"]:
            raise SystemExit(f"stop: hash of {rec['sample_id']} does not match its label")
        records.append(
            {
                "sample_id": rec["sample_id"],
                "split": "dev" if rec["sample_id"] in in_dev else "test",
                "sha256": rec["sha256"],
                "verdict": rec["verdict"],
                "scenario": rec["scenario"],
                "status": report["status"],
                "provisional_flag": report["provisional_flag"],
                "fired_rule_ids": report["fired_rule_ids"],
                "not_applicable_rule_ids": report["not_applicable_rule_ids"],
            }
        )
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "export_type": "provisional_triage_linked_to_labels",
        "ruleset_version": RULESET_VERSION,
        "dataset_version": version,
        "split": split,
        "note": "Descriptive counts on a tiny synthetic set. Not accuracy, not real-world performance.",
        "records": records,
    }


def summary(export: dict) -> str:
    recs = export["records"]
    table = Counter((r["verdict"], r["provisional_flag"]) for r in recs)
    lines = [f"{export['dataset_version']} {export['split']}: {len(recs)} emails, ruleset {export['ruleset_version']}"]
    for verdict in dataset.VERDICTS:
        row = {f: table[(verdict, f)] for f in ("flagged", "no_rule_fired", "not_analysed")}
        lines.append(f"  {verdict:<10} " + "  ".join(f"{k}={v}" for k, v in row.items()))
    bad = [r["sample_id"] for r in recs if r["status"] != "ok"]
    lines.append(f"  status other than ok: {bad or 'none'}")
    lines.append("  " + export["note"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", choices=dataset.VERSIONS, default=dataset.DEFAULT_VERSION)
    ap.add_argument("--split", choices=("dev", "test", "all"), default="dev")
    ap.add_argument("--allow-test", action="store_true", help="needed for any split that includes the test half")
    ap.add_argument("--out", type=Path, help="write the linked export (JSON) here")
    args = ap.parse_args(argv)
    export = run(args.version, args.split, args.allow_test)
    print(summary(export))
    if args.out:
        args.out.write_text(json.dumps(export, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
