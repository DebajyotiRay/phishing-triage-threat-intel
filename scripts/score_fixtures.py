"""Run the risk score on the synthetic fixtures and link the results to labels.

    python scripts/score_fixtures.py                    dev split of v2, summary and per-message table
    python scripts/score_fixtures.py --out scores.json  also write the linked export
    python scripts/score_fixtures.py --no-synthetic-brands   leave out the invented brands

This is the evaluation side, so it may read labels (src/dataset.py is the only
place that does). The scorer itself gets bytes only. Each report is linked to its
label by the SHA-256 of the email, which must equal the label's sha256.

The two invented brands of the synthetic data are added to the brand list by
default, because the fixtures use invented names. That makes the look-alike rules
look better here than they would on real mail, where only real brands exist.

The frozen test split is refused unless you pass --allow-test (Phase 12 only).
No weight or threshold may be tuned on the test split. The numbers are descriptive
counts on 16 synthetic emails, not accuracy and not real-world performance.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import dataset  # noqa: E402
from src.lookalike import DEFAULT_BRANDS, SYNTHETIC_BRANDS  # noqa: E402
from src.risk_scoring import CATEGORIES, DEFAULT_POLICY, POLICY_VERSION, REPORT_SCHEMA_VERSION, score_email  # noqa: E402


def run(version: str, split: str, allow_test: bool, synthetic_brands: bool = True) -> dict:
    if split != "dev" and not allow_test:
        raise SystemExit("refused: the test split is only for the final evaluation; pass --allow-test to override")
    policy = replace(DEFAULT_POLICY, brands=DEFAULT_BRANDS + (SYNTHETIC_BRANDS if synthetic_brands else ()))
    labels = dataset.load_labels(version)
    sp = dataset.load_split(version)
    wanted = set(sp["dev"]) if split == "dev" else set(sp["test"]) if split == "test" else set(sp["dev"]) | set(sp["test"])
    in_dev = set(sp["dev"])
    records = []
    for rec in sorted(labels["samples"], key=lambda r: r["sample_id"]):
        if rec["sample_id"] not in wanted:
            continue
        data = (dataset.samples_path(version) / rec["file"]).read_bytes()
        report = score_email(data, policy=policy)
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
                "score": report["score"],
                "category": report["category"],
                "fired_rule_ids": [r["rule_id"] for r in report["rules"] if r["state"] == "fired"],
                "checked_families": report["evidence_coverage"]["checked"],
            }
        )
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "export_type": "risk_scores_linked_to_labels",
        "policy_version": POLICY_VERSION,
        "synthetic_brands_in_list": synthetic_brands,
        "dataset_version": version,
        "split": split,
        "note": "Descriptive counts on a tiny synthetic set. Not accuracy, not real-world performance. The score is a triage aid.",
        "records": records,
    }


def summary(export: dict) -> str:
    recs = export["records"]
    table = Counter((r["verdict"], r["category"]) for r in recs)
    lines = [f"{export['dataset_version']} {export['split']}: {len(recs)} emails, policy {export['policy_version']}"]
    lines.append("  verdict      " + "  ".join(f"{c:>12}" for c in CATEGORIES))
    for verdict in dataset.VERDICTS:
        lines.append(f"  {verdict:<12} " + "  ".join(f"{table[(verdict, c)]:>12}" for c in CATEGORIES))
    lines.append("")
    lines.append("  sample    scenario                       verdict     score  category      rules fired")
    for r in recs:
        lines.append(
            f"  {r['sample_id']:<9} {r['scenario']:<30} {r['verdict']:<10} {str(r['score']):>6}  {r['category']:<12}  "
            f"{','.join(r['fired_rule_ids']) or '-'}"
        )
    lines.append("")
    lines.append("  " + export["note"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", choices=dataset.VERSIONS, default=dataset.DEFAULT_VERSION)
    ap.add_argument("--split", choices=("dev", "test", "all"), default="dev")
    ap.add_argument("--allow-test", action="store_true", help="needed for any split that includes the test half")
    ap.add_argument("--no-synthetic-brands", action="store_true", help="do not add the invented brands to the brand list")
    ap.add_argument("--out", type=Path, help="write the linked export (JSON) here")
    args = ap.parse_args(argv)
    export = run(args.version, args.split, args.allow_test, not args.no_synthetic_brands)
    print(summary(export))
    if args.out:
        args.out.write_text(json.dumps(export, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
