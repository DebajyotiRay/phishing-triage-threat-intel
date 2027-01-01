"""Labelled synthetic dataset: loading, validation, freeze check and export (Phase 2).

This is the ONLY module that reads the label files. The analyzer must never
import it or read the labels (DATA-04). Standard library only.

Two dataset versions exist. v2 (split_v2) is current and the default. v1 is
kept unchanged and is deprecated: one structural feature separated malicious
from benign mail perfectly on its test set (docs/label_schema.md).

Command line (from the project root; --version is v1, v2 or all):
    python -m src.dataset validate [--version all]
    python -m src.dataset verify-freeze [--version all]
    python -m src.dataset export [--version v2] --out outputs/dataset

Schema and vocabularies are documented in docs/label_schema.md.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ("v1", "v2")
DEFAULT_VERSION = "v2"
_PATHS = {
    "v1": ("data/samples/synthetic", "data/labels/labels_v1.json", "data/splits/split_v1.json"),
    "v2": ("data/samples/synthetic_v2", "data/labels/labels_v2.json", "data/splits/split_v2.json"),
}


def samples_path(version: str = DEFAULT_VERSION) -> Path:
    return ROOT / _PATHS[version][0]


def labels_path(version: str = DEFAULT_VERSION) -> Path:
    return ROOT / _PATHS[version][1]


def split_path(version: str = DEFAULT_VERSION) -> Path:
    return ROOT / _PATHS[version][2]

VERDICTS = ("malicious", "suspicious", "benign")
SCENARIOS = (
    "credential_link",
    "attachment_double_ext",
    "spoofed_sender_auth_fail",
    "lookalike_domain_bec",
    "ambiguous_bulk_or_forwarded",
    "benign_newsletter",
    "benign_service_notification",
    "benign_personal_business",
)
FINDING_CODES = (
    "display_href_mismatch",
    "lookalike_sender_domain",
    "sender_returnpath_mismatch",
    "reply_to_differs_from_from",
    "auth_fail_claimed",
    "auth_missing",
    "risky_attachment_name",
    "urgency_language",
    "credential_or_sensitive_request",
    "payment_request_or_change",
    "display_name_impersonation",
    "url_shortener_or_redirector",
    "url_query_string",
)
AUTH_VALUES = ("pass", "fail", "softfail", "neutral", "none", "permerror", "temperror", "absent")
IOC_KEYS = ("urls", "hostnames", "ips", "email_addresses", "attachments")

REQUIRED_FIELDS = (
    "sample_id", "schema_version", "synthetic", "file", "sha256", "verdict", "scenario",
    "group_id", "attack_techniques", "expected_iocs", "expected_findings",
    "expected_auth_claims", "rationale",
)
_SAMPLE_ID = re.compile(r"^syn-\d{4}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")

CSV_COLUMNS = (
    "sample_id", "schema_version", "synthetic", "file", "sha256", "split", "verdict",
    "scenario", "group_id", "attack_techniques", "expected_findings",
    "auth_spf", "auth_dkim", "auth_dmarc", "rationale",
)


# ----- hashing and loading -------------------------------------------------

def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def _load(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_labels(version: str = DEFAULT_VERSION) -> dict:
    return _load(labels_path(version))


def load_split(version: str = DEFAULT_VERSION) -> dict:
    return _load(split_path(version))


# ----- validation ----------------------------------------------------------

def validate_record(rec: dict) -> list[str]:
    """Return a list of problems with one label record (empty list = valid)."""
    errs: list[str] = []
    sid = rec.get("sample_id", "?")
    for field in REQUIRED_FIELDS:
        if field not in rec:
            errs.append(f"{sid}: missing field {field}")
    if errs:
        return errs
    if not _SAMPLE_ID.match(str(rec["sample_id"])):
        errs.append(f"{sid}: bad sample_id")
    if rec["schema_version"] != SCHEMA_VERSION:
        errs.append(f"{sid}: schema_version {rec['schema_version']!r} != {SCHEMA_VERSION!r}")
    if rec["synthetic"] is not True:
        errs.append(f"{sid}: synthetic must be true")
    if rec["file"] != f"{rec['sample_id']}.eml":
        errs.append(f"{sid}: file name does not match sample_id")
    if not _SHA256.match(str(rec["sha256"])):
        errs.append(f"{sid}: bad sha256")
    if rec["verdict"] not in VERDICTS:
        errs.append(f"{sid}: bad verdict {rec['verdict']!r}")
    if rec["scenario"] not in SCENARIOS:
        errs.append(f"{sid}: bad scenario {rec['scenario']!r}")
    if not isinstance(rec["group_id"], str) or not rec["group_id"]:
        errs.append(f"{sid}: bad group_id")
    techniques = rec["attack_techniques"]
    if not isinstance(techniques, list) or any(not _ATTACK_ID.match(str(t)) for t in techniques):
        errs.append(f"{sid}: bad attack_techniques")
    elif (rec["verdict"] == "malicious") != bool(techniques):
        errs.append(f"{sid}: a technique is required for malicious samples and only for them")
    iocs = rec["expected_iocs"]
    if not isinstance(iocs, dict) or set(iocs) != set(IOC_KEYS):
        errs.append(f"{sid}: expected_iocs must have exactly the keys {IOC_KEYS}")
    else:
        for key in IOC_KEYS[:-1]:
            if not isinstance(iocs[key], list) or any(not isinstance(x, str) for x in iocs[key]):
                errs.append(f"{sid}: expected_iocs.{key} must be a list of strings")
        for att in iocs["attachments"]:
            if set(att) != {"filename", "sha256"} or not _SHA256.match(str(att.get("sha256", ""))):
                errs.append(f"{sid}: bad attachment entry")
    findings = rec["expected_findings"]
    if not isinstance(findings, list) or any(f not in FINDING_CODES for f in findings):
        errs.append(f"{sid}: unknown finding code")
    elif len(set(findings)) != len(findings):
        errs.append(f"{sid}: duplicate finding code")
    claims = rec["expected_auth_claims"]
    if not isinstance(claims, dict) or set(claims) != {"spf", "dkim", "dmarc"} \
            or any(v not in AUTH_VALUES for v in claims.values()):
        errs.append(f"{sid}: bad expected_auth_claims")
    if not isinstance(rec["rationale"], str) or not rec["rationale"].strip():
        errs.append(f"{sid}: rationale is required")
    return errs


def validate_dataset(labels: dict, split: dict, version: str = DEFAULT_VERSION,
                     samples_dir: Path | None = None) -> list[str]:
    """Check records, files, hashes and the split. Returns a list of problems."""
    errs: list[str] = []
    samples_dir = Path(samples_dir) if samples_dir is not None else samples_path(version)
    if split.get("split_id") != f"split_{version}":
        errs.append(f"split_id {split.get('split_id')!r} does not match version {version}")
    records = labels.get("samples", [])
    ids = [r.get("sample_id") for r in records]
    if len(set(ids)) != len(ids):
        errs.append("duplicate sample_id")
    for rec in records:
        errs.extend(validate_record(rec))
        path = samples_dir / str(rec.get("file", ""))
        if not path.is_file():
            errs.append(f"{rec.get('sample_id')}: file missing")
        elif sha256_file(path) != rec.get("sha256"):
            errs.append(f"{rec.get('sample_id')}: sha256 does not match the file")
    on_disk = {p.name for p in samples_dir.glob("*.eml")}
    listed = {r.get("file") for r in records}
    if on_disk != listed:
        errs.append(f"files on disk and labels differ: {sorted(on_disk ^ listed)}")

    dev, test = set(split.get("dev", [])), set(split.get("test", []))
    if dev & test:
        errs.append("a sample is in both dev and test")
    if dev | test != set(ids):
        errs.append("split does not cover exactly the labelled samples")
    group_of = {r["sample_id"]: r["group_id"] for r in records if "group_id" in r}
    dev_groups = {group_of[i] for i in dev if i in group_of}
    test_groups = {group_of[i] for i in test if i in group_of}
    if dev_groups & test_groups:
        errs.append(f"groups straddle the split: {sorted(dev_groups & test_groups)}")
    scenario_of = {r["sample_id"]: r["scenario"] for r in records if "scenario" in r}
    for scenario in SCENARIOS:
        if not any(scenario_of.get(i) == scenario for i in dev):
            errs.append(f"scenario {scenario} has no dev sample")
        if not any(scenario_of.get(i) == scenario for i in test):
            errs.append(f"scenario {scenario} has no test sample")
    return errs


# ----- freeze check --------------------------------------------------------

def compute_test_manifest(labels: dict, split: dict) -> dict:
    by_id = {r["sample_id"]: r for r in labels["samples"]}
    manifest = {}
    for sid in sorted(split["test"]):
        rec = by_id[sid]
        manifest[sid] = {
            "eml_sha256": rec["sha256"],
            "label_sha256": sha256_bytes(canonical_json(rec).encode("ascii")),
        }
    return manifest


def manifest_digest(manifest: dict) -> str:
    return sha256_bytes(canonical_json(dict(sorted(manifest.items()))).encode("ascii"))


def verify_freeze(labels: dict, split: dict, version: str = DEFAULT_VERSION,
                  samples_dir: Path | None = None) -> list[str]:
    """Recompute the test-set manifest from the files and compare with the stored one."""
    errs: list[str] = []
    samples_dir = Path(samples_dir) if samples_dir is not None else samples_path(version)
    current = compute_test_manifest(labels, split)
    stored = split.get("test_manifest", {})
    if current != stored:
        errs.append("test manifest differs from the frozen one")
    for sid, entry in stored.items():
        path = samples_dir / f"{sid}.eml"
        if not path.is_file() or sha256_file(path) != entry["eml_sha256"]:
            errs.append(f"{sid}: test email changed or missing")
    if manifest_digest(stored) != split.get("test_digest_sha256"):
        errs.append("test digest does not match the stored manifest")
    return errs


# ----- export --------------------------------------------------------------

def joined_records(labels: dict, split: dict) -> list[dict]:
    side = {sid: "dev" for sid in split["dev"]}
    side.update({sid: "test" for sid in split["test"]})
    out = []
    for rec in sorted(labels["samples"], key=lambda r: r["sample_id"]):
        row = dict(rec)
        row["split"] = side[rec["sample_id"]]
        out.append(row)
    return out


def export_json(out_dir: Path, labels: dict, split: dict) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    doc = {
        "dataset_id": labels["dataset_id"],
        "dataset_version": split["split_id"].replace("split_", ""),
        "schema_version": labels["schema_version"],
        "attack_version": labels["attack_version"],
        "split_id": split["split_id"],
        "synthetic": True,
        "note": "Synthetic data. Results on it are not real-world accuracy.",
        "samples": joined_records(labels, split),
    }
    path = out_dir / f"dataset_{split['split_id'].replace('split_', '')}.json"
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    return path


def export_csv(out_dir: Path, labels: dict, split: dict) -> Path:
    """Flat fields only. List values are joined with ';'. IOCs are in the JSON export."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"dataset_{split['split_id'].replace('split_', '')}.csv"
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for rec in joined_records(labels, split):
            writer.writerow({
                "sample_id": rec["sample_id"],
                "schema_version": rec["schema_version"],
                "synthetic": "true",
                "file": rec["file"],
                "sha256": rec["sha256"],
                "split": rec["split"],
                "verdict": rec["verdict"],
                "scenario": rec["scenario"],
                "group_id": rec["group_id"],
                "attack_techniques": ";".join(rec["attack_techniques"]),
                "expected_findings": ";".join(rec["expected_findings"]),
                "auth_spf": rec["expected_auth_claims"]["spf"],
                "auth_dkim": rec["expected_auth_claims"]["dkim"],
                "auth_dmarc": rec["expected_auth_claims"]["dmarc"],
                "rationale": rec["rationale"],
            })
    return path


# ----- command line --------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.dataset")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "verify-freeze"):
        p = sub.add_parser(name)
        p.add_argument("--version", choices=(*VERSIONS, "all"), default="all")
    exp = sub.add_parser("export")
    exp.add_argument("--version", choices=VERSIONS, default=DEFAULT_VERSION)
    exp.add_argument("--out", default="outputs/dataset")
    args = parser.parse_args(argv)

    versions = list(VERSIONS) if getattr(args, "version", None) == "all" else [args.version]
    failed = False
    for version in versions:
        labels, split = load_labels(version), load_split(version)
        errs = verify_freeze(labels, split, version) if args.cmd == "verify-freeze" \
            else validate_dataset(labels, split, version)
        if args.cmd == "export" and not errs:
            print("wrote", export_json(Path(args.out), labels, split))
            print("wrote", export_csv(Path(args.out), labels, split))
        for e in errs:
            print(f"PROBLEM ({version}):", e)
        if not errs and args.cmd != "export":
            print(f"ok ({version}):", len(labels["samples"]), "samples")
        failed = failed or bool(errs)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
