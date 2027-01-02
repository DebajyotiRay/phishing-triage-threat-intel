"""Command line for the risk score: ``python -m src.score a.eml [--enrichment FILE] [--policy FILE] [--out DIR]``.

Reads raw bytes only, like ``src.triage`` (same refusals: ``data/raw``, links that point elsewhere, non-files).
It never sends anything anywhere. An enrichment file is the JSON made earlier by ``python -m src.enrich``;
it is read, never created, here.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .authentication import AuthConfig
from dataclasses import replace

from .lookalike import SYNTHETIC_BRANDS
from .risk_scoring import DEFAULT_POLICY, PolicyError, policy_from_dict, score_email
from .triage import EXIT_OK, EXIT_REFUSED, EXIT_SOME_FAILED, Refused, _check_output, _HOST_OK, dumps, read_input

MAX_JSON_BYTES = 2 * 1024 * 1024


def _read_json(path: Path, what: str) -> dict:
    try:
        data = read_input(path, MAX_JSON_BYTES)  # same refusals as an email: data/raw, symlinks, non-files
    except Refused:
        raise
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused(f"{what} is not valid JSON") from None
    if not isinstance(value, dict):
        raise Refused(f"{what} must be a JSON object")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.score",
        description="Explainable triage risk score for one raw .eml. A triage aid, not a probability. Reads bytes only.",
    )
    parser.add_argument("input", type=Path, help=".eml file")
    parser.add_argument("--enrichment", type=Path, help="JSON from `python -m src.enrich` for the same message")
    parser.add_argument("--policy", type=Path, help="JSON file that changes weights, caps or thresholds")
    parser.add_argument("--out", type=Path, help="folder for <sha256>.risk.json (created if missing)")
    parser.add_argument("--trusted-authserv", action="append", default=[], metavar="HOST")
    parser.add_argument(
        "--synthetic-brands",
        action="store_true",
        help="add the two invented brands of the synthetic fixtures to the brand list (for the examples only)",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        if args.out is not None:
            _check_output(args.out, is_dir=True)
        trusted = frozenset(h.strip().lower() for h in args.trusted_authserv)
        if not all(_HOST_OK.match(h) for h in trusted):
            raise Refused("--trusted-authserv needs plain host names")
        data = read_input(args.input)
        enrichment = _read_json(args.enrichment, "the enrichment file") if args.enrichment else None
        policy = DEFAULT_POLICY
        if args.policy:
            try:
                policy = policy_from_dict(_read_json(args.policy, "the policy file"))
            except PolicyError as exc:
                raise Refused(f"policy not valid: {exc}") from None
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except OSError as exc:
        print(f"could not read an input ({type(exc).__name__})", file=sys.stderr)
        return EXIT_REFUSED

    if args.synthetic_brands:
        policy = replace(policy, brands=policy.brands + SYNTHETIC_BRANDS)
    report = score_email(data, enrichment=enrichment, policy=policy, auth_config=AuthConfig(trusted_authserv_ids=trusted))
    try:
        if args.out is not None:
            args.out.mkdir(exist_ok=True)
            name = (report["input"]["sha256"] or "unhashed") + ".risk.json"
            (args.out / name).write_text(dumps(report) + "\n", encoding="utf-8", newline="\n")
            print(f"{name[:16]}  score={report['score']}  {report['category']}")
        else:
            print(dumps(report))
    except OSError as exc:
        print(f"could not write output ({type(exc).__name__})", file=sys.stderr)
        return EXIT_REFUSED
    return EXIT_SOME_FAILED if report["status"] in ("rejected", "error") else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
