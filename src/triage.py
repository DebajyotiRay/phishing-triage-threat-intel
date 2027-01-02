"""Command line for the provisional triage report (Phase 3b).

    python -m src.triage message.eml                  one report to the screen
    python -m src.triage a.eml b.eml --out reports    one <sha256>.json per input
    python -m src.triage a.eml --csv indicators.csv   also a CSV indicator report

Safety rules (SEC-01, SEC-03, SEC-08, DATA-04):

- Each input is read as bytes (at most the parser's size limit plus one byte) and
  is never opened, rendered or run. Nothing is fetched and no network is used.
- Only regular files are read. Symbolic links, folders and anything under
  ``data/raw`` are refused; real archives are not read by this command.
- Reports are written only where you point ``--out`` or ``--csv``, never under
  ``data/raw``. File names are the input hash, never the input name.
- Output is plain ASCII JSON, so no message text can steer a terminal.
- This module does not import the dataset module, so labels and split files are
  out of its reach.

Exit codes: 0 every input reported ("ok" or "partial"), 1 at least one input was
rejected or failed (its report is still written), 2 the command line or a path
was refused.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from .analyzer import analyze, indicator_csv
from .authentication import AuthConfig
from .email_parser import DEFAULT_LIMITS

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"

EXIT_OK, EXIT_SOME_FAILED, EXIT_REFUSED = 0, 1, 2
_HOST_OK = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


class Refused(Exception):
    """A path or option was refused. The message is fixed text."""


def _inside_raw(path: Path) -> bool:
    try:
        return path.resolve().is_relative_to(RAW_DIR.resolve())
    except (OSError, ValueError):
        return True  # if in doubt, refuse


def read_input(path: Path, max_bytes: int = DEFAULT_LIMITS.max_bytes) -> bytes:
    """Read one input file as bytes, refusing anything that is not a plain file."""
    if path.is_symlink():
        raise Refused("input is a symbolic link")
    if _inside_raw(path):
        raise Refused("input is under data/raw, which this command never reads")
    if not path.is_file():
        raise Refused("input is not a regular file")
    with path.open("rb") as handle:
        return handle.read(max_bytes + 1)  # one extra byte lets the parser report too_large


def _check_output(path: Path, *, is_dir: bool) -> None:
    if _inside_raw(path):
        raise Refused("output would be written under data/raw")
    if is_dir and path.exists() and not path.is_dir():
        raise Refused("--out exists and is not a folder")
    if not is_dir and path.exists() and (path.is_dir() or path.is_symlink()):
        raise Refused("--csv is a folder or a symbolic link")


def dumps(report: dict) -> str:
    """Stable, ASCII-only JSON."""
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.triage",
        description="Provisional triage report for raw .eml files. Reads bytes only; never opens links or attachments.",
    )
    parser.add_argument("inputs", nargs="+", type=Path, help=".eml files (one report each)")
    parser.add_argument("--out", type=Path, help="folder for <sha256>.json reports (created if missing)")
    parser.add_argument("--csv", type=Path, help="write a CSV indicator report for all inputs")
    parser.add_argument(
        "--trusted-authserv",
        action="append",
        default=[],
        metavar="HOST",
        help="a receiver you operate, so its topmost Authentication-Results header is 'trusted_reported' "
        "(repeatable; without it every authentication result stays an unverified claim)",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse exits with 2 on a bad command line
        return int(exc.code or 0)

    try:
        if len(args.inputs) > 1 and args.out is None:
            raise Refused("several inputs need --out, so that each report has its own file")
        if args.out is not None:
            _check_output(args.out, is_dir=True)
        if args.csv is not None:
            _check_output(args.csv, is_dir=False)
        trusted = frozenset(h.strip().lower() for h in args.trusted_authserv)
        if not all(_HOST_OK.match(h) for h in trusted):
            raise Refused("--trusted-authserv needs plain host names")
        datas = [read_input(p) for p in args.inputs]
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except OSError as exc:
        print(f"could not read an input ({type(exc).__name__})", file=sys.stderr)
        return EXIT_REFUSED

    config = AuthConfig(trusted_authserv_ids=trusted)
    reports = [analyze(d, auth_config=config) for d in datas]

    try:
        if args.out is not None:
            args.out.mkdir(exist_ok=True)
            for report in reports:
                name = report["input"]["sha256"] or "unhashed"
                (args.out / f"{name}.json").write_text(dumps(report) + "\n", encoding="utf-8", newline="\n")
                print(
                    f"{name[:16]}  {report['status']:<8} {report['provisional_flag']:<13} "
                    f"{','.join(report['fired_rule_ids']) or '-'}"
                )
        else:
            print(dumps(reports[0]))
        if args.csv is not None:
            args.csv.write_text(indicator_csv(reports), encoding="utf-8", newline="\n")
    except OSError as exc:
        print(f"could not write output ({type(exc).__name__})", file=sys.stderr)
        return EXIT_REFUSED

    failed = any(r["status"] in ("rejected", "error") for r in reports)
    return EXIT_SOME_FAILED if failed else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
