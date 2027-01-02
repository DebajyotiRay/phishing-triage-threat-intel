"""Command line for threat-intelligence enrichment (Phase 5).

    python -m src.enrich message.eml                 PREVIEW: show what would be sent; nothing is sent
    python -m src.enrich message.eml --mock          offline mock results, labelled synthetic
    python -m src.enrich message.eml --send          real read-only lookups for providers that have a key

Safety rules (SEC-07, SEC-08, TI-02, TI-07):

- The default is a preview. Without ``--send`` no network code is even loaded and nothing is sent.
- ``--send`` sends only registered domains, global IP addresses and attachment SHA-256 values, to
  VirusTotal, AbuseIPDB and urlscan.io, and only to providers with a valid key. It never submits
  anything for scanning and never sends message text, subjects, addresses, full links or files.
- Inputs are read like ``src.triage`` reads them: bytes only, plain files only, never under data/raw.
- A local ``.env`` file is read (through ``src.config``) by the preview and by ``--send``, never by
  ``--mock``. Keys are never printed; only "configured" or "missing" is shown.
- Output is plain ASCII JSON.

Exit codes: 0 done, 1 an input could not be analysed, 2 the command line or a path was refused.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import analyze
from .threat_intel import (
    KEY_ENV,
    STATEMENT,
    MockProvider,
    ThreatIntel,
    TIConfig,
    build_engine,
    indicators_from_report,
)
from .triage import EXIT_OK, EXIT_REFUSED, EXIT_SOME_FAILED, Refused, _check_output, dumps, read_input

REPORT_TYPE = "threat_intel_enrichment"
SCHEMA_VERSION = "0.1"


def _providers_block(config: TIConfig, engine: ThreatIntel) -> dict:
    block = {}
    for p in engine.providers:
        if p.network:
            state = config.key_state(p.name)
            block[p.name] = {"enabled": p.name in config.enabled, "key": state, "env_var": KEY_ENV[p.name]}
        else:
            block[p.name] = {"enabled": True, "key": "not_needed", "synthetic": True}
    return block


def enrich_report(report: dict, engine: ThreatIntel, mode: str) -> dict:
    """Build the enrichment document for one triage report. Never raises on report content."""
    base = {
        "report_type": REPORT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "input": {"sha256": (report.get("input") or {}).get("sha256", "")},
        "statement": STATEMENT,
        "triage_status": report.get("status"),
        "providers": _providers_block(engine.config, engine),
        "indicators": [],
        "skipped": {"malformed": 0, "over_cap": {}},
        "plan": [],
        "lookups": [],
        "summary": {"by_status": {}, "looked_up": 0},
    }
    if report.get("status") not in ("ok", "partial"):
        base["note"] = "The message could not be analysed, so no indicators were selected."
        return base
    indicators, skipped = indicators_from_report(report)
    base["indicators"] = [{"kind": i.kind, "value": i.value, "defanged": i.defanged} for i in indicators]
    base["skipped"] = skipped
    if mode == "preview":
        base["plan"] = engine.plan(indicators)
        return base
    results = engine.lookup_all(indicators)
    base["lookups"] = [r.to_dict() for r in results]
    counts: dict[str, int] = {}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    base["summary"] = {"by_status": dict(sorted(counts.items())), "looked_up": engine.requests_made}
    return base


def _environment_config() -> TIConfig:
    """Keys from the environment and, through ``src.config``, from a local ``.env`` file if there is one."""
    import os

    from . import config as _config  # noqa: F401  (loading it reads the .env file)

    return TIConfig.from_env(os.environ)


def main(argv: list[str] | None = None, transport=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.enrich",
        description="Threat-intelligence lookups for the indicators of a saved .eml. Preview by default.",
    )
    parser.add_argument("inputs", nargs="+", type=Path, help=".eml files")
    parser.add_argument("--out", type=Path, help="folder for <sha256>.json documents (needed for several inputs)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--mock", action="store_true", help="offline synthetic results; no keys, no network")
    mode.add_argument("--send", action="store_true", help="really query the providers that have a key")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)

    try:
        if len(args.inputs) > 1 and args.out is None:
            raise Refused("several inputs need --out, so that each document has its own file")
        if args.out is not None:
            _check_output(args.out, is_dir=True)
        datas = [read_input(p) for p in args.inputs]
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except OSError as exc:
        print(f"could not read an input ({type(exc).__name__})", file=sys.stderr)
        return EXIT_REFUSED

    if args.send:
        cfg = _environment_config()
        if transport is None:
            from .threat_intel import UrllibTransport

            transport = UrllibTransport(max_bytes=cfg.max_response_bytes)
        engine = build_engine(cfg, transport=transport)
        mode_name = "live"
    elif args.mock:
        engine = build_engine(TIConfig(), mock=MockProvider())
        mode_name = "mock"
    else:
        engine = build_engine(_environment_config())  # the same keys --send would use; nothing is sent
        mode_name = "preview"

    docs = [enrich_report(analyze(d), engine, mode_name) for d in datas]
    try:
        if args.out is not None:
            args.out.mkdir(exist_ok=True)
            for doc in docs:
                name = doc["input"]["sha256"] or "unhashed"
                (args.out / f"{name}.enrich.json").write_text(dumps(doc) + "\n", encoding="utf-8", newline="\n")
                print(f"{name[:16]}  {mode_name:<8} {doc['summary']['by_status'] or len(doc['plan'])}")
        else:
            print(dumps(docs[0]))
    except OSError as exc:
        print(f"could not write output ({type(exc).__name__})", file=sys.stderr)
        return EXIT_REFUSED
    return EXIT_SOME_FAILED if any(d["triage_status"] not in ("ok", "partial") for d in docs) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
