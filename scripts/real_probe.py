#!/usr/bin/env python3
"""Confound probe on the DEV half of the frozen real-mail set (Phase 2c, Tier B).

Why: the labels come from the source (Phishing Pot = malicious, SpamAssassin
ham = benign) and the two sources are from different eras. This probe asks how
far ONE yes/no structural feature (which headers exist, the top-level content
type, the year in the Date header) already separates the two classes. If a
single feature does, a high score on this data says nothing about phishing.

What it does:
  - needs the frozen manifest data/raw/manifest_real_v1.json;
  - reads the same archives as scripts/real_corpus.py, as bytes in memory, and
    rebuilds the whole manifest from them; it stops unless the archives, counts,
    test digest and every entry match the frozen manifest (the checks `verify` makes);
  - parses the headers of DEV-half messages only. TEST-half messages are read
    and hashed, as in the freeze, and nothing more: no feature is computed;
  - prints counts, rates and feature names from a fixed list.

What it never does: extract or open anything, write a file, use the network,
start another program, import anything outside the standard library, or print
message text, subjects, senders, addresses, URLs or member names.

The numbers describe how separable the classes are on the dev half. They are
not a detector result and not an accuracy claim about real mail.

Run: python -I scripts/real_probe.py dev-probe
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections import Counter
from email.parser import BytesParser
from email.policy import compat32
from email.utils import getaddresses, parsedate_tz
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location("real_corpus", Path(__file__).resolve().parent / "real_corpus.py")
rc = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(rc)

Refused = rc.Refused
YEAR_CUTOFF = 2010      # fixed before any number was seen
HEADER_COUNT_CUTOFF = 20
RECEIVED_CUTOFF = 3
TOP_SHOWN = 15
NEAR_PERFECT = 0.90


# ---------------------------------------------------------------- features
# Each feature returns True, False, or None (not applicable: the data needed is
# missing). Missing data is never counted as evidence either way.

def _text(value) -> str:
    return str(value).strip() if value is not None else ""


def _domain_of(address: str):
    if "@" not in address:
        return None
    dom = address.rsplit("@", 1)[1].strip().strip(">").strip().lower()
    return dom or None


def _from_parts(m):
    raw = m.get("from")
    if raw is None:
        return None, None
    pairs = getaddresses([_text(raw)])
    if not pairs:
        return None, None
    name, addr = pairs[0]
    return name.strip(), _domain_of(addr)


def _has(name):
    return lambda m: m.get(name) is not None


def _has_prefix(prefix):
    return lambda m: any(k.lower().startswith(prefix) for k in m.keys())


def _any_of(*names):
    return lambda m: any(m.get(n) is not None for n in names)


def _content_type_is(value):
    return lambda m: m.get_content_type() == value


def _encoding_is(value):
    return lambda m: _text(m.get("content-transfer-encoding")).lower() == value


def _charset_in(values):
    def f(m):
        cs = m.get_content_charset()
        return None if cs is None else cs.lower() in values
    return f


def _from_has_display_name(m):
    name, _dom = _from_parts(m)
    return None if name is None else bool(name)


def _from_domain_digit_or_hyphen(m):
    _name, dom = _from_parts(m)
    if dom is None:
        return None
    labels = dom.split(".")
    label = labels[-2] if len(labels) >= 2 else labels[0]      # the name before the last dot
    return any(c.isdigit() or c == "-" for c in label)


def _reply_to_differs(m):
    raw = m.get("reply-to")
    _name, dom = _from_parts(m)
    if raw is None or dom is None:
        return None
    pairs = getaddresses([_text(raw)])
    rdom = _domain_of(pairs[0][1]) if pairs else None
    return None if rdom is None else rdom != dom


def _message_id_matches_from(m):
    raw = m.get("message-id")
    _name, dom = _from_parts(m)
    if raw is None or dom is None:
        return None
    mdom = _domain_of(_text(raw).strip("<>"))
    return None if mdom is None else mdom == dom


def _year_recent(m):
    raw = m.get("date")
    if raw is None:
        return None
    try:
        parsed = parsedate_tz(_text(raw))
    except Exception:
        return None
    year = parsed[0] if parsed else None
    if year is None or not (1990 <= year <= 2100):
        return None
    return year >= YEAR_CUTOFF


FEATURES = {
    "has_message_id": _has("message-id"),
    "has_subject": _has("subject"),
    "has_date": _has("date"),
    "has_mime_version": _has("mime-version"),
    "has_return_path": _has("return-path"),
    "has_delivered_to": _has("delivered-to"),
    "has_sender_header": _has("sender"),
    "has_reply_to": _has("reply-to"),
    "has_precedence": _has("precedence"),
    "has_list_unsubscribe": _has("list-unsubscribe"),
    "has_list_id": _has("list-id"),
    "has_x_mailer": _has("x-mailer"),
    "has_user_agent": _has("user-agent"),
    "has_x_originating_ip": _has("x-originating-ip"),
    "has_priority_header": _any_of("x-priority", "importance", "x-msmail-priority"),
    "has_received_spf": _has("received-spf"),
    "has_dkim_signature": _has("dkim-signature"),
    "has_authentication_results": _has("authentication-results"),
    "has_arc_headers": _has_prefix("arc-"),
    "has_x_spam_headers": _has_prefix("x-spam"),
    "has_x_google_headers": _has_prefix("x-google"),
    "has_x_ms_headers": _has_prefix("x-ms-"),
    "received_3_or_more": lambda m: len(m.get_all("received") or []) >= RECEIVED_CUTOFF,
    "header_count_20_or_more": lambda m: len(m.keys()) >= HEADER_COUNT_CUTOFF,
    "top_level_multipart": lambda m: m.get_content_maintype() == "multipart",
    "top_level_text_html": _content_type_is("text/html"),
    "top_level_text_plain": _content_type_is("text/plain"),
    "multipart_alternative": _content_type_is("multipart/alternative"),
    "multipart_mixed": _content_type_is("multipart/mixed"),
    "encoding_base64": _encoding_is("base64"),
    "encoding_quoted_printable": _encoding_is("quoted-printable"),
    "charset_utf8": _charset_in({"utf-8", "utf8"}),
    "charset_ascii_or_latin1": _charset_in({"us-ascii", "ascii", "iso-8859-1", "latin1", "latin-1"}),
    "from_has_display_name": _from_has_display_name,
    "from_domain_has_digit_or_hyphen": _from_domain_digit_or_hyphen,
    "reply_to_domain_differs_from_from": _reply_to_differs,
    "message_id_domain_matches_from": _message_id_matches_from,
    "date_year_2010_or_later": _year_recent,
}


def extract_features(data: bytes):
    """Headers only. Returns ({feature: True/False/None}, number_of_feature_errors)."""
    msg = BytesParser(policy=compat32).parsebytes(data, headersonly=True)
    out, errors = {}, 0
    for name, fn in FEATURES.items():
        try:
            out[name] = fn(msg)
        except Exception:
            out[name] = None
            errors += 1
    return out, errors


# ---------------------------------------------------------------- scoring

def score_rules(mal_yes, mal_n, ben_yes, ben_n):
    """Best of two one-feature rules, chosen by balanced accuracy (not plain accuracy).

    'true' rule: call a message malicious when the feature is true.
    'false' rule: call it malicious when the feature is false.
    mal_n and ben_n count only messages where the feature applies.
    """
    if mal_n == 0 or ben_n == 0:
        return None
    best = None
    for rule, tpr, tnr in (("true", mal_yes / mal_n, (ben_n - ben_yes) / ben_n),
                           ("false", (mal_n - mal_yes) / mal_n, ben_yes / ben_n)):
        balanced = (tpr + tnr) / 2
        correct = tpr * mal_n + tnr * ben_n
        row = {"rule": rule, "tpr": tpr, "tnr": tnr, "balanced": balanced,
               "accuracy": correct / (mal_n + ben_n)}
        if best is None or row["balanced"] > best["balanced"]:
            best = row
    return best


# ---------------------------------------------------------------- run

def _load_manifest(root: Path):
    path = root / "data" / "raw" / rc.MANIFEST_NAME
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refused(f"cannot read data/raw/{rc.MANIFEST_NAME}; the set is not frozen") from None
    if doc.get("manifest_id") != rc.MANIFEST_ID or not isinstance(doc.get("entries"), list):
        raise Refused("the manifest is not the expected version")
    return doc


def run_probe(root: Path):
    rc._check_gitignore(root)
    doc = _load_manifest(root)
    dev = {e["sha256"]: e["source"] for e in doc["entries"] if e["split"] == "dev"}
    collected, errors = {}, [0]

    def on_message(sha, data):
        if sha not in dev or sha in collected:      # test half: hashed by the caller, never parsed here
            return
        feats, errs = extract_features(data)
        collected[sha] = feats
        errors[0] += errs

    result = rc.build(root, on_message=on_message)
    now = json.loads(rc._manifest_json(result))               # the same four checks as `verify`
    if any(doc.get(key) != now[key] for key in ("archives", "counts", "test_digest", "entries")):
        raise Refused("the archives do not match the frozen manifest; nothing is reported")
    if len(collected) != len(dev):
        raise Refused("some dev messages were not read; nothing is reported")

    by_label = {"malicious": Counter(), "benign": Counter()}
    applicable = {"malicious": Counter(), "benign": Counter()}
    sizes = Counter()
    for sha, feats in collected.items():
        label = rc.SOURCES[dev[sha]]["label"]
        sizes[label] += 1
        for name, value in feats.items():
            if value is None:
                continue
            applicable[label][name] += 1
            if value:
                by_label[label][name] += 1
    rows = {}
    for name in FEATURES:
        best = score_rules(by_label["malicious"][name], applicable["malicious"][name],
                           by_label["benign"][name], applicable["benign"][name])
        rows[name] = {"best": best, "mal_yes": by_label["malicious"][name], "mal_n": applicable["malicious"][name],
                      "ben_yes": by_label["benign"][name], "ben_n": applicable["benign"][name]}
    return {"sizes": sizes, "rows": rows, "errors": errors[0], "test_digest": result["test_digest"]}


def render(res) -> str:
    mal, ben = res["sizes"]["malicious"], res["sizes"]["benign"]
    base = max(mal, ben) / (mal + ben)
    ranked = sorted((n for n, r in res["rows"].items() if r["best"]),
                    key=lambda n: (-res["rows"][n]["best"]["balanced"], n))
    lines = ["Tier B confound probe: offline and read-only, DEV half only. Test-half messages were hashed, never parsed.",
             "Output holds counts, rates and feature names from a fixed list. Rules are one yes/no feature each.",
             f"archives match the frozen manifest (test digest {res['test_digest']})",
             f"dev messages: {mal} malicious (Phishing Pot), {ben} benign (SpamAssassin ham)",
             f"baselines: always answering '{'malicious' if mal >= ben else 'benign'}' scores accuracy {base:.4f}; "
             "any constant answer scores balanced accuracy 0.5000",
             f"features: {len(FEATURES)}; feature errors (counted as not applicable): {res['errors']}",
             "feature | in malicious | in benign | best rule (malicious when feature is ...) | accuracy | balanced accuracy"]

    def row_text(n):
        r = res["rows"][n]
        b = r["best"]
        cov = (r["mal_n"] + r["ben_n"]) / (mal + ben)
        return (f"{n} | {r['mal_yes']}/{r['mal_n']} | {r['ben_yes']}/{r['ben_n']} | {b['rule']} | "
                f"{b['accuracy']:.4f} | {b['balanced']:.4f} | applies to {cov:.1%}")

    lines += [row_text(n) for n in ranked[:TOP_SHOWN]]
    year = "date_year_2010_or_later"
    if year not in ranked[:TOP_SHOWN] and res["rows"][year]["best"]:
        lines.append(row_text(year))
    near = sum(1 for n in ranked if res["rows"][n]["best"]["balanced"] >= NEAR_PERFECT)
    lines.append(f"features with balanced accuracy of {NEAR_PERFECT:.2f} or more: {near} of {len(FEATURES)}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Confound probe on the dev half of the frozen real-mail set.")
    ap.add_argument("command", choices=("dev-probe",))
    ap.add_argument("--root", default=None, help="project folder (default: the folder above scripts/)")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    try:
        text = render(run_probe(root))
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except rc.HookFailed as exc:
        print(f"refused: reading a message failed ({exc}); nothing is reported", file=sys.stderr)
        return 2
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
