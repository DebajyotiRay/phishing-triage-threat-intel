#!/usr/bin/env python3
"""Shortcut probe for the synthetic dataset (Phase 2).

Question: can a single structural feature of an email separate malicious from
benign samples, without detecting anything about phishing? If so, a score on
this data would mean little.

Features are structural only: which headers are present, the authentication
claims, how Return-Path and Reply-To relate to From, and whether the body has
HTML, an attachment, a URL or a query string. They are computed from the raw
email bytes. Not covered: wording, domain identity (look-alike or not) and
anything else that needs judgement. A clean result here does not mean the data
is free of other shortcuts. One lexical feature (whether the sender's domain name
contains a hyphen or digit) is printed for information and is not part of the
structural checks; it is expected to be high, because look-alike domains are
what the look-alike scenarios are built around.

    python scripts/shortcut_probe.py              probe dataset v2
    python scripts/shortcut_probe.py --version v1 probe dataset v1

Method: each yes/no feature is used as a one-feature rule in both directions
("malicious when present" and "malicious when absent"). Accuracy is measured on
the malicious and benign samples only (suspicious samples are left out).
The probe also picks the best rule on the dev split and reports how it scores on
the test split. With 14 samples per split this is a rough screen, not a
statistical test.

Standard library only. It reads labels, so it belongs with the evaluation
tools, never with the analyzer.
"""
from __future__ import annotations

import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
PATHS = {
    "v1": ("data/samples/synthetic", "data/labels/labels_v1.json", "data/splits/split_v1.json"),
    "v2": ("data/samples/synthetic_v2", "data/labels/labels_v2.json", "data/splits/split_v2.json"),
}
URL_RE = re.compile(r"https?://[^\s\"'<>]+")
# Headers every sample must have to be a valid email; they cannot separate anything.
UNIVERSAL = {"from", "to", "subject", "date", "message-id", "received", "return-path",
             "mime-version", "content-type"}


def registrable(domain: str) -> str:
    """Last two labels. Good enough for the reserved names used here."""
    parts = domain.lower().strip(".").split(".")
    return ".".join(parts[-2:])


def structural_features(raw: bytes) -> dict:
    """Yes/no features computed from the raw email bytes only."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    f = {}
    for h in {k.lower() for k in msg.keys()} - UNIVERSAL:
        f[f"has_header:{h}"] = True
    from_dom = parseaddr(str(msg["From"]))[1].split("@")[-1].lower()
    rp_dom = parseaddr(str(msg["Return-Path"]))[1].split("@")[-1].lower()
    f["returnpath_domain_differs_from_from"] = registrable(rp_dom) != registrable(from_dom)
    mid_dom = str(msg["Message-ID"]).strip("<>").split("@")[-1].lower()
    f["messageid_domain_differs_from_from"] = registrable(mid_dom) != registrable(from_dom)
    reply = msg.get("Reply-To")
    f["reply_to_differs_from_from"] = bool(reply) and registrable(parseaddr(str(reply))[1].split("@")[-1]) != registrable(from_dom)
    ar = msg.get("Authentication-Results")
    claims = {}
    if ar is not None:
        for k in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{k}=(\w+)", str(ar))
            claims[k] = m.group(1) if m else "absent"
    else:
        claims = {"spf": "absent", "dkim": "absent", "dmarc": "absent"}
    for k, v in claims.items():
        f[f"auth:{k}={v}"] = True
    f["auth:all_pass"] = all(v == "pass" for v in claims.values())
    f["auth:any_fail"] = any(v in ("fail", "softfail", "permerror", "temperror") for v in claims.values())
    f["auth:header_absent"] = ar is None
    bodies = [p.get_content() for p in msg.walk() if p.get_content_type() in ("text/plain", "text/html")]
    urls = []
    for b in bodies:
        urls.extend(URL_RE.findall(b))
    f["body:has_html"] = any(p.get_content_type() == "text/html" for p in msg.walk())
    f["body:has_attachment"] = any(True for _ in msg.iter_attachments())
    f["body:has_url"] = bool(urls)
    f["body:has_query_string"] = any("?" in u for u in urls)
    f["body:two_or_more_urls"] = len(set(urls)) >= 2
    hosts = {urlsplit(u).hostname for u in urls}
    f["body:url_host_differs_from_sender"] = bool(hosts) and any(registrable(h) != registrable(from_dom) for h in hosts)
    f["body:is_multipart"] = msg.is_multipart()
    return f


def load(version: str):
    samples_dir, labels_path, split_path = (ROOT / p for p in PATHS[version])
    labels = json.loads(labels_path.read_text(encoding="utf-8"))
    split = json.loads(split_path.read_text(encoding="utf-8"))
    side = {i: "dev" for i in split["dev"]}
    side.update({i: "test" for i in split["test"]})
    rows = []
    for rec in labels["samples"]:
        feats = structural_features((samples_dir / rec["file"]).read_bytes())
        raw = (samples_dir / rec["file"]).read_bytes()
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        from_dom = parseaddr(str(msg["From"]))[1].split("@")[-1].lower()
        info = {"info:sender_domain_has_hyphen_or_digit": bool(re.search(r"[-0-9]", from_dom.split(".")[0]))}
        rows.append({"id": rec["sample_id"], "verdict": rec["verdict"], "split": side[rec["sample_id"]],
                     "f": feats, "info": info})
    return rows


def rule_scores(rows, names):
    """{(feature, polarity): accuracy} on malicious-vs-benign rows."""
    use = [r for r in rows if r["verdict"] in ("malicious", "benign")]
    out = {}
    for name in names:
        for pol in (True, False):
            hit = sum((bool(r["f"].get(name, False)) == pol) == (r["verdict"] == "malicious") for r in use)
            out[(name, pol)] = hit / len(use) if use else float("nan")
    return out


def describe(name, pol):
    return f"malicious when {'PRESENT' if pol else 'ABSENT'}: {name}"


def probe(rows):
    """Return a dict with the numbers the report and the tests use."""
    names = sorted({k for r in rows for k in r["f"]})
    result = {"n": {}, "best": {}, "perfect": {}, "dev_pick": None}
    for split in ("dev", "test", "all"):
        sub = rows if split == "all" else [r for r in rows if r["split"] == split]
        scores = rule_scores(sub, names)
        best = max(scores.values())
        result["n"][split] = sum(r["verdict"] in ("malicious", "benign") for r in sub)
        result["best"][split] = (best, sorted(k for k, v in scores.items() if v == best))
        result["perfect"][split] = sorted(k for k, v in scores.items() if v == 1.0)
    dev_scores = rule_scores([r for r in rows if r["split"] == "dev"], names)
    top = max(dev_scores.values())
    picks = sorted(k for k, v in dev_scores.items() if v == top)
    test_scores = rule_scores([r for r in rows if r["split"] == "test"], names)
    result["dev_pick"] = (top, [(k, test_scores[k]) for k in picks])
    return result


def main(argv):
    version = "v2"
    if "--version" in argv:
        version = argv[argv.index("--version") + 1]
    rows = load(version)
    res = probe(rows)
    print(f"dataset {version}: {len(rows)} samples")
    for split in ("dev", "test", "all"):
        best, rules = res["best"][split]
        print(f"[{split}] malicious-vs-benign samples: {res['n'][split]}; best one-feature accuracy {best:.3f}; "
              f"{len(rules)} rule(s) reach it; {len(res['perfect'][split])} rule(s) are perfect")
        for k in rules[:6]:
            print("    ", describe(*k))
    print("not gated (wording and domain identity are outside the structural audit):")
    for name in sorted({k for r in rows for k in r["info"]}):
        for split in ("dev", "test", "all"):
            sub = rows if split == "all" else [r for r in rows if r["split"] == split]
            fake = [{"verdict": r["verdict"], "f": r["info"]} for r in sub]
            acc = rule_scores(fake, [name])[(name, True)]
            print(f"     [{split}] malicious when PRESENT: {name}: accuracy {acc:.3f}")
    top, picks = res["dev_pick"]
    print(f"best rule(s) on dev (accuracy {top:.3f}) scored on test:")
    for k, acc in picks[:8]:
        print(f"     test {acc:.3f}  {describe(*k)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
