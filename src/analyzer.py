"""Provisional triage report (Phase 3b): raw bytes in, a plain dict out.

This is the thin end-to-end slice. It runs the safe parser, then the indicator
extractor, then three provisional rules, and returns a JSON-ready report. It is
NOT the scoring engine; Phase 6 replaces the rules and adds a score.

Rules this module follows (requirements SEC-01, SEC-05, SEC-10, SEC-11, RISK-04,
OUT-01 to OUT-03, DATA-04):

- The input is bytes, never a path, and nothing is read from disk, so labels and
  split files cannot be reached. A test proves this by behaviour.
- The report is deterministic: no clock, no random values, no host details.
- The report holds no body text, no subject text and no header values other than
  address indicators. The subject appears only as a hash and a length (SIEM-02).
- Indicators carry a defanged display form next to the canonical value.
- A rule that lacks the data it needs is "not_applicable", which is neither a
  hit nor a miss. Missing data never raises a flag (SEC-11, RISK-04).
- "no_rule_fired" never means the message is safe.
- Any unexpected error gives status "error" with the exception class name only,
  never the exception text, which could quote message content.
"""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass

from .authentication import DEFAULT_CONFIG as DEFAULT_AUTH_CONFIG
from .authentication import AuthConfig, AuthReport, analyze_authentication
from .email_parser import DEFAULT_LIMITS, EmailRejected, Limits, parse_email
from .ioc_extractor import (
    DEFAULT_LIMITS as DEFAULT_IOC_LIMITS,
    IocLimits,
    IocReport,
    defang_email,
    defang_host,
    extract_iocs,
)

__all__ = [
    "CSV_COLUMNS",
    "DISCLAIMER",
    "REPORT_SCHEMA_VERSION",
    "RULESET_VERSION",
    "RULES",
    "Rule",
    "analyze",
    "csv_safe",
    "indicator_rows",
    "indicator_csv",
]

REPORT_SCHEMA_VERSION = "0.2"  # 0.x: may change until Phase 8 fixes the event schema
RULESET_VERSION = "provisional-0.1"
REPORT_TYPE = "provisional_triage"

DISCLAIMER = (
    "Provisional: three mechanical rules for the thin slice. This is not a score, not a "
    "verdict and not a calibrated probability. A message where no rule fired is not "
    "thereby safe. Phase 6 replaces these rules."
)

STATES = ("fired", "not_fired", "not_applicable")
FLAGS = ("flagged", "no_rule_fired", "not_analysed")


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    description: str
    needs: str  # the data that must exist for the rule to apply
    limitation: str


RULES: tuple[Rule, ...] = (
    Rule(
        "PR-01",
        "risky_attachment_name",
        "An attachment has an executable or macro-capable extension, a document-like "
        "name followed by such an extension, or hidden or right-to-left characters in its name.",
        "at least one attachment",
        "Judged from the file name only. The attachment is never opened, so a risky name on a "
        "harmless file and a harmless name on a risky file both go unnoticed. The risky list is a design choice.",
    ),
    Rule(
        "PR-02",
        "link_text_shows_other_host",
        "An HTML link whose visible text looks like a web address points to a different host.",
        "at least one link whose visible text looks like an address",
        "Many legitimate tracking and redirect links show one host and open another. "
        "Links built by scripts are not seen.",
    ),
    Rule(
        "PR-03",
        "sender_identity_mismatch",
        "Reply-To is on a different registered domain than From, or the Return-Path is, unless "
        "the Return-Path belongs to a known bulk-mail service.",
        "a From domain, and a Return-Path or a Reply-To",
        "Common in legitimate forwarding, mailing lists and support desks. The bulk-mail service "
        "list comes from general knowledge and is not verified against a vendor list.",
    ),
)

_RULE_IDS = {r.rule_id: r for r in RULES}


# ----- helpers -------------------------------------------------------------


def _sha256(data: object) -> str | None:
    return hashlib.sha256(bytes(data)).hexdigest() if isinstance(data, (bytes, bytearray)) else None


def _base(sha: str | None, size: int | None) -> dict:
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "report_type": REPORT_TYPE,
        "ruleset_version": RULESET_VERSION,
        "input": {"sha256": sha, "size": size},
        "disclaimer": DISCLAIMER,
    }


def _empty(status: str, flag: str, sha: str | None, size: int | None, **extra: object) -> dict:
    report = _base(sha, size)
    report.update(
        {
            "status": status,
            "provisional_flag": flag,
            "parse": None,
            "message": None,
            "indicators": None,
            "authentication": None,
            "rules": [],
            "fired_rule_ids": [],
            "not_applicable_rule_ids": [],
        }
    )
    report.update(extra)
    return report


def _rule_entry(rule: Rule, state: str, evidence: list[str]) -> dict:
    return {
        "rule_id": rule.rule_id,
        "name": rule.name,
        "state": state,
        "evidence": evidence,
    }


def _indicators(iocs: IocReport) -> dict:
    """Indicator lists with a defanged display form next to each canonical value."""
    urls = [
        {
            "url": u.url,
            "defanged": u.defanged,
            "host": u.host.host,
            "registered_domain": u.host.registered_domain,
            "scheme": u.scheme,
            "port": u.port,
            "has_userinfo": u.has_userinfo,
            "has_query": u.has_query,
            "sources": list(u.sources),
        }
        for u in iocs.urls
    ]
    return {
        "urls": urls,
        "link_pairs": [
            {
                "href_host": p.href_host,
                "href_host_defanged": defang_host(p.href_host),
                "text_host": p.text_host,
                "text_host_defanged": defang_host(p.text_host),
                "mismatch": p.mismatch,
            }
            for p in iocs.link_pairs
        ],
        "hostnames": [{"host": h, "defanged": defang_host(h)} for h in iocs.hostnames],
        "ips": [
            {"ip": i.ip, "defanged": defang_host(i.ip), "version": i.version, "is_global": i.is_global, "hop": i.hop}
            for i in iocs.ips
        ],
        "email_addresses": [
            {
                "address": e.address,
                "defanged": defang_email(e.address),
                "domain": e.domain,
                "registered_domain": e.registered_domain,
                "sources": list(e.sources),
            }
            for e in iocs.email_addresses
        ],
        "attachments": [
            {
                "filename": a.filename,
                "sha256": a.sha256,
                "size": a.size,
                "content_type": a.content_type,
                "extension": a.extension,
                "double_extension": a.double_extension,
                "risky_extension": a.risky_extension,
                "hidden_characters": a.hidden_characters,
            }
            for a in iocs.attachments
        ],
        "unusual_schemes": list(iocs.unusual_schemes),
        "from_registered_domain": iocs.from_registered_domain,
        "return_path_registered_domain": iocs.return_path_registered_domain,
        "return_path_is_bulk_service": iocs.return_path_is_bulk_service,
        "findings": list(iocs.findings),
    }


AUTH_STATEMENT = (
    "Read from the headers of the saved message only. Nothing here was checked against DNS or the "
    "original delivery, so a result is a claim unless its evidence class says otherwise. One failed "
    "mechanism does not make a message malicious, and a missing result is not evidence either way."
)


def _authentication(auth: AuthReport) -> dict:
    claims = [
        {
            "method": c.method,
            "result": c.result,
            "valid": c.valid,
            "source": c.source,
            "authserv_id": c.authserv_id,
            "evidence_class": c.evidence_class,
            "identity_domain": c.identity_domain,
            "identity_domain_defanged": defang_host(c.identity_domain),
            "properties": dict(c.properties),
            "position": c.position,
        }
        for c in auth.claims
    ]
    signatures = [
        {
            "domain": s.domain,
            "domain_defanged": defang_host(s.domain),
            "selector": s.selector,
            "algorithm": s.algorithm,
            "signed_headers": list(s.signed_headers),
            "covers_from": s.covers_from,
            "body_length_limited": s.body_length_limited,
            "problems": list(s.problems),
            "aligned_relaxed": s.aligned_relaxed,
            "aligned_strict": s.aligned_strict,
            "evidence_class": s.evidence_class,
            "position": s.position,
        }
        for s in auth.signatures
    ]
    return {
        "statement": AUTH_STATEMENT,
        "summary": auth.summary,
        "claims": claims,
        "signatures": signatures,
        "alignment": auth.alignment,
        "notes": list(auth.notes),
        "findings": list(auth.findings),
        "syntax_problems": list(auth.syntax_problems),
        "other_methods": list(auth.other_methods),
        "trusted_authserv_ids": list(auth.trusted_authserv_ids),
        "limits_hit": list(auth.limits_hit),
    }


def _apply_rules(iocs: IocReport) -> list[dict]:
    findings = set(iocs.findings)
    out: list[dict] = []

    # PR-01: needs an attachment.
    rule = _RULE_IDS["PR-01"]
    if not iocs.attachments:
        out.append(_rule_entry(rule, "not_applicable", []))
    else:
        bad = [
            a
            for a in iocs.attachments
            if a.risky_extension or a.double_extension or a.hidden_characters
        ]
        ev = [
            f"attachment name {a.filename!r}: "
            + ", ".join(
                n
                for n, on in (
                    ("risky extension", a.risky_extension),
                    ("document-like name before a risky extension", a.double_extension),
                    ("hidden or right-to-left characters", a.hidden_characters),
                )
                if on
            )
            for a in bad
        ]
        hit = "risky_attachment_name" in findings
        out.append(_rule_entry(rule, "fired" if hit else "not_fired", ev if hit else []))

    # PR-02: needs a link whose visible text looks like an address.
    rule = _RULE_IDS["PR-02"]
    if not iocs.link_pairs:
        out.append(_rule_entry(rule, "not_applicable", []))
    else:
        hit = "display_href_mismatch" in findings
        ev = [
            f"link text shows {defang_host(p.text_host)} but points to {defang_host(p.href_host)}"
            for p in iocs.link_pairs
            if p.mismatch
        ]
        out.append(_rule_entry(rule, "fired" if hit else "not_fired", ev if hit else []))

    # PR-03: needs a From domain and a Return-Path or a Reply-To.
    rule = _RULE_IDS["PR-03"]
    has_reply_to = any("Reply-To" in e.sources for e in iocs.email_addresses)
    has_return_path = bool(iocs.return_path_registered_domain)
    if not iocs.from_registered_domain or not (has_reply_to or has_return_path):
        out.append(_rule_entry(rule, "not_applicable", []))
    else:
        reply_hit = "reply_to_differs_from_from" in findings
        rp_hit = "sender_returnpath_mismatch" in findings and not iocs.return_path_is_bulk_service
        ev = []
        if reply_hit:
            ev.append("Reply-To is on a different domain than From")
        if rp_hit:
            ev.append(
                f"Return-Path domain {defang_host(iocs.return_path_registered_domain)} differs from "
                f"From domain {defang_host(iocs.from_registered_domain)}"
            )
        hit = reply_hit or rp_hit
        out.append(_rule_entry(rule, "fired" if hit else "not_fired", ev))
    return out


# ----- public entry --------------------------------------------------------


def analyze(
    data: bytes,
    parse_limits: Limits = DEFAULT_LIMITS,
    ioc_limits: IocLimits = DEFAULT_IOC_LIMITS,
    auth_config: AuthConfig = DEFAULT_AUTH_CONFIG,
) -> dict:
    """Return a JSON-ready report for one raw email. Never raises."""
    sha = _sha256(data)
    size = len(data) if isinstance(data, (bytes, bytearray)) else None
    try:
        parsed = parse_email(data, parse_limits)
        iocs = extract_iocs(parsed, ioc_limits)
        rules = _apply_rules(iocs)
        indicators = _indicators(iocs)
        authentication = _authentication(analyze_authentication(parsed, auth_config))
    except EmailRejected as exc:
        return _empty("rejected", "not_analysed", sha, size, rejected_reason=exc.reason)
    except Exception as exc:  # noqa: BLE001 - the report must always exist; never quote the text
        return _empty("error", "not_analysed", sha, size, error_type=type(exc).__name__)

    fired = [r["rule_id"] for r in rules if r["state"] == "fired"]
    na = [r["rule_id"] for r in rules if r["state"] == "not_applicable"]
    partial = bool(parsed.limits_hit or iocs.limits_hit or authentication["limits_hit"])
    subject = parsed.subject or ""
    report = _base(parsed.sha256, parsed.size)
    report.update(
        {
            "status": "partial" if partial else "ok",
            "provisional_flag": "flagged" if fired else "no_rule_fired",
            "parse": {
                "defects": list(parsed.defects),
                "limits_hit": list(parsed.limits_hit),
                "ioc_limits_hit": list(iocs.limits_hit),
                "part_count": parsed.part_count,
                "max_depth_seen": parsed.max_depth_seen,
                "content_types": list(parsed.content_types),
            },
            "message": {
                "subject_sha256": hashlib.sha256(subject.encode("utf-8", "replace")).hexdigest(),
                "subject_chars": len(subject),
                "date_iso": parsed.date_iso,
            },
            "indicators": indicators,
            "authentication": authentication,
            "rules": rules,
            "fired_rule_ids": fired,
            "not_applicable_rule_ids": na,
        }
    )
    return report


# ----- CSV indicator report (OUT-01) ---------------------------------------

CSV_COLUMNS = ("sha256", "indicator_type", "value_defanged", "detail")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\n")


def csv_safe(value: object) -> str:
    """Stop a spreadsheet from running a cell as a formula (CSV injection)."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def indicator_rows(report: dict) -> list[tuple[str, str, str, str]]:
    """One row per indicator. Only defanged forms are written."""
    ind = report.get("indicators")
    if not ind:
        return []
    sha = report["input"]["sha256"] or ""
    rows: list[tuple[str, str, str, str]] = []
    for u in ind["urls"]:
        rows.append((sha, "url", u["defanged"], ",".join(u["sources"])))
    for h in ind["hostnames"]:
        rows.append((sha, "hostname", h["defanged"], ""))
    for i in ind["ips"]:
        rows.append((sha, "ip", i["defanged"], f"received_hop={i['hop']};global={str(i['is_global']).lower()}"))
    for e in ind["email_addresses"]:
        rows.append((sha, "email", e["defanged"], ",".join(e["sources"])))
    for a in ind["attachments"]:
        rows.append((sha, "attachment", a["filename"], f"sha256={a['sha256']};size={a['size']}"))
    return rows


def indicator_csv(reports: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for report in reports:
        for row in indicator_rows(report):
            writer.writerow([csv_safe(c) for c in row])
    return buf.getvalue()
