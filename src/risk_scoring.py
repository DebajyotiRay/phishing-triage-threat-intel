"""Explainable rule-based risk score for one email (Phase 6, requirements RISK-01 to RISK-07).

THE SCORE IS A TRIAGE AID. It is a hand-designed sum of rule weights. It is not a
probability, it is not statistically calibrated, and it is not a verdict. Two
emails with the same number can differ a lot. Read the reasons, not only the number.

How the score is built (the same formula is in ``docs/risk_scoring.md``):

1. Each rule looks for one kind of evidence and is in one of three states:
   ``fired`` (the evidence is there), ``not_fired`` (the rule could look and found
   nothing) or ``not_applicable`` (the message does not have what the rule needs).
2. A fired rule earns ``weight x min(count, max_count)`` points, where ``count``
   is the number of distinct indicators behind it (two links to the same bad
   domain are one indicator).
3. Rules that look at the same kind of evidence share a *group*. Points inside a
   group are added and then limited to the group cap, so one topic cannot pile up
   (for example, three URL oddities are still one "link" topic).
4. ``score = min(max_score, sum of the capped group points)``. No weight is negative,
   so nothing (a pass result, a clean lookup) ever lowers the score.
5. The category comes from two thresholds on the score, plus an evidence check:
   low / medium / high, or ``inconclusive`` when the score is low but too little of
   the message could be checked (or the parse was cut short or failed).

Missing information never raises the score (RISK-04). A rule that lacks its input is
``not_applicable`` and earns nothing; a failed or skipped threat-intelligence lookup
is listed under ``missing_evidence`` and earns nothing; a missing authentication
header is listed and earns nothing. The only way to earn points is positive
evidence.

The threat-intelligence input is read through each lookup's ``status`` field and
nothing else from the answer. Lookups marked synthetic are not scored.

The report holds no body text, no subject and no display names: only rule ids,
counts, defanged indicators and the wording of this module.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, replace
from typing import Any, Mapping

from .analyzer import analyze
from .email_parser import DEFAULT_LIMITS, EmailRejected, Limits, parse_email
from .ioc_extractor import defang_host
from .lookalike import (
    DEFAULT_BRANDS,
    Brand,
    compare_domain,
    display_name_facts,
)

__all__ = [
    "CATEGORIES",
    "DEFAULT_POLICY",
    "GROUPS",
    "POLICY_VERSION",
    "REPORT_SCHEMA_VERSION",
    "RULE_SPECS",
    "RuleSpec",
    "Policy",
    "PolicyError",
    "STATEMENT",
    "extras_from_parsed",
    "language_facts",
    "policy_from_dict",
    "score_email",
    "score_report",
]

REPORT_SCHEMA_VERSION = "0.1"
REPORT_TYPE = "risk_assessment"
POLICY_VERSION = "risk-policy-0.1"
CATEGORIES = ("low", "medium", "high", "inconclusive")

STATEMENT = (
    "This score is a triage aid made by adding hand-chosen rule weights. It is not a probability, "
    "it has not been statistically calibrated, and it is not a verdict. A low score does not mean a "
    "message is safe and a high score does not prove it is malicious. Missing information and failed "
    "lookups are never counted as evidence of risk."
)

LIMITS_TEXT = (
    "Only the listed rules were checked. Nothing here looked at the content of a link or a file, and "
    "no authentication result was verified against DNS. Language rules read a few phrases and can "
    "be wrong in both directions. The weights are design choices, judged on 16 synthetic development "
    "messages, so they say nothing about accuracy on real mail."
)

FORMULA = (
    "points(rule) = weight x min(distinct indicators, max_count) if the rule fired, else 0; "
    "group(g) = min(cap_g, sum of points of the rules in g); "
    "score = min(max_score, sum of group(g)); "
    "category: score >= high_at -> high, score >= medium_at -> medium, otherwise low, "
    "and low becomes inconclusive when fewer than min_checked_families evidence families could be checked "
    "or the parse was partial or failed."
)

GROUPS = ("sender_identity", "lookalike", "link", "attachment", "authentication", "threat_intel", "language")

FAMILIES = ("sender", "links", "attachments", "authentication", "threat_intel", "language")


class PolicyError(ValueError):
    """The scoring policy is not valid. The message never quotes a value from a message."""


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    name: str
    group: str
    weight: float
    max_count: int
    detects: str
    why: str
    evidence_required: str
    limitations: str
    false_positives: str


RULE_SPECS: tuple[RuleSpec, ...] = (
    RuleSpec(
        "RS-01", "return_path_differs_from_sender", "sender_identity", 10, 1,
        "The bounce address (Return-Path) is on a different registered domain than the From address, and is not a known bulk-mail service.",
        "Someone sending in another organisation's name often has to use their own envelope address.",
        "A From domain and a Return-Path domain in the message.",
        "Headers can be written by anyone. A message with no Return-Path is not applicable, not a hit.",
        "Mailing lists, forwarding, ticketing tools and small bulk senders that are not on the known-service list.",
    ),
    RuleSpec(
        "RS-02", "reply_to_differs_from_sender", "sender_identity", 10, 1,
        "Replies would go to a different registered domain than the From address.",
        "Attackers who cannot receive mail at the spoofed address ask for the reply to go elsewhere.",
        "A From domain and a Reply-To address.",
        "Reply-To is free text in the headers. Not applicable without a Reply-To.",
        "Help desks, shared mailboxes, newsletters and contact forms that route replies to a team address.",
    ),
    RuleSpec(
        "RS-03", "display_name_impersonation", "sender_identity", 10, 1,
        "The display name names a known brand, or shows a different address, while the sender's real domain is not the brand's.",
        "A display name is the part people read, and it is not checked by anything.",
        "A From display name and a From domain. Needs the raw message (not only the report).",
        "Only the brands in the policy brand list are recognised. The display name is never trusted or logged.",
        "Real employees or agents who write a brand into their name, forwarding services and resellers ('Jane via Acme').",
    ),
    RuleSpec(
        "RS-04", "lookalike_sender_domain", "lookalike", 30, 1,
        "The sender's registered domain resembles a brand or the recipient's own domain: look-alike letters, mixed alphabets, a one- or two-letter change, or a brand name inside another name. Weight depends on the kind (see the policy).",
        "Look-alike domains are a common way to impersonate a trusted name without spoofing it.",
        "A From registered domain, and a brand list or a recipient domain to compare with.",
        "Only brands on the list are known. A look-alike is a resemblance, not proof of intent.",
        "Short names, unrelated companies with similar names, regional domains of the same brand, and names in the policy brand list that are common words.",
    ),
    RuleSpec(
        "RS-05", "lookalike_link_domain", "lookalike", 30, 2,
        "A link points to a registered domain that resembles a brand or the recipient's domain. The sender's own domain is not counted again (RS-04 covers it). Weight is the RS-04 weight for the kind times the policy link factor.",
        "A link is where the victim acts, so a look-alike there matters even when the sender name looks fine.",
        "At least one link with a registered domain.",
        "Same limits as RS-04. Links inside the message are read as text and never visited.",
        "Tracking or redirect domains of real brands, partner sites, and marketing sites with brand words in the name.",
    ),
    RuleSpec(
        "RS-06", "link_text_shows_other_host", "link", 20, 1,
        "A link's visible text looks like an address on one host but the link goes to another.",
        "It is the classic way to make a bad link look good.",
        "At least one link whose visible text looks like an address.",
        "Only checks text that looks like an address.",
        "Tracking redirects from real mailing tools, and safe-link rewriting by mail gateways.",
    ),
    RuleSpec(
        "RS-07", "link_has_userinfo", "link", 15, 1,
        "A link contains a user name part before the host (https://name@host), which can hide the real host behind a familiar name.",
        "The first part looks like a host to a quick reader, but is ignored by the browser.",
        "At least one link.",
        "Rare in real mail, so the rule fires rarely.",
        "Some old automated systems put credentials in links.",
    ),
    RuleSpec(
        "RS-08", "link_to_ip_address", "link", 10, 1,
        "A link goes to a public IP address instead of a name.",
        "Real services and brands nearly always use names.",
        "At least one link.",
        "Private and reserved addresses are not counted.",
        "Internal tools, device set-up pages and test systems.",
    ),
    RuleSpec(
        "RS-09", "unusual_link_scheme", "link", 5, 1,
        "A link or reference uses a scheme other than http, https or mailto.",
        "Schemes such as data: or javascript: can carry content or code instead of a web page.",
        "At least one such reference.",
        "The extractor lists the schemes it sees; the meaning of a scheme is not checked.",
        "Phone (tel:), app and calendar links.",
    ),
    RuleSpec(
        "RS-10", "link_has_query_string", "link", 2, 1,
        "A link carries a query string after a question mark.",
        "Phishing kits put the victim's address in the query. This is a weak hint: most real mail has query strings.",
        "At least one link.",
        "Very weak on its own, so the weight is small.",
        "Almost all marketing and notification mail, which tracks clicks this way.",
    ),
    RuleSpec(
        "RS-11", "risky_attachment_name", "attachment", 25, 1,
        "An attachment has an executable or script extension, a document-like name before a risky extension, or hidden or right-to-left characters in its name.",
        "The name is what the reader trusts, and these patterns hide the real type.",
        "At least one attachment.",
        "Only the name is looked at. A harmless name can hold harmful content. The file is never opened.",
        "Installers and scripts sent on purpose between engineers, and archives sent by legitimate senders.",
    ),
    RuleSpec(
        "RS-12", "authentication_failure_claimed_unverified", "authentication", 4, 1,
        "An Authentication-Results header in the message says SPF, DKIM or DMARC failed, and the header's origin is not trusted.",
        "A failed check can mean spoofing, but the header itself can be forged or added by anyone.",
        "A valid authentication claim with a failing result.",
        "Weak on purpose: the header text is unverified. Missing headers earn nothing. A pass earns nothing and is never subtracted.",
        "Forwarded mail (SPF often fails), mailing lists, and mis-set-up senders.",
    ),
    RuleSpec(
        "RS-13", "authentication_failure_from_trusted_receiver", "authentication", 12, 1,
        "Like RS-12, but the failing claim came from a receiver you declared as trusted. Replaces RS-12 when it fires, so the same failure is never counted twice.",
        "A receiver you run and trust is better evidence than text in a message.",
        "A failing claim with evidence class trusted_reported (needs --trusted-authserv).",
        "Only as good as the configured trusted receiver. Nothing is checked against DNS.",
        "The same as RS-12: forwarding, lists and mis-set-up senders.",
    ),
    RuleSpec(
        "RS-14", "threat_intel_detections", "threat_intel", 25, 2,
        "An outside service reported detections or abuse reports for an indicator of this message (a domain, an IP or an attachment hash). Each distinct indicator counts once, however many services flag it.",
        "Outside reputation is independent of how the message looks.",
        "An enrichment report for this message with at least one lookup whose status is detections_found.",
        "One service is not a verdict. Only the status is read. Lookups marked synthetic are not scored. no_report_found, zero_detections, records_found and every failure status earn nothing and are never treated as safe or as risky.",
        "Shared hosting or cloud domains with old abuse reports, and very common files that a few engines flag.",
    ),
    RuleSpec(
        "RS-15", "urgency_language", "language", 4, 1,
        "The text contains pressure phrases (act now, account will be closed, final notice, within 24 hours).",
        "Pressure pushes a reader to act before thinking.",
        "Message text (needs the raw message).",
        "A short phrase list, English only. Fires at most once. Text is never stored.",
        "Real security alerts, billing reminders and event reminders use the same words.",
    ),
    RuleSpec(
        "RS-16", "credential_request_language", "language", 8, 1,
        "The text asks the reader to verify, confirm or enter a password, login, code or personal or card details.",
        "Credential theft is the aim of most phishing.",
        "Message text (needs the raw message).",
        "English only, a short list, and it cannot tell who is asking.",
        "Real password-reset mail, multi-factor notices and bank alerts.",
    ),
    RuleSpec(
        "RS-17", "payment_request_language", "language", 6, 1,
        "The text asks for a payment, a gift card, a wire, or a change of bank details.",
        "Payment redirection is the aim of invoice fraud and business email compromise.",
        "Message text (needs the raw message).",
        "English only and a short list.",
        "Real invoices, supplier notices and payroll mail.",
    ),
)

_SPECS = {s.rule_id: s for s in RULE_SPECS}

DEFAULT_LOOKALIKE_KIND_WEIGHTS: Mapping[str, float] = {
    "homoglyph_of_brand": 30,
    "mixed_script": 30,
    "typosquat_of_brand": 25,
    "typosquat_of_recipient_domain": 20,
    "brand_label_other_domain": 12,
}

DEFAULT_GROUP_CAPS: Mapping[str, float] = {
    "sender_identity": 20,
    "lookalike": 35,
    "link": 30,
    "attachment": 30,
    "authentication": 12,
    "threat_intel": 40,
    "language": 12,
}


@dataclass(frozen=True)
class Policy:
    """A scoring policy: every number that the score depends on. Frozen, so it cannot change during a run."""

    policy_id: str = "default"
    version: str = POLICY_VERSION
    weights: Mapping[str, float] = field(default_factory=lambda: {s.rule_id: s.weight for s in RULE_SPECS})
    group_caps: Mapping[str, float] = field(default_factory=lambda: dict(DEFAULT_GROUP_CAPS))
    lookalike_kind_weights: Mapping[str, float] = field(default_factory=lambda: dict(DEFAULT_LOOKALIKE_KIND_WEIGHTS))
    link_lookalike_factor: float = 0.6
    max_score: int = 100
    medium_at: int = 20
    high_at: int = 45
    min_checked_families: int = 3
    brands: tuple[Brand, ...] = DEFAULT_BRANDS

    def validate(self) -> "Policy":
        if not (0 < self.medium_at < self.high_at <= self.max_score):
            raise PolicyError("thresholds must satisfy 0 < medium_at < high_at <= max_score")
        if self.max_score <= 0 or self.max_score > 1000:
            raise PolicyError("max_score must be between 1 and 1000")
        for rid in _SPECS:
            w = self.weights.get(rid)
            if not isinstance(w, (int, float)) or isinstance(w, bool) or w < 0 or w > self.max_score:
                raise PolicyError(f"weight for {rid} must be a number from 0 to max_score")
        for g in GROUPS:
            c = self.group_caps.get(g)
            if not isinstance(c, (int, float)) or isinstance(c, bool) or c < 0 or c > self.max_score:
                raise PolicyError(f"cap for group {g} must be a number from 0 to max_score")
        for k, v in self.lookalike_kind_weights.items():
            if not isinstance(v, (int, float)) or isinstance(v, bool) or v < 0 or v > self.max_score:
                raise PolicyError("look-alike weights must be numbers from 0 to max_score")
        if not isinstance(self.link_lookalike_factor, (int, float)) or not 0 <= self.link_lookalike_factor <= 1:
            raise PolicyError("link_lookalike_factor must be between 0 and 1")
        if not isinstance(self.min_checked_families, int) or not 0 <= self.min_checked_families <= len(FAMILIES):
            raise PolicyError("min_checked_families is out of range")
        return self

    def describe(self) -> dict:
        return {
            "policy_id": self.policy_id,
            "version": self.version,
            "max_score": self.max_score,
            "thresholds": {"medium_at": self.medium_at, "high_at": self.high_at},
            "min_checked_families": self.min_checked_families,
            "group_caps": dict(self.group_caps),
            "weights": {rid: self.weights[rid] for rid in _SPECS},
            "lookalike_kind_weights": dict(self.lookalike_kind_weights),
            "link_lookalike_factor": self.link_lookalike_factor,
            "brand_count": len(self.brands),
        }


DEFAULT_POLICY = Policy().validate()

_POLICY_KEYS = {
    "policy_id", "version", "weights", "group_caps", "lookalike_kind_weights", "link_lookalike_factor",
    "max_score", "medium_at", "high_at", "min_checked_families",
}


def policy_from_dict(data: Mapping[str, Any], base: Policy = DEFAULT_POLICY) -> Policy:
    """Build a policy from plain data (for example a JSON file). Unknown keys are refused, so a typo is not silent.

    Partial ``weights``, ``group_caps`` and ``lookalike_kind_weights`` change only the named entries.
    """
    if not isinstance(data, Mapping):
        raise PolicyError("a policy must be an object")
    unknown = set(data) - _POLICY_KEYS
    if unknown:
        raise PolicyError("unknown policy keys: " + ", ".join(sorted(str(k) for k in unknown)))
    changes: dict[str, Any] = {}
    for key in ("weights", "group_caps", "lookalike_kind_weights"):
        if key in data:
            part = data[key]
            if not isinstance(part, Mapping):
                raise PolicyError(f"{key} must be an object")
            known = {"weights": set(_SPECS), "group_caps": set(GROUPS), "lookalike_kind_weights": set(DEFAULT_LOOKALIKE_KIND_WEIGHTS)}[key]
            bad = set(part) - known
            if bad:
                raise PolicyError(f"unknown names in {key}: " + ", ".join(sorted(str(k) for k in bad)))
            merged = dict(getattr(base, key))
            merged.update(part)
            changes[key] = merged
    for key in ("policy_id", "version", "link_lookalike_factor", "max_score", "medium_at", "high_at", "min_checked_families"):
        if key in data:
            changes[key] = data[key]
    if "policy_id" not in changes:
        changes["policy_id"] = "custom"
    return replace(base, **changes).validate()


# ----- language facts --------------------------------------------------------------------

_LANGUAGE_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "urgency": tuple(
        re.compile(p)
        for p in (
            r"\burgent(ly)?\b",
            r"\bimmediate(ly)? (action|attention|response)\b",
            r"\bact now\b",
            r"\bfinal (notice|warning|reminder)\b",
            r"\bwithin (the next )?\d{1,3} (hours|minutes)\b",
            r"\b(account|access|mailbox) (will be|has been|is) (suspended|locked|closed|disabled|deactivated)\b",
            r"\b(expires?|expiring) (today|tonight|soon)\b",
            r"\blast chance\b",
        )
    ),
    "credential": tuple(
        re.compile(p)
        for p in (
            r"\bverify your (account|identity|password|login|email)\b",
            r"\bconfirm your (password|credentials|identity|login|account)\b",
            r"\b(enter|provide|update|re-?enter|send) your (password|credentials|login|pin|otp|one-time (code|password)|card (number|details))\b",
            r"\b(log ?in|sign ?in) to (verify|confirm|restore|avoid|keep|secure)\b",
            r"\b(social security number|ssn|cvv|bank (account )?details)\b",
            r"\bvalidate your (account|mailbox|password)\b",
        )
    ),
    "payment": tuple(
        re.compile(p)
        for p in (
            r"\b(change|update|new) (of )?(our |your |the )?(bank|payment|account) (details|information|instructions)\b",
            r"\bwire transfer\b",
            r"\bgift ?cards?\b",
            r"\bpay(ment)? (immediately|now|today|within)\b",
            r"\boverdue (invoice|payment)\b",
            r"\b(remit|transfer) (the )?(funds|payment)\b",
            r"\b(bank|account|payment) (details |information )?(has|have) (changed|been updated)\b",
            r"\bto the new (bank )?account\b",
        )
    ),
}

_MAX_LANGUAGE_CHARS = 200_000


def language_facts(text: str) -> dict:
    """Which phrase families appear in the text: counts only, never the text itself."""
    sample = (text or "")[:_MAX_LANGUAGE_CHARS].lower()
    out: dict[str, Any] = {"text_available": bool(sample.strip())}
    for family, patterns in _LANGUAGE_PATTERNS.items():
        out[family] = sum(1 for p in patterns if p.search(sample))
    return out


def extras_from_parsed(parsed: Any, from_registered_domain: str, brands: tuple[Brand, ...]) -> dict:
    """Facts that the triage report does not hold (display name, language), reduced to non-text values."""
    display = ""
    if getattr(parsed, "from_addresses", None):
        display = parsed.from_addresses[0].display_name or ""
    text = (parsed.text_plain or "") + "\n" + (parsed.text_html or "")
    return {
        "display_name": display_name_facts(display, from_registered_domain, brands),
        "language": language_facts(text),
    }


# ----- helpers ---------------------------------------------------------------------------

_DEFINITE_TI = {"zero_detections", "detections_found", "records_found"}
_FAILED_TI = {"api_error", "rate_limited", "missing_key", "not_eligible", "not_queried"}
_FAIL_RESULTS = {"fail", "softfail", "permerror", "temperror"}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_global_ip(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        return False


class _Rules:
    """Collects one entry per rule, so that every rule appears in the report."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.entries: dict[str, dict] = {}
        self.supporting: dict[tuple[str, str], set[str]] = {}

    def set(self, rule_id: str, state: str, count: int = 0, evidence: list[str] | None = None, weight: float | None = None) -> None:
        spec = _SPECS[rule_id]
        w = self.policy.weights[rule_id] if weight is None else weight
        points = 0.0
        if state == "fired":
            points = w * min(max(count, 1), spec.max_count)
        self.entries[rule_id] = {
            "rule_id": rule_id,
            "name": spec.name,
            "group": spec.group,
            "state": state,
            "distinct_indicators": count,
            "points_before_group_cap": round(points, 2),
            "evidence": evidence or [],
        }

    def support(self, rule_id: str, kind: str, value: str) -> None:
        self.supporting.setdefault((kind, value), set()).add(rule_id)


def _kind_text(kind: str) -> str:
    return {
        "homoglyph_of_brand": "spelled with look-alike characters for a brand name",
        "mixed_script": "mixes letters from different alphabets",
        "typosquat_of_brand": "one or two letters away from a brand name",
        "typosquat_of_recipient_domain": "one or two letters away from the recipient's own domain",
        "brand_label_other_domain": "uses a brand name on a domain that brand does not own",
    }[kind]


# ----- the rules -------------------------------------------------------------------------


def _evaluate(report: dict, extras: Mapping[str, Any] | None, enrichment: Mapping[str, Any] | None, policy: Policy) -> tuple[_Rules, dict, list[dict], dict]:
    ind = report.get("indicators") or {}
    auth = report.get("authentication") or {}
    rules = _Rules(policy)
    missing: list[dict] = []
    checked: dict[str, bool] = {f: False for f in FAMILIES}

    from_rd = ind.get("from_registered_domain") or ""
    emails = ind.get("email_addresses") or []
    urls = ind.get("urls") or []
    attachments = ind.get("attachments") or []
    findings = set(ind.get("findings") or [])
    recipient_domains = tuple(
        sorted({e.get("registered_domain") for e in emails if e.get("registered_domain") and ({"To", "Cc"} & set(e.get("sources") or []))})
    )

    # -- sender identity
    has_reply_to = any("Reply-To" in (e.get("sources") or []) for e in emails)
    has_rp = bool(ind.get("return_path_registered_domain"))
    if from_rd:
        checked["sender"] = True
    if not from_rd:
        missing.append({"kind": "sender_domain", "detail": "No usable From domain, so sender rules and look-alike checks could not run."})
    if not from_rd or not has_rp:
        rules.set("RS-01", "not_applicable")
    else:
        hit = "sender_returnpath_mismatch" in findings and not ind.get("return_path_is_bulk_service")
        rules.set(
            "RS-01", "fired" if hit else "not_fired", 1 if hit else 0,
            [f"Return-Path domain {defang_host(ind['return_path_registered_domain'])} differs from From domain {defang_host(from_rd)}"] if hit else [],
        )
        if hit:
            rules.support("RS-01", "domain", defang_host(ind["return_path_registered_domain"]))
    if not from_rd or not has_reply_to:
        rules.set("RS-02", "not_applicable")
    else:
        hit = "reply_to_differs_from_from" in findings
        ev = []
        if hit:
            for e in emails:
                if "Reply-To" in (e.get("sources") or []) and e.get("registered_domain") and e["registered_domain"] != from_rd:
                    ev.append(f"Reply-To domain {defang_host(e['registered_domain'])} differs from From domain {defang_host(from_rd)}")
                    rules.support("RS-02", "domain", defang_host(e["registered_domain"]))
        rules.set("RS-02", "fired" if hit else "not_fired", 1 if hit else 0, ev[:3])

    dn = (extras or {}).get("display_name")
    if not from_rd or dn is None:
        rules.set("RS-03", "not_applicable")
        if from_rd and dn is None:
            missing.append({"kind": "display_name", "detail": "Display-name check needs the raw message; it was not run."})
    else:
        ev = []
        if dn.get("brands"):
            ev.append("The display name names the brand(s) " + ", ".join(dn["brands"]) + " but the sender's domain is not theirs")
        if dn.get("shows_other_address"):
            ev.append("The display name shows an address on a different domain than the real sender")
        rules.set("RS-03", "fired" if ev else "not_fired", 1 if ev else 0, ev)

    # -- look-alike: sender domain and link domains, each registered domain once
    kw = policy.lookalike_kind_weights
    sender_best = 0.0
    sender_match = None
    if from_rd:
        matches = compare_domain(from_rd, policy.brands, recipient_domains)
        for m in matches:
            if kw.get(m.kind, 0) > sender_best:
                sender_best, sender_match = kw[m.kind], m
    if not from_rd:
        rules.set("RS-04", "not_applicable")
    elif sender_match is not None and sender_best > 0:
        target = f" ({sender_match.target})" if sender_match.target else ""
        rules.set(
            "RS-04", "fired", 1,
            [f"Sender domain {defang_host(from_rd)} {_kind_text(sender_match.kind)}{target}"],
            weight=min(sender_best, policy.weights["RS-04"]),
        )
        rules.support("RS-04", "domain", defang_host(from_rd))
    else:
        rules.set("RS-04", "not_fired")

    link_domains = sorted({u.get("registered_domain") for u in urls if u.get("registered_domain") and not _is_ip(u.get("host") or "")})
    link_domains = [d for d in link_domains if d != from_rd]
    if not urls:
        rules.set("RS-05", "not_applicable")
    else:
        checked["links"] = True
        scored: list[tuple[float, str, Any]] = []
        for d in link_domains:
            best, best_m = 0.0, None
            for m in compare_domain(d, policy.brands, recipient_domains):
                if kw.get(m.kind, 0) > best:
                    best, best_m = kw[m.kind], m
            if best_m is not None and best > 0:
                scored.append((best * policy.link_lookalike_factor, d, best_m))
        scored.sort(key=lambda t: (-t[0], t[1]))
        if scored:
            top = scored[: _SPECS["RS-05"].max_count]
            ev = [f"Link domain {defang_host(d)} {_kind_text(m.kind)}" + (f" ({m.target})" if m.target else "") for _, d, m in top]
            avg = sum(w for w, _, _ in top) / len(top)
            rules.set("RS-05", "fired", len(top), ev, weight=min(avg, policy.weights["RS-05"]))
            for _, d, _ in top:
                rules.support("RS-05", "domain", defang_host(d))
        else:
            rules.set("RS-05", "not_fired")

    # -- link rules
    if not urls and not (ind.get("link_pairs") or []) and not (ind.get("unusual_schemes") or []):
        for rid in ("RS-06", "RS-07", "RS-08", "RS-09", "RS-10"):
            rules.set(rid, "not_applicable")
        missing.append({"kind": "links", "detail": "The message has no links, so link rules could not run. That is not evidence either way."})
    else:
        checked["links"] = True
        pairs = ind.get("link_pairs") or []
        if not pairs:
            rules.set("RS-06", "not_applicable")
        else:
            mism = [p for p in pairs if p.get("mismatch")]
            rules.set(
                "RS-06", "fired" if mism else "not_fired", len({(p.get("text_host"), p.get("href_host")) for p in mism}),
                [f"Link text shows {p.get('text_host_defanged')} but points to {p.get('href_host_defanged')}" for p in mism[:3]],
            )
            for p in mism[:3]:
                rules.support("RS-06", "domain", p.get("href_host_defanged") or "")
        ui = sorted({u["host"] for u in urls if u.get("has_userinfo") and u.get("host")})
        rules.set("RS-07", "fired" if ui else "not_fired", len(ui), [f"Link to {defang_host(h)} has a user-name part before the host" for h in ui[:3]])
        for h in ui[:3]:
            rules.support("RS-07", "domain", defang_host(h))
        ips = sorted({u["host"] for u in urls if u.get("host") and _is_global_ip(u["host"])})
        rules.set("RS-08", "fired" if ips else "not_fired", len(ips), [f"Link goes to the public address {defang_host(h)}" for h in ips[:3]])
        for h in ips[:3]:
            rules.support("RS-08", "ip", defang_host(h))
        schemes = sorted(set(ind.get("unusual_schemes") or []))
        rules.set("RS-09", "fired" if schemes else "not_fired", len(schemes), ["Unusual link scheme(s): " + ", ".join(schemes)] if schemes else [])
        q = sorted({u["host"] for u in urls if u.get("has_query") and u.get("host")})
        rules.set("RS-10", "fired" if q else "not_fired", len(q), [f"Link to {defang_host(h)} has a query string" for h in q[:3]])

    # -- attachments
    if not attachments:
        rules.set("RS-11", "not_applicable")
    else:
        checked["attachments"] = True
        bad = [a for a in attachments if a.get("risky_extension") or a.get("double_extension") or a.get("hidden_characters")]
        ev = []
        for a in bad[:3]:
            why = [n for n, on in (("risky extension", a.get("risky_extension")), ("document-like name before a risky extension", a.get("double_extension")), ("hidden or right-to-left characters", a.get("hidden_characters"))) if on]
            ev.append("Attachment with " + ", ".join(why) + f" (sha256 {str(a.get('sha256'))[:16]}...)")
            if a.get("sha256"):
                rules.support("RS-11", "file_sha256", a["sha256"])
        rules.set("RS-11", "fired" if bad else "not_fired", len({a.get("sha256") or i for i, a in enumerate(bad)}), ev)

    # -- authentication (claims; never verified here)
    claims = [c for c in (auth.get("claims") or []) if c.get("valid")]
    if claims:
        checked["authentication"] = True
    else:
        rules.set("RS-12", "not_applicable")
        rules.set("RS-13", "not_applicable")
        missing.append({"kind": "authentication", "detail": "No authentication result was in the message. That earns no points and does not imply risk."})
    if claims:
        fails = [c for c in claims if c.get("result") in _FAIL_RESULTS]
        trusted = [c for c in fails if c.get("evidence_class") == "trusted_reported"]
        if trusted:
            rules.set("RS-13", "fired", 1, ["A trusted receiver reported " + ", ".join(sorted({f"{c['method']} {c['result']}" for c in trusted}))])
            rules.set("RS-12", "not_fired")
        elif fails:
            rules.set("RS-12", "fired", 1, ["The message claims " + ", ".join(sorted({f"{c['method']} {c['result']}" for c in fails})) + " (unverified text)"])
            rules.set("RS-13", "not_fired")
        else:
            rules.set("RS-12", "not_fired")
            rules.set("RS-13", "not_fired")
        if not any(c.get("evidence_class") == "trusted_reported" for c in claims):
            missing.append({"kind": "authentication_provenance", "detail": "No authentication result has trusted provenance, so none is treated as verified."})

    # -- threat intelligence
    ti = _threat_intel(report, enrichment, policy, rules, missing)
    if ti["definite_answers"]:
        checked["threat_intel"] = True

    # -- language
    lang = (extras or {}).get("language")
    if lang is None or not lang.get("text_available"):
        for rid in ("RS-15", "RS-16", "RS-17"):
            rules.set(rid, "not_applicable")
        missing.append({"kind": "language", "detail": "Message text was not available to the language rules (or the raw message was not given)."})
    else:
        checked["language"] = True
        for rid, key, label in (("RS-15", "urgency", "pressure"), ("RS-16", "credential", "credential-request"), ("RS-17", "payment", "payment-request")):
            n = int(lang.get(key, 0))
            rules.set(rid, "fired" if n else "not_fired", 1 if n else 0, [f"The text matches {n} {label} phrase pattern(s) (text not stored)"] if n else [])

    if report.get("status") == "partial":
        missing.append({"kind": "partial_parse", "detail": "A size or time limit was reached, so part of the message was not analysed."})
    return rules, {f: v for f, v in checked.items()}, missing, ti


def _threat_intel(report: dict, enrichment: Mapping[str, Any] | None, policy: Policy, rules: _Rules, missing: list[dict]) -> dict:
    info: dict[str, Any] = {"provided": False, "by_status": {}, "definite_answers": 0, "synthetic_ignored": 0, "note": ""}
    if enrichment is None:
        rules.set("RS-14", "not_applicable")
        info["status"] = "not_provided"
        info["note"] = "No threat-intelligence lookup was given. That is not evidence either way."
        missing.append({"kind": "threat_intel", "detail": "No threat-intelligence lookup was given."})
        return info
    sha = (report.get("input") or {}).get("sha256")
    if not isinstance(enrichment, Mapping) or (enrichment.get("input") or {}).get("sha256") != sha or not sha:
        rules.set("RS-14", "not_applicable")
        info["status"] = "not_for_this_message"
        info["note"] = "The lookup file does not belong to this message, so it was ignored."
        missing.append({"kind": "threat_intel", "detail": "The lookup file was for a different message and was ignored."})
        return info
    info["provided"] = True
    lookups = enrichment.get("lookups")
    lookups = lookups if isinstance(lookups, list) else []
    by_status: dict[str, int] = {}
    flagged: dict[tuple[str, str], str] = {}
    for item in lookups:
        if not isinstance(item, Mapping):
            continue
        status = item.get("status")
        if not isinstance(status, str):
            continue
        if item.get("synthetic") is True:
            info["synthetic_ignored"] += 1
            continue
        by_status[status] = by_status.get(status, 0) + 1
        if status in _DEFINITE_TI:
            info["definite_answers"] += 1
        if status == "detections_found":
            kind, value = item.get("indicator_type"), item.get("indicator")
            if isinstance(kind, str) and isinstance(value, str) and value:
                flagged[(kind, value)] = str(item.get("provider", ""))
    info["by_status"] = dict(sorted(by_status.items()))
    failed = sum(n for s, n in by_status.items() if s in _FAILED_TI)
    unknown = by_status.get("no_report_found", 0)
    if flagged:
        ordered = sorted(flagged)
        ev = []
        for kind, value in ordered[:3]:
            shown = defang_host(value) if kind in ("domain", "ip") else value
            ev.append(f"An outside service reported detections for the {kind.replace('_', ' ')} {shown[:80]}")
            rules.support("RS-14", kind, shown[:80])
        rules.set("RS-14", "fired", len(ordered), ev)
    elif lookups:
        rules.set("RS-14", "not_fired")
    else:
        rules.set("RS-14", "not_applicable")
    if info["synthetic_ignored"]:
        info["note"] = "Lookups marked synthetic are not intelligence and were not scored. "
        missing.append({"kind": "threat_intel", "detail": f"{info['synthetic_ignored']} synthetic lookup(s) were not scored."})
    if failed:
        missing.append({"kind": "threat_intel", "detail": f"{failed} lookup(s) failed or were skipped (no answer). That earns no points and is not treated as safe."})
    if unknown:
        missing.append({"kind": "threat_intel", "detail": f"{unknown} lookup(s) had no record at the service. Unknown is not clean and not risky."})
    if not lookups:
        missing.append({"kind": "threat_intel", "detail": "The lookup file holds no results."})
    info["status"] = "detections_found" if flagged else ("no_detections_seen" if info["definite_answers"] else "no_usable_answer")
    info["note"] = (info["note"] + "Only each lookup's status was read. One service is not a verdict.").strip()
    return info


# ----- the score -------------------------------------------------------------------------

_ACTIONS = {
    "high": (
        "Treat as suspected phishing. Do not open links or attachments. Hold or quarantine the message, "
        "check who else received it (same sender, same indicators), and escalate per your procedure. "
        "Confirm with outside sources before blocking."
    ),
    "medium": (
        "Review the listed reasons by hand before deciding. Look at the sender and link domains with "
        "defanged copies, and ask the recipient if the message was expected. Do not click."
    ),
    "low": (
        "No listed rule found strong evidence. This is not a clearance: close as low priority only if "
        "nothing else about the message or the recipient's report worries you."
    ),
    "inconclusive": (
        "Not enough could be checked to say low or higher. Collect the missing evidence listed in this "
        "report (for example the full headers, the links, or a threat-intelligence lookup) and score again."
    ),
}


def _base_report(report: Mapping[str, Any], policy: Policy) -> dict:
    sha = (report.get("input") or {}).get("sha256") if isinstance(report, Mapping) else None
    return {
        "report_type": REPORT_TYPE,
        "schema_version": REPORT_SCHEMA_VERSION,
        "input": {"sha256": sha},
        "policy": policy.describe(),
        "statement": STATEMENT,
        "limitations": LIMITS_TEXT,
        "formula": FORMULA,
    }


def score_report(
    report: Mapping[str, Any],
    *,
    extras: Mapping[str, Any] | None = None,
    enrichment: Mapping[str, Any] | None = None,
    policy: Policy = DEFAULT_POLICY,
) -> dict:
    """Score a triage report (from ``analyzer.analyze``). Never raises; returns category "inconclusive" on any problem."""
    base = _base_report(report, policy)
    try:
        status = report.get("status")
        if status not in ("ok", "partial"):
            base.update(
                {
                    "status": status if isinstance(status, str) else "error",
                    "score": None,
                    "score_max": policy.max_score,
                    "category": "inconclusive",
                    "category_reasons": [f"The message could not be analysed (status {status}); no score was made."],
                    "rules": [],
                    "groups": [],
                    "reasons": [],
                    "supporting_indicators": [],
                    "missing_evidence": [{"kind": "analysis", "detail": "The triage report has no usable analysis."}],
                    "evidence_coverage": {"checked": [], "not_checked": list(FAMILIES), "min_checked_families": policy.min_checked_families},
                    "threat_intel": {"status": "not_provided", "provided": False, "by_status": {}, "definite_answers": 0, "synthetic_ignored": 0, "note": ""},
                    "recommended_action": _ACTIONS["inconclusive"],
                }
            )
            return base
        rules, checked, missing, ti = _evaluate(dict(report), extras, enrichment, policy)
        group_rows = []
        total = 0.0
        for g in GROUPS:
            raw = sum(e["points_before_group_cap"] for e in rules.entries.values() if e["group"] == g)
            cap = policy.group_caps[g]
            applied = min(raw, cap)
            total += applied
            group_rows.append({"group": g, "points_before_cap": round(raw, 2), "cap": cap, "points_applied": round(applied, 2), "capped": raw > cap})
        score = int(min(policy.max_score, round(total)))
        # points shown per rule are scaled inside a capped group, so the reasons add up to the score
        applied_by_rule: dict[str, float] = {}
        for row in group_rows:
            members = [e for e in rules.entries.values() if e["group"] == row["group"] and e["points_before_group_cap"] > 0]
            raw = row["points_before_cap"]
            for e in members:
                share = e["points_before_group_cap"] / raw if raw else 0.0
                applied_by_rule[e["rule_id"]] = round(row["points_applied"] * share, 2)
        ordered_ids = [s.rule_id for s in RULE_SPECS]
        rule_rows = []
        for rid in ordered_ids:
            e = dict(rules.entries.get(rid) or {"rule_id": rid, "name": _SPECS[rid].name, "group": _SPECS[rid].group, "state": "not_applicable", "distinct_indicators": 0, "points_before_group_cap": 0.0, "evidence": []})
            e["points_applied"] = applied_by_rule.get(rid, 0.0)
            rule_rows.append(e)
        fired = [r for r in rule_rows if r["state"] == "fired"]
        reasons = [
            {"rule_id": r["rule_id"], "name": r["name"], "points": r["points_applied"], "evidence": r["evidence"], "about": _SPECS[r["rule_id"]].detects}
            for r in sorted(fired, key=lambda r: (-r["points_applied"], r["rule_id"]))
        ]
        checked_names = [f for f in FAMILIES if checked.get(f)]
        not_checked = [f for f in FAMILIES if not checked.get(f)]
        reasons_for_category: list[str] = []
        if score >= policy.high_at:
            category = "high"
            reasons_for_category.append(f"Score {score} is at or above the high threshold ({policy.high_at}).")
        elif score >= policy.medium_at:
            category = "medium"
            reasons_for_category.append(f"Score {score} is at or above the medium threshold ({policy.medium_at}) and below the high threshold ({policy.high_at}).")
        else:
            category = "low"
            reasons_for_category.append(f"Score {score} is below the medium threshold ({policy.medium_at}).")
            short = len(checked_names) < policy.min_checked_families
            if short or status == "partial":
                category = "inconclusive"
                if short:
                    reasons_for_category.append(
                        f"Only {len(checked_names)} of {len(FAMILIES)} evidence families could be checked "
                        f"({', '.join(checked_names) or 'none'}); at least {policy.min_checked_families} are needed to call a message low."
                    )
                if status == "partial":
                    reasons_for_category.append("The analysis stopped at a size or time limit, so part of the message was not seen.")
        supporting = [
            {"type": k, "value_defanged": v, "rule_ids": sorted(ids)}
            for (k, v), ids in sorted(rules.supporting.items())
        ]
        base.update(
            {
                "status": status,
                "score": score,
                "score_max": policy.max_score,
                "category": category,
                "category_reasons": reasons_for_category,
                "reasons": reasons,
                "rules": rule_rows,
                "groups": group_rows,
                "supporting_indicators": supporting,
                "missing_evidence": missing,
                "evidence_coverage": {"checked": checked_names, "not_checked": not_checked, "min_checked_families": policy.min_checked_families},
                "threat_intel": ti,
                "recommended_action": _ACTIONS[category],
            }
        )
        return base
    except Exception as exc:  # noqa: BLE001 - a report must always exist; never quote message data
        base.update(
            {
                "status": "error",
                "error_type": type(exc).__name__,
                "score": None,
                "score_max": policy.max_score,
                "category": "inconclusive",
                "category_reasons": ["Scoring failed unexpectedly; no score was made."],
                "rules": [],
                "groups": [],
                "reasons": [],
                "supporting_indicators": [],
                "missing_evidence": [{"kind": "scoring", "detail": "Scoring failed."}],
                "evidence_coverage": {"checked": [], "not_checked": list(FAMILIES), "min_checked_families": policy.min_checked_families},
                "threat_intel": {"status": "not_provided", "provided": False, "by_status": {}, "definite_answers": 0, "synthetic_ignored": 0, "note": ""},
                "recommended_action": _ACTIONS["inconclusive"],
            }
        )
        return base


def score_email(
    data: bytes,
    *,
    enrichment: Mapping[str, Any] | None = None,
    policy: Policy = DEFAULT_POLICY,
    parse_limits: Limits = DEFAULT_LIMITS,
    **analyze_kwargs: Any,
) -> dict:
    """Raw bytes in, risk report out. Runs the triage analysis, then the extra display-name and language checks."""
    report = analyze(data, parse_limits=parse_limits, **analyze_kwargs)
    extras = None
    if report.get("status") in ("ok", "partial"):
        try:
            parsed = parse_email(data, parse_limits)
            extras = extras_from_parsed(parsed, (report.get("indicators") or {}).get("from_registered_domain") or "", policy.brands)
        except (EmailRejected, Exception):  # noqa: BLE001 - extras are optional; their absence is reported as missing
            extras = None
    return score_report(report, extras=extras, enrichment=enrichment, policy=policy)
