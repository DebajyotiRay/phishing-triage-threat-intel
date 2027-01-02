"""Authentication analysis, offline part (Phase 4, part A).

Reads the SPF, DKIM and DMARC evidence that a saved email carries in its own
headers, and says how far each piece can be trusted. It checks nothing against
the outside world: there is no DNS lookup, no network and no signature check in
this module (requirements SEC-01, SEC-05, SEC-06, SEC-11, AUTH-01 to AUTH-04).

What it does:

- Parses ``Authentication-Results`` (RFC 8601), ``Received-SPF`` (RFC 7208) and
  ``DKIM-Signature`` (RFC 6376) headers with a tolerant, linear-time reader.
- Gives every claim an evidence class (AUTH-02):
  ``trusted_reported``       the claim sits in a header from a receiver the caller named as
                             trusted, in the topmost position, above every ``Received`` header;
  ``unverified_claim``       a well-formed claim of unknown provenance (the default for all);
  ``independently_verified`` never produced by this part: it needs DNS and the original message;
  ``missing_indeterminate``  no claim, or a claim that is not valid syntax.
- Compares the identities a claim names with the identities in the message
  (From, Return-Path, DKIM ``d=``) and reports alignment "as claimed".
- Reports two mechanical findings, ``auth_fail_claimed`` and ``auth_missing``.
  They are observations. One failed mechanism does not make a message malicious
  (AUTH-04), and a missing result is never evidence either way (SEC-06, SEC-11).

The input is a ``ParsedEmail``, never a path, so labels cannot be reached.
Every value from the email is untrusted text and is length-limited here.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .email_parser import ParsedEmail
from .ioc_extractor import split_host

__all__ = [
    "AuthClaim",
    "AuthConfig",
    "AuthReport",
    "DEFAULT_CONFIG",
    "DkimSignature",
    "EVIDENCE_CLASSES",
    "FAIL_RESULTS",
    "analyze_authentication",
]

EVIDENCE_CLASSES = ("trusted_reported", "unverified_claim", "independently_verified", "missing_indeterminate")
_CLASS_RANK = {c: i for i, c in enumerate(EVIDENCE_CLASSES)}

METHODS = ("spf", "dkim", "dmarc")
# Results allowed for each method (RFC 8601 section 2.7 and the IANA registry).
VALID_RESULTS = {
    "spf": frozenset({"none", "neutral", "pass", "policy", "fail", "softfail", "temperror", "permerror"}),
    "dkim": frozenset({"none", "pass", "fail", "policy", "neutral", "temperror", "permerror"}),
    "dmarc": frozenset({"none", "pass", "fail", "policy", "temperror", "permerror"}),
}
# The same set the labelled dataset uses for "a failure was claimed".
FAIL_RESULTS = frozenset({"fail", "softfail", "permerror", "temperror"})

STRONG_DKIM_ALGORITHMS = frozenset({"rsa-sha256", "ed25519-sha256"})
KNOWN_DKIM_ALGORITHMS = STRONG_DKIM_ALGORITHMS | {"rsa-sha1"}


@dataclass(frozen=True)
class AuthConfig:
    """Limits, and the receivers the caller trusts. The trusted set is empty by default."""

    trusted_authserv_ids: frozenset = frozenset()  # lower-case host names of receivers you operate
    max_headers_per_kind: int = 20  # Authentication-Results, Received-SPF and DKIM-Signature, each
    max_claims: int = 100
    max_value_chars: int = 200  # any one stored property value


DEFAULT_CONFIG = AuthConfig()


# ----- result types --------------------------------------------------------


@dataclass(frozen=True)
class AuthClaim:
    method: str  # spf, dkim or dmarc
    result: str  # lower case; "invalid" when the text is not a valid result for the method
    valid: bool
    source: str  # "authentication-results" or "received-spf"
    authserv_id: str  # the receiver named in the header ("" when none)
    evidence_class: str
    identity_domain: str  # the domain the claim is about, when it names one
    properties: tuple  # ((name, value), ...), length-limited
    position: int  # index of the header among all headers (0 = top)


@dataclass(frozen=True)
class DkimSignature:
    domain: str  # d=
    selector: str  # s=
    algorithm: str  # a=
    signed_headers: tuple  # h= lower-case
    covers_from: bool
    body_length_limited: bool  # l= present
    problems: tuple
    aligned_relaxed: object  # True, False, or None when unknown
    aligned_strict: object
    evidence_class: str  # always "unverified_claim" here: presence is not a result
    position: int


@dataclass(frozen=True)
class AuthReport:
    claims: tuple
    signatures: tuple
    summary: dict  # per method: result, evidence_class, claims, conflict
    alignment: dict
    notes: tuple  # observation codes, never verdicts
    findings: tuple  # auth_fail_claimed, auth_missing
    syntax_problems: tuple
    other_methods: tuple  # methods seen but not analysed (arc, iprev, ...)
    trusted_authserv_ids: tuple
    limits_hit: tuple

    def to_dict(self) -> dict:
        return asdict(self)


# ----- small, linear-time text helpers ------------------------------------


def _strip_comments(text: str) -> tuple[str, bool]:
    """Remove RFC 5322 comments (nested, escaped) outside quoted strings. Returns (text, unbalanced)."""
    out: list[str] = []
    depth = 0
    quoted = False
    escape = False
    for ch in text:
        if escape:
            escape = False
            if depth == 0:
                out.append(ch)
            continue
        if ch == "\\" and (quoted or depth):
            escape = True
            continue
        if quoted:
            out.append(ch)
            if ch == '"':
                quoted = False
            continue
        if depth:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    out.append(" ")  # a comment counts as white space
            continue
        if ch == '"':
            quoted = True
            out.append(ch)
        elif ch == "(":
            depth = 1
        else:
            out.append(ch)
    return "".join(out), bool(depth or quoted)


def _split_unquoted(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    quoted = False
    for ch in text:
        if ch == '"':
            quoted = not quoted
            cur.append(ch)
        elif ch == sep and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _tokens(text: str) -> list[str]:
    """Split on white space outside quotes; quote marks are dropped."""
    toks: list[str] = []
    cur: list[str] = []
    quoted = False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        elif ch.isspace() and not quoted:
            if cur:
                toks.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        toks.append("".join(cur))
    return toks


_METHODSPEC = re.compile(r"^([A-Za-z0-9._-]{1,40})(?:/\d{1,3})?=([A-Za-z0-9._-]{1,40})$")
_PROPERTY = re.compile(r"^[a-z0-9-]{1,30}\.[a-z0-9._-]{1,60}$")
_HOSTISH = re.compile(r"^[a-z0-9_]([a-z0-9_.-]{0,250})$")


def _domain_of(value: str) -> str:
    """Domain part of ``user@domain``, ``<user@domain>`` or ``domain``; "" if it is not a host name."""
    text = value.strip().strip("<>").strip()
    text = text.rpartition("@")[2].strip().lower().rstrip(".")
    if "." not in text or not _HOSTISH.match(text):  # a one-label name is not an identity domain
        return ""
    return text if split_host(text).kind == "domain" else ""


def _cap(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:limit]


# ----- header readers ------------------------------------------------------


def _parse_authentication_results(value: str, cfg: AuthConfig, problems: list[str]):
    """Yield (authserv_id, method, result, valid, properties, identity) for one header value."""
    text, unbalanced = _strip_comments(value)
    if unbalanced:
        problems.append("authentication_results_unbalanced_quote_or_comment")
    segments = _split_unquoted(text, ";")
    head = _tokens(segments[0])
    if not head or len(head) > 2 or (len(head) == 2 and not head[1].isdigit()):
        problems.append("authentication_results_bad_authserv_id")
        authserv = ""
    else:
        authserv = head[0].lower()
        if not _HOSTISH.match(authserv):
            problems.append("authentication_results_bad_authserv_id")
            authserv = ""
    rows = []
    for seg in segments[1:]:
        seg = seg.strip()
        if not seg or seg.lower() == "none":
            continue
        toks = _tokens(seg)
        if not toks:  # for example a segment that is only a pair of quotes
            problems.append("authentication_results_bad_result_entry")
            continue
        found = _METHODSPEC.match(toks[0])
        if not found:
            problems.append("authentication_results_bad_result_entry")
            continue
        method, result = found.group(1).lower(), found.group(2).lower()
        props: dict[str, str] = {}
        for tok in toks[1:]:
            key, eq, val = tok.partition("=")
            key = key.lower()
            if eq and _PROPERTY.match(key):
                props.setdefault(key, _cap(val, cfg.max_value_chars))
            elif key != "reason":
                problems.append("authentication_results_bad_property")
        rows.append((authserv, method, result, props))
    return rows


def _identity_for(method: str, props: dict[str, str]) -> str:
    if method == "spf":
        return _domain_of(props.get("smtp.mailfrom", "")) or _domain_of(props.get("smtp.helo", ""))
    if method == "dkim":
        return _domain_of(props.get("header.d", "")) or _domain_of(props.get("header.i", ""))
    if method == "dmarc":
        return _domain_of(props.get("header.from", ""))
    return ""


def _parse_received_spf(value: str, cfg: AuthConfig, problems: list[str]):
    text, unbalanced = _strip_comments(value)
    if unbalanced:
        problems.append("received_spf_unbalanced_quote_or_comment")
    head, _, tail = text.strip().partition(" ")
    result = head.lower().strip(";")
    props: dict[str, str] = {}
    for part in _split_unquoted(tail.replace("\n", " "), ";"):
        for tok in _tokens(part):
            key, eq, val = tok.partition("=")
            if eq and re.fullmatch(r"[A-Za-z0-9-]{1,30}", key):
                props.setdefault(key.lower(), _cap(val, cfg.max_value_chars))
    return result, props


_TAG = re.compile(r"^[A-Za-z]{1,3}$")


def _parse_tag_list(text: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in text.split(";"):
        name, eq, val = part.partition("=")
        name = "".join(name.split())
        if eq and _TAG.match(name):
            tags.setdefault(name.lower(), "".join(val.split()))  # folding white space is not part of a value
    return tags


# ----- analysis ------------------------------------------------------------


def _relaxed_aligned(a: str, b: str) -> object:
    if not a or not b:
        return None
    ra, rb = split_host(a).registered_domain, split_host(b).registered_domain
    return bool(ra and ra == rb)


def _strict_aligned(a: str, b: str) -> object:
    if not a or not b:
        return None
    return a == b


def analyze_authentication(parsed: ParsedEmail, config: AuthConfig = DEFAULT_CONFIG) -> AuthReport:
    """Interpret the authentication evidence in one parsed email. Never raises on email content."""
    problems: list[str] = []
    limits_hit: set[str] = set()
    trusted_ids = frozenset(i.lower() for i in config.trusted_authserv_ids)

    # Positions of the headers we care about, and where the first Received header is.
    first_received = next((i for i, (k, _) in enumerate(parsed.headers) if k.lower() == "received"), None)
    by_kind: dict[str, list[tuple[int, str]]] = {"authentication-results": [], "received-spf": [], "dkim-signature": []}
    for i, (k, v) in enumerate(parsed.headers):
        kind = k.lower()
        if kind in by_kind:
            if len(by_kind[kind]) < config.max_headers_per_kind:
                by_kind[kind].append((i, v))
            else:
                limits_hit.add("max_headers_per_kind")

    # From identity. More than one From domain makes alignment unknown.
    from_domains = {a.domain.lower() for a in parsed.from_addresses if a.valid and a.domain}
    from_domain = next(iter(from_domains)) if len(from_domains) == 1 else ""
    rp_domains = {a.domain.lower() for a in parsed.return_path_addresses if a.valid and a.domain}
    rp_domain = next(iter(rp_domains)) if len(rp_domains) == 1 else ""

    claims: list[AuthClaim] = []
    other_methods: set[str] = set()
    seen_trusted_ids: set[str] = set()

    def provenance(authserv: str, position: int) -> str:
        """Trusted only for a named receiver, in its topmost header, above every Received header."""
        if not authserv or authserv not in trusted_ids or authserv in seen_trusted_ids:
            return "unverified_claim"
        if first_received is not None and position > first_received:
            return "unverified_claim"
        return "trusted_reported"

    for position, value in by_kind["authentication-results"]:
        rows = _parse_authentication_results(value, config, problems)
        cls_for_header = provenance(rows[0][0] if rows else _peek_authserv(value), position)
        authserv_of_header = rows[0][0] if rows else _peek_authserv(value)
        if cls_for_header == "trusted_reported":
            seen_trusted_ids.add(authserv_of_header)
        elif authserv_of_header in trusted_ids:
            if authserv_of_header in seen_trusted_ids:
                problems.append("authentication_results_repeat_from_trusted_id_not_trusted")
            else:
                problems.append("authentication_results_from_trusted_id_below_a_received_header")
        for authserv, method, result, props in rows:
            if method not in METHODS:
                other_methods.add(method)
                continue
            if len(claims) >= config.max_claims:
                limits_hit.add("max_claims")
                break
            valid = result in VALID_RESULTS[method]
            if not valid:
                problems.append(f"{method}_result_not_valid")
            claims.append(
                AuthClaim(
                    method, result if valid else "invalid", valid, "authentication-results", authserv,
                    cls_for_header if valid else "missing_indeterminate",
                    _identity_for(method, props), tuple(props.items()), position,
                )
            )

    for position, value in by_kind["received-spf"]:
        result, props = _parse_received_spf(value, config, problems)
        receiver = props.get("receiver", "").lower()
        valid = result in VALID_RESULTS["spf"]
        if not valid:
            problems.append("spf_result_not_valid")
        cls = provenance(receiver, position) if valid else "missing_indeterminate"
        if cls == "trusted_reported":
            seen_trusted_ids.add(receiver)
        identity = _domain_of(props.get("envelope-from", "")) or _domain_of(props.get("helo", ""))
        if len(claims) >= config.max_claims:
            limits_hit.add("max_claims")
            break
        claims.append(
            AuthClaim("spf", result if valid else "invalid", valid, "received-spf", receiver, cls, identity,
                      tuple(props.items()), position)
        )

    signatures: list[DkimSignature] = []
    for position, value in by_kind["dkim-signature"]:
        tags = _parse_tag_list(value)
        domain = _domain_of(tags.get("d", ""))
        algorithm = tags.get("a", "").lower()
        signed = tuple(h.strip().lower() for h in tags.get("h", "").split(":") if h.strip())[:50]
        issues: list[str] = []
        if tags.get("v") != "1":
            issues.append("version_not_1")
        for required in ("a", "b", "bh", "d", "h", "s"):
            if not tags.get(required):
                issues.append(f"missing_tag_{required}")
        if tags.get("d") and not domain:
            issues.append("domain_not_a_host_name")
        if algorithm and algorithm not in KNOWN_DKIM_ALGORITHMS:
            issues.append("unknown_algorithm")
        elif algorithm == "rsa-sha1":
            issues.append("weak_algorithm_rsa_sha1")
        if signed and "from" not in signed:
            issues.append("from_header_not_signed")
        ident = _domain_of(tags.get("i", ""))
        if tags.get("i") and domain and ident and not (ident == domain or ident.endswith("." + domain)):
            issues.append("agent_identity_not_under_signing_domain")
        if tags.get("t", "").isdigit() and tags.get("x", "").isdigit() and int(tags["x"]) <= int(tags["t"]):
            issues.append("expires_before_signing_time")
        signatures.append(
            DkimSignature(
                domain, _cap(tags.get("s", ""), config.max_value_chars), _cap(algorithm, 40), signed,
                "from" in signed, "l" in tags, tuple(issues),
                _relaxed_aligned(domain, from_domain), _strict_aligned(domain, from_domain),
                "unverified_claim", position,
            )
        )

    # Summary per method: best evidence class first, then the topmost claim.
    summary: dict[str, dict] = {}
    for method in METHODS:
        mine = [c for c in claims if c.method == method]
        valid = [c for c in mine if c.valid]
        if not valid:
            summary[method] = {
                "result": "absent" if not mine else "invalid",
                "evidence_class": "missing_indeterminate", "claims": len(mine), "conflict": False,
            }
            continue
        best = min(valid, key=lambda c: (_CLASS_RANK[c.evidence_class], c.position))
        same_class = [c for c in valid if c.evidence_class == best.evidence_class]
        summary[method] = {
            "result": best.result, "evidence_class": best.evidence_class, "claims": len(mine),
            "conflict": len({c.result for c in same_class}) > 1,
        }

    # Alignment as claimed. Nothing here is verified.
    alignment: dict = {"from_domain": from_domain, "spf": [], "dkim": [], "dmarc": []}
    for c in claims:
        if c.method == "spf":
            alignment["spf"].append({"claim_result": c.result, "domain": c.identity_domain,
                                     "relaxed": _relaxed_aligned(c.identity_domain, from_domain),
                                     "strict": _strict_aligned(c.identity_domain, from_domain)})
        elif c.method == "dkim":
            alignment["dkim"].append({"claim_result": c.result, "domain": c.identity_domain,
                                      "relaxed": _relaxed_aligned(c.identity_domain, from_domain),
                                      "strict": _strict_aligned(c.identity_domain, from_domain)})
        elif c.method == "dmarc":
            alignment["dmarc"].append({"claim_result": c.result, "header_from": c.identity_domain,
                                       "matches_from": (None if not (c.identity_domain and from_domain)
                                                        else c.identity_domain == from_domain)})
    passes = [e for k in ("spf", "dkim") for e in alignment[k] if e["claim_result"] == "pass" and e["relaxed"] is not None]
    alignment["claimed_aligned_pass"] = (
        "indeterminate" if not passes else "yes" if any(e["relaxed"] for e in passes) else "no"
    )

    # Observations (never verdicts).
    notes: list[str] = []
    any_claim = any(c.valid for c in claims)
    if not by_kind["authentication-results"]:
        notes.append("authentication_results_header_absent")
    if len(by_kind["authentication-results"]) > 1:
        notes.append("multiple_authentication_results_headers")
    if any_claim and not any(c.evidence_class == "trusted_reported" for c in claims):
        notes.append("no_claim_has_trusted_provenance")
    if signatures:
        notes.append("dkim_signature_present_not_verified")
    sig_domains = {s.domain for s in signatures if s.domain}
    for c in claims:
        if c.method == "dkim" and c.result == "pass" and c.identity_domain and c.identity_domain not in sig_domains:
            notes.append("dkim_pass_claimed_without_a_signature_header_for_that_domain")
            break
    if any(c.method == "spf" and c.identity_domain and rp_domain and c.identity_domain != rp_domain
           and c.source == "authentication-results" for c in claims):
        notes.append("spf_claim_domain_differs_from_return_path")
    if any(e["matches_from"] is False for e in alignment["dmarc"]):
        notes.append("dmarc_claim_names_a_different_from_domain")
    if len(from_domains) > 1:
        notes.append("more_than_one_from_domain_alignment_unknown")
    if any(s.problems for s in signatures):
        notes.append("dkim_signature_has_syntax_or_policy_problems")
    if any(s.body_length_limited for s in signatures):
        notes.append("dkim_body_length_limit_in_use")

    findings: list[str] = []
    if any(c.valid and c.result in FAIL_RESULTS for c in claims):
        findings.append("auth_fail_claimed")
    if not any(c.valid for c in claims):
        findings.append("auth_missing")

    return AuthReport(
        claims=tuple(claims), signatures=tuple(signatures), summary=summary, alignment=alignment,
        notes=tuple(dict.fromkeys(notes)), findings=tuple(findings),
        syntax_problems=tuple(sorted(set(problems))), other_methods=tuple(sorted(other_methods)),
        trusted_authserv_ids=tuple(sorted(trusted_ids)), limits_hit=tuple(sorted(limits_hit)),
    )


def _peek_authserv(value: str) -> str:
    """The authserv-id of a header that carried no readable results."""
    text, _ = _strip_comments(value)
    head = _tokens(_split_unquoted(text, ";")[0])
    return head[0].lower() if head and _HOSTISH.match(head[0].lower()) else ""
