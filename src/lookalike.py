"""Look-alike domain and display-name checks (RISK-07). Pure functions, no network, no files.

A look-alike check compares the registered domain of a sender or link with a list of
brand names and with the recipient's own domain. It reports how the name resembles
another (a "kind") and never says that a domain is malicious: a look-alike is one
piece of evidence, and real mail does contain near-matches (see the false positives
in ``docs/risk_scoring.md``).

Kinds, strongest first:

- ``homoglyph_of_brand``: after mapping look-alike characters (Cyrillic and Greek
  letters, digits such as 0 and 1, "rn" for "m", "vv" for "w") the name equals a
  brand name, but the written name is different.
- ``mixed_script``: one label mixes letters from different alphabets (for example
  Latin and Cyrillic). No brand list is needed.
- ``typosquat_of_brand``: one edit (two for long names) away from a brand name.
- ``typosquat_of_recipient_domain``: the same, against the recipient's own domain.
- ``brand_label_other_domain``: the brand name as the whole label on a domain the
  brand does not own, or the brand name inside a longer hyphenated name.

The shipped brand list holds a few dozen well-known brands. It is a plain tuple so
that a policy can replace or extend it. The synthetic test data uses invented
brands; ``SYNTHETIC_BRANDS`` holds them so that tests and the development-split
evaluation can include them, and the documentation says that this makes the check
look better on synthetic mail than it would on real mail.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

KINDS = (
    "homoglyph_of_brand",
    "mixed_script",
    "typosquat_of_brand",
    "typosquat_of_recipient_domain",
    "brand_label_other_domain",
)


@dataclass(frozen=True)
class Brand:
    brand_id: str
    label: str  # the name as it appears in a domain, lower case
    domains: frozenset[str]  # registered domains that really belong to the brand
    display_names: tuple[str, ...] = ()  # lower-case words to look for in a display name


def _b(brand_id: str, label: str, *domains: str, names: tuple[str, ...] = ()) -> Brand:
    return Brand(brand_id, label, frozenset(domains), names or (label,))


DEFAULT_BRANDS: tuple[Brand, ...] = (
    _b("microsoft", "microsoft", "microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com", "office365.com"),
    _b("google", "google", "google.com", "gmail.com", "googlemail.com", "youtube.com", "googleusercontent.com"),
    _b("apple", "apple", "apple.com", "icloud.com"),
    _b("amazon", "amazon", "amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "amazon.de"),
    _b("paypal", "paypal", "paypal.com", "paypal.me"),
    _b("facebook", "facebook", "facebook.com", "facebookmail.com", "fb.com", "meta.com", names=("facebook", "meta")),
    _b("instagram", "instagram", "instagram.com"),
    _b("whatsapp", "whatsapp", "whatsapp.com"),
    _b("netflix", "netflix", "netflix.com"),
    _b("linkedin", "linkedin", "linkedin.com"),
    _b("dropbox", "dropbox", "dropbox.com", "dropboxmail.com"),
    _b("docusign", "docusign", "docusign.com", "docusign.net"),
    _b("adobe", "adobe", "adobe.com"),
    _b("zoom", "zoom", "zoom.us", "zoom.com"),
    _b("slack", "slack", "slack.com"),
    _b("github", "github", "github.com", "githubusercontent.com"),
    _b("dhl", "dhl", "dhl.com", "dhl.de"),
    _b("fedex", "fedex", "fedex.com"),
    _b("ups", "ups", "ups.com"),
    _b("usps", "usps", "usps.com"),
    _b("chase", "chase", "chase.com", "jpmorganchase.com"),
    _b("wellsfargo", "wellsfargo", "wellsfargo.com", names=("wells fargo", "wellsfargo")),
    _b("bankofamerica", "bankofamerica", "bankofamerica.com", "bofa.com", names=("bank of america", "bankofamerica")),
    _b("citibank", "citibank", "citi.com", "citibank.com"),
    _b("hsbc", "hsbc", "hsbc.com", "hsbc.co.uk"),
    _b("sbi", "sbi", "sbi.co.in", "onlinesbi.sbi", names=("state bank of india",)),
    _b("hdfcbank", "hdfcbank", "hdfcbank.com", "hdfcbank.net", names=("hdfc bank", "hdfcbank")),
    _b("icicibank", "icicibank", "icicibank.com", names=("icici bank", "icicibank")),
    _b("irs", "irs", "irs.gov"),
    _b("dtu", "dtu", "dtu.ac.in"),
)

#: Invented brands of the synthetic fixtures. Tests and the development-split evaluation may add them.
SYNTHETIC_BRANDS: tuple[Brand, ...] = (
    _b("pinecrestpayroll", "pinecrestpayroll", "pinecrestpayroll.example", names=("pinecrest payroll",)),
    _b("orchardcloud", "orchardcloud", "orchardcloud.example", names=("orchard cloud",)),
)

# ----- names ------------------------------------------------------------------

_HOMOGLYPHS = {
    # Cyrillic letters that look like Latin ones
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ԛ": "q", "ԝ": "w",
    # Greek
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "χ": "x",
    # other look-alikes
    "ı": "i", "ł": "l", "ø": "o", "đ": "d",
}
_DIGITS = {"0": "o", "3": "e", "5": "s", "4": "a", "7": "t"}


def split_registered(registered_domain: str) -> tuple[str, str]:
    """(label, suffix) of a registered domain such as ``example.co.uk``; the label has no dot."""
    label, _, suffix = registered_domain.strip().lower().rstrip(".").partition(".")
    return label, suffix


def unicode_label(label: str) -> str | None:
    """A label as Unicode text, decoding punycode (``xn--``). None if it cannot be decoded."""
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            return None
    return label


def _script(ch: str) -> str:
    if ch.isdigit() or ch == "-":
        return "COMMON"
    try:
        return unicodedata.name(ch).split()[0]
    except ValueError:
        return "UNKNOWN"


def is_mixed_script(label: str) -> bool:
    text = unicode_label(label)
    if text is None:
        return True  # a label that claims to be punycode and is not valid
    scripts = {_script(c) for c in text if c.isalpha()}
    return len(scripts) > 1


def has_punycode(label: str) -> bool:
    return label.startswith("xn--")


def skeletons(label: str) -> set[str]:
    """Plain Latin look-alike forms of a label (a few variants, because a "1" may stand for "l" or "i")."""
    text = unicode_label(label)
    if text is None:
        return set()
    text = unicodedata.normalize("NFKD", text.lower())
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = "".join(_HOMOGLYPHS.get(c, c) for c in text)
    out = set()
    for one in ("l", "i"):
        variant = text.replace("1", one)
        variant = "".join(_DIGITS.get(c, c) for c in variant)
        variant = variant.replace("rn", "m").replace("vv", "w")
        out.add(re.sub(r"[^a-z]", "", variant))
    return {s for s in out if s}


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Damerau-Levenshtein distance (one swap of neighbours counts as one edit), stopping above ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _allowed_distance(length: int) -> int:
    if length >= 9:
        return 2
    if length >= 5:
        return 1
    return 0  # very short names give too many accidental near-matches


# ----- comparison ---------------------------------------------------------------


@dataclass(frozen=True)
class Match:
    kind: str
    registered_domain: str
    target: str  # a brand id, or the recipient's registered domain
    distance: int = 0


def compare_domain(
    registered_domain: str,
    brands: tuple[Brand, ...] = DEFAULT_BRANDS,
    recipient_domains: tuple[str, ...] = (),
) -> list[Match]:
    """Every way the registered domain resembles a brand or the recipient's domain, strongest first."""
    rd = registered_domain.strip().lower().rstrip(".")
    label, suffix = split_registered(rd)
    if not label or not suffix:
        return []
    found: list[Match] = []
    if is_mixed_script(label):
        found.append(Match("mixed_script", rd, ""))
    own = {d for b in brands for d in b.domains} | set(recipient_domains)
    if rd in own:
        return found  # a known real domain is not a look-alike of anything else
    skel = skeletons(label)
    plain = re.sub(r"[^a-z]", "", label) if label.isascii() else ""
    for brand in brands:
        if rd in brand.domains:
            continue
        bl = brand.label
        if skel & {bl} and label != bl:
            found.append(Match("homoglyph_of_brand", rd, brand.brand_id))
            continue
        if label == bl:
            found.append(Match("brand_label_other_domain", rd, brand.brand_id))
            continue
        # The brand as a whole word inside a longer name ("brand-support") is a different thing from a typo
        # of the brand, so it is decided first; an added word would otherwise look like "two edits".
        if len(bl) >= 5 and bl in label.replace("-", " ").split():
            found.append(Match("brand_label_other_domain", rd, brand.brand_id))
            continue
        allowed = _allowed_distance(len(bl))
        best = min((edit_distance(s, bl, allowed) for s in (skel | {plain}) if s), default=allowed + 1)
        if allowed and best <= allowed:
            found.append(Match("typosquat_of_brand", rd, brand.brand_id, best))
    for recipient in recipient_domains:
        r = recipient.strip().lower().rstrip(".")
        if not r or r == rd:
            continue
        rl, _ = split_registered(r)
        allowed = _allowed_distance(len(rl))
        if not allowed:
            continue
        dist = min((edit_distance(s, rl, allowed) for s in skel | {label}), default=allowed + 1)
        if dist <= allowed:
            found.append(Match("typosquat_of_recipient_domain", rd, r, dist))
    order = {k: i for i, k in enumerate(KINDS)}
    found.sort(key=lambda m: (order[m.kind], m.target))
    return found


# ----- display names ------------------------------------------------------------

_ADDRESS_IN_TEXT = re.compile(r"[a-z0-9._%+-]{1,64}@([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,5})")


def display_name_facts(display_name: str, from_registered_domain: str, brands: tuple[Brand, ...] = DEFAULT_BRANDS) -> dict:
    """Facts about a sender's display name. It is never trusted as identity (SEC-04); these are observations.

    ``shows_other_address``: the name itself contains an address on a different domain than the real sender.
    ``brands``: brand ids whose name appears in the display name while the sender's domain is not theirs.
    """
    text = (display_name or "").lower()
    own = (from_registered_domain or "").lower()
    shows = False
    for match in _ADDRESS_IN_TEXT.finditer(text):
        host = match.group(1)
        if own and host != own and not host.endswith("." + own):
            shows = True
    named = []
    padded = " " + re.sub(r"[^a-z0-9]+", " ", text).strip() + " "
    for brand in brands:
        if own in brand.domains:
            continue
        if any(f" {re.sub(r'[^a-z0-9]+', ' ', n).strip()} " in padded for n in brand.display_names):
            named.append(brand.brand_id)
    return {"shows_other_address": shows, "brands": sorted(set(named))}
