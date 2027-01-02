"""Indicator extraction (Phase 3, part B).

Takes a ``ParsedEmail`` (from ``src.email_parser``) and returns an immutable
``IocReport``: URLs, hostnames, IP addresses, email addresses, attachment
facts and a few mechanical observations ("findings").

Rules this module follows (requirements IOC-01 to IOC-04, SEC-01, SEC-03,
SEC-10, SEC-11, SEC-12, DATA-04):

- Nothing is opened, fetched or resolved. URLs are text. There is no DNS lookup
  and no network call; the public-suffix data is the snapshot shipped inside the
  ``tldextract`` package, and its update and cache features are switched off.
- The input is a parsed email, never a path, so labels cannot be reached.
- HTML is read with the standard tolerant parser, which only tokenises text. No
  script runs and nothing is rendered.
- Every indicator keeps the place it was found (``sources``) and appears once
  (IOC-03). The canonical value is kept; ``defanged`` is for display only.
- A missing header or value is never a finding (SEC-11). Findings here are
  observations, not verdicts; Phase 6 decides what they are worth.
"""

from __future__ import annotations

import html
import ipaddress
import re
import time
from dataclasses import asdict, dataclass
from html.parser import HTMLParser

import tldextract

from .email_parser import Address, ParsedEmail, _escape

__all__ = [
    "AttachmentIoc",
    "BULK_MAIL_DOMAINS",
    "DEFAULT_LIMITS",
    "EmailIoc",
    "HostInfo",
    "IocLimits",
    "IocReport",
    "IpIoc",
    "LinkPair",
    "RISKY_EXTENSIONS",
    "UrlIoc",
    "defang_email",
    "defang_host",
    "defang_url",
    "extract_iocs",
    "split_host",
]


# ----- limits --------------------------------------------------------------


@dataclass(frozen=True)
class IocLimits:
    """Resource limits for extraction. Defaults are recorded in docs/indicators.md."""

    max_urls: int = 1000
    max_url_chars: int = 4096
    max_links: int = 1000
    max_ips: int = 200
    max_emails: int = 400
    max_anchor_text_chars: int = 2000
    max_seconds: float = 5.0


DEFAULT_LIMITS = IocLimits()


# ----- fixed lists (documented, small, not exhaustive) ----------------------

# Extensions that run code or carry macros. A design choice, not a vendor list.
RISKY_EXTENSIONS = frozenset(
    {
        ".exe", ".scr", ".js", ".vbs", ".vbe", ".bat", ".cmd", ".com", ".pif", ".msi",
        ".jar", ".ps1", ".hta", ".wsf", ".lnk", ".iso", ".img", ".dll", ".reg",
        ".docm", ".xlsm", ".pptm",
    }
)
# Extensions people expect to be harmless documents or pictures, used to spot
# a name such as invoice.pdf.exe.
_DOCUMENT_EXTENSIONS = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".csv", ".zip"}
)
# Services that send mail for other people, so a Return-Path on their domain is
# normal. Small and illustrative; written from general knowledge and NOT
# checked against the providers' documentation.
BULK_MAIL_DOMAINS = frozenset(
    {
        "sendgrid.net", "amazonses.com", "mailgun.org", "mandrillapp.com", "mcsv.net",
        "rsgsv.net", "sparkpostmail.com", "postmarkapp.com", "mailchimp.com",
    }
)
# Names reserved for documentation and testing (RFC 2606, RFC 6761).
_RESERVED_SUFFIXES = frozenset({"example", "test", "invalid", "localhost"})
_RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org"})

# tldextract is used offline: no update URLs, no disk cache. Private suffixes
# (github.io and similar) count as suffixes, so two users of one host are not
# treated as one registered domain.
_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), include_psl_private_domains=True)


# ----- result types --------------------------------------------------------


@dataclass(frozen=True)
class HostInfo:
    host: str  # ASCII, lower case, no port, brackets or trailing dot
    kind: str  # "domain", "ipv4", "ipv6" or "invalid"
    subdomain: str
    registered_domain: str  # "" for IP addresses and invalid hosts
    suffix: str
    suffix_known: bool  # the suffix is in the public-suffix snapshot
    reserved: bool  # a name reserved for documentation or testing
    punycode: bool  # some label starts with xn--


@dataclass(frozen=True)
class UrlIoc:
    url: str  # as found, cleaned; the canonical value
    defanged: str  # for display only
    scheme: str
    host: HostInfo
    port: int | None
    has_userinfo: bool  # user@host form; the real host is after the @
    has_query: bool
    sources: tuple[str, ...]


@dataclass(frozen=True)
class LinkPair:
    """An anchor whose visible text looks like a URL or host name."""

    href: str
    text: str
    href_host: str
    text_host: str
    mismatch: bool


@dataclass(frozen=True)
class IpIoc:
    ip: str
    version: int
    is_global: bool  # False for private, documentation, loopback and similar ranges
    hop: int  # index of the Received header it was found in (0 = top)


@dataclass(frozen=True)
class EmailIoc:
    address: str  # lower case
    domain: str
    registered_domain: str
    sources: tuple[str, ...]


@dataclass(frozen=True)
class AttachmentIoc:
    filename: str
    sha256: str
    size: int
    content_type: str
    extension: str  # last extension, lower case, with the dot
    double_extension: bool  # a document-like extension followed by a risky one
    risky_extension: bool
    hidden_characters: bool  # the parser escaped control or right-to-left characters


@dataclass(frozen=True)
class IocReport:
    urls: tuple[UrlIoc, ...]
    link_pairs: tuple[LinkPair, ...]
    hostnames: tuple[str, ...]  # unique URL hosts, first seen first
    ips: tuple[IpIoc, ...]  # from Received headers
    email_addresses: tuple[EmailIoc, ...]
    attachments: tuple[AttachmentIoc, ...]
    unusual_schemes: tuple[str, ...]
    from_registered_domain: str
    return_path_registered_domain: str
    return_path_is_bulk_service: bool
    findings: tuple[str, ...]
    limits_hit: tuple[str, ...]

    def to_dict(self) -> dict:
        return asdict(self)


# ----- host handling -------------------------------------------------------

_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def split_host(raw: str) -> HostInfo:
    """Split a host name or address. Never raises, never does a lookup."""
    host = (raw or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        return HostInfo("", "invalid", "", "", "", False, False, False)
    try:
        address = ipaddress.ip_address(host)
        return HostInfo(host, "ipv4" if address.version == 4 else "ipv6", "", "", "", False, False, False)
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return HostInfo(host, "invalid", "", "", "", False, False, False)
    pieces = host.split(".")
    if len(host) > 253 or not all(_LABEL.match(label) for label in pieces):
        return HostInfo(host, "invalid", "", "", "", False, False, False)
    punycode = any(label.startswith("xn--") for label in pieces)
    parts = _EXTRACT(host)
    if parts.suffix:
        registered = parts.domain + "." + parts.suffix
        sub, suffix, known = parts.subdomain, parts.suffix, True
    elif len(pieces) == 1:
        registered, sub, suffix, known = host, "", "", False
    else:
        # Unknown suffix (for example .example): treat the last label as the suffix.
        registered, sub, suffix, known = ".".join(pieces[-2:]), ".".join(pieces[:-2]), pieces[-1], False
    reserved = pieces[-1] in _RESERVED_SUFFIXES or registered in _RESERVED_DOMAINS
    return HostInfo(host, "domain", sub, registered, suffix, known, reserved, punycode)


# ----- defanging (SEC-10; display only) -------------------------------------

_SCHEME_AUTHORITY = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)$", re.S)


def defang_host(host: str) -> str:
    return host.replace(".", "[.]")


def defang_email(address: str) -> str:
    return address.replace("@", "[@]").replace(".", "[.]")


def defang_url(url: str) -> str:
    """Make a URL unclickable: hxxp scheme, bracketed dots and @ in the host part."""
    found = _SCHEME_AUTHORITY.match(url)
    if not found:
        head, sep, tail = url.partition("/")
        return defang_host(head) + sep + tail if sep else defang_host(url)
    scheme, authority, rest = found.groups()
    scheme = re.sub(r"(?i)^http", "hxxp", scheme) if scheme.lower().startswith("http") else scheme
    authority = authority.replace("@", "[@]").replace(".", "[.]")
    return f"{scheme}://{authority}{rest}"


# ----- URL finding -----------------------------------------------------------

_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\x00-\x1f\x7f\"'<>]+|\bwww\.[^\s\x00-\x1f\x7f\"'<>]+")
_TRAILING = ".,;:!?'\"]}>"
_HOSTLIKE_TEXT = re.compile(r"(?i)^(?:(?:https?|ftp)://|www\.)\S+$|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/:?#]\S*)?$")
_BROWSER_STRIPPED = re.compile(r"[\t\r\n]")
_BENIGN_SCHEMES = frozenset({"cid", "tel", "sms", "mailto"})
_URL_ATTRS = {
    ("a", "href"), ("area", "href"), ("base", "href"), ("link", "href"),
    ("img", "src"), ("iframe", "src"), ("script", "src"), ("embed", "src"),
    ("source", "src"), ("video", "src"), ("audio", "src"), ("form", "action"),
    ("object", "data"),
}


def _strip_trailing(url: str) -> str:
    while url:
        if url[-1] in _TRAILING:
            url = url[:-1]
        elif url[-1] == ")" and url.count(")") > url.count("("):
            url = url[:-1]
        else:
            break
    return url


def _host_of(url: str) -> tuple[str, str, int | None, bool]:
    """(scheme, host, port, has_userinfo) read by hand so odd input cannot raise."""
    found = _SCHEME_AUTHORITY.match(url)
    if found:
        scheme, authority = found.group(1).lower(), found.group(2)
    else:
        scheme, authority = "", re.split(r"[/?#]", url, maxsplit=1)[0]
    has_userinfo = "@" in authority
    authority = authority.rpartition("@")[2]
    port: int | None = None
    if authority.startswith("["):
        end = authority.find("]")
        host = authority[1:end] if end != -1 else authority[1:]
        tail = authority[end + 1:] if end != -1 else ""
    else:
        host, _, tail = authority.partition(":")
        tail = (":" + tail) if tail or authority.endswith(":") else ""
    if tail.startswith(":") and tail[1:].isdigit() and int(tail[1:]) <= 65535:
        port = int(tail[1:])
    return scheme, host, port, has_userinfo


class _Collector(HTMLParser):
    """Collects URL attributes and anchor text. Only tokenises; runs nothing."""

    def __init__(self, deadline: float, limits: IocLimits) -> None:
        super().__init__(convert_charrefs=True)
        self.deadline = deadline
        self.limits = limits
        self.events: list[tuple[str, str]] = []  # (source, value) in document order
        self.anchors: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []
        self.timed_out = False

    def _tick(self) -> None:
        if time.monotonic() > self.deadline:
            self.timed_out = True
            raise _Stop

    def handle_starttag(self, tag: str, attrs) -> None:
        self._tick()
        for name, value in attrs:
            if value and (tag, name) in _URL_ATTRS:
                self.events.append((f"html:{tag}:{name}", value.strip()))
        if tag == "a":
            self._finish_anchor()
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._finish_anchor()

    def handle_comment(self, data: str) -> None:
        self._text_urls(data)

    def _text_urls(self, text: str) -> None:
        self._tick()
        for match in _URL_RE.finditer(text):
            self.events.append(("html:text", _strip_trailing(match.group(0))))

    def handle_data(self, data: str) -> None:
        self._text_urls(data)
        if self._href is not None and sum(map(len, self._text)) < self.limits.max_anchor_text_chars:
            self._text.append(data)

    def _finish_anchor(self) -> None:
        if self._href is not None:
            self.anchors.append((self._href.strip(), " ".join("".join(self._text).split())))
        self._href, self._text = None, []


class _Stop(Exception):
    pass


# ----- attachments -----------------------------------------------------------

def _extensions(filename: str) -> list[str]:
    name = filename.rstrip(" .").rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    parts = name.split(".")
    return ["." + p for p in parts[1:] if p] if len(parts) > 1 else []


def _attachment(att) -> AttachmentIoc:
    exts = _extensions(att.filename)
    last = exts[-1] if exts else ""
    risky = last in RISKY_EXTENSIONS
    double = risky and len(exts) >= 2 and exts[-2] in _DOCUMENT_EXTENSIONS
    return AttachmentIoc(
        filename=att.filename,
        sha256=att.sha256,
        size=att.size,
        content_type=att.content_type,
        extension=last,
        double_extension=double,
        risky_extension=risky,
        hidden_characters=bool(_ESCAPED.search(att.filename)),
    )


# ----- main entry point --------------------------------------------------------

_ESCAPED = re.compile(r"\\u[0-9a-f]{4}")
_BRACKET_IP = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]{2,45})\]")


def _addresses_from(parsed: ParsedEmail) -> list[tuple[str, Address]]:
    order = (
        ("Return-Path", parsed.return_path_addresses),
        ("From", parsed.from_addresses),
        ("To", parsed.to_addresses),
        ("Reply-To", parsed.reply_to_addresses),
        ("Cc", parsed.cc_addresses),
    )
    return [(name, a) for name, group in order for a in group if a.valid]


def extract_iocs(parsed: ParsedEmail, limits: IocLimits = DEFAULT_LIMITS) -> IocReport:
    """Extract indicators from a parsed email. See the module docstring."""
    hits: set[str] = set()
    deadline = time.monotonic() + limits.max_seconds

    # --- candidate URLs: (raw url, source) in the order found
    found: list[tuple[str, str]] = []
    anchors: list[tuple[str, str]] = []
    mailtos: list[tuple[str, str]] = []
    unusual: set[str] = set()

    def add_text_urls(text: str, source: str, unescape: bool) -> None:
        for match in _URL_RE.finditer(text):
            raw = match.group(0)
            found.append((_strip_trailing(html.unescape(raw) if unescape else raw), source))

    add_text_urls(parsed.text_plain, "text/plain", False)
    if parsed.text_html:
        collector = _Collector(deadline, limits)
        try:
            collector.feed(parsed.text_html)
            collector.close()
        except _Stop:
            hits.add("max_seconds")
        except Exception:  # noqa: BLE001 - tolerant parser; never let bad HTML stop the run
            hits.add("html_parse_error")
            add_text_urls(parsed.text_html, "html:raw", True)  # safety net: read the source as plain text
        collector._finish_anchor()
        anchors = collector.anchors
        for source, value in collector.events:
            if source == "html:text":
                found.append((value, source))
                continue
            value = _BROWSER_STRIPPED.sub("", value)  # browsers drop tabs and line breaks inside URLs
            lowered = value.lower()
            if lowered.startswith("mailto:"):
                mailtos.append((value[7:].split("?", 1)[0], "html:mailto"))
            elif lowered.startswith(("http://", "https://", "ftp://", "www.")):
                found.append((value, source))
            else:
                scheme = re.match(r"^([a-z][a-z0-9+.-]*):", lowered)
                if scheme and scheme.group(1) not in _BENIGN_SCHEMES:
                    unusual.add(scheme.group(1))

    urls: dict[str, dict] = {}
    for raw, source in found:
        if not raw:
            continue
        if len(raw) > limits.max_url_chars:
            hits.add("max_url_chars")
            raw = raw[: limits.max_url_chars]
        raw, _ = _escape(raw)
        entry = urls.get(raw)
        if entry is None:
            if len(urls) >= limits.max_urls:
                hits.add("max_urls")
                continue
            urls[raw] = {"sources": {source}}
        else:
            entry["sources"].add(source)

    url_iocs: list[UrlIoc] = []
    for raw, entry in urls.items():
        scheme, host, port, userinfo = _host_of(raw)
        url_iocs.append(
            UrlIoc(
                url=raw,
                defanged=defang_url(raw),
                scheme=scheme,
                host=split_host(host),
                port=port,
                has_userinfo=userinfo,
                has_query="?" in raw,
                sources=tuple(sorted(entry["sources"])),
            )
        )
    hostnames: list[str] = []
    for u in url_iocs:
        if u.host.host and u.host.host not in hostnames:
            hostnames.append(u.host.host)

    # --- anchors whose visible text is a URL or host name
    pairs: list[LinkPair] = []
    for href, text in anchors:
        if len(pairs) >= limits.max_links:
            hits.add("max_links")
            break
        if not href or not text or not _HOSTLIKE_TEXT.match(text):
            continue
        href_host = split_host(_host_of(_strip_trailing(href))[1]).host
        text_host = split_host(_host_of(_strip_trailing(text))[1]).host
        if not href_host or not text_host:
            continue
        pairs.append(LinkPair(_escape(href)[0], _escape(text)[0], href_host, text_host, href_host != text_host))

    # --- IP addresses from Received headers
    ips: list[IpIoc] = []
    seen_ips: set[str] = set()
    for hop, line in enumerate(parsed.received):
        for match in _BRACKET_IP.finditer(line):
            try:
                ip = ipaddress.ip_address(match.group(1))
            except ValueError:
                continue
            text = str(ip)
            if text in seen_ips:
                continue
            if len(ips) >= limits.max_ips:
                hits.add("max_ips")
                break
            seen_ips.add(text)
            ips.append(IpIoc(text, ip.version, ip.is_global, hop))

    # --- email addresses
    emails: dict[str, set[str]] = {}
    for name, addr in _addresses_from(parsed):
        emails.setdefault(addr.addr_spec.lower(), set()).add(name)
    for spec, source in mailtos:
        spec = html.unescape(spec).strip().lower()
        if "@" in spec and " " not in spec:
            emails.setdefault(spec, set()).add(source)
    email_iocs: list[EmailIoc] = []
    for spec, sources in emails.items():
        if len(email_iocs) >= limits.max_emails:
            hits.add("max_emails")
            break
        domain = split_host(spec.rpartition("@")[2])
        email_iocs.append(EmailIoc(spec, domain.host, domain.registered_domain, tuple(sorted(sources))))

    attachments = tuple(_attachment(a) for a in parsed.attachments)

    # --- mechanical observations (missing data never produces a finding)
    from_domains = {a.domain for a in parsed.from_addresses if a.valid}
    rp_domains = {a.domain for a in parsed.return_path_addresses if a.valid}
    reply_domains = {a.domain for a in parsed.reply_to_addresses if a.valid}
    findings: list[str] = []
    if from_domains and rp_domains and not (from_domains & rp_domains):
        findings.append("sender_returnpath_mismatch")
    if from_domains and reply_domains and not (reply_domains <= from_domains):
        findings.append("reply_to_differs_from_from")
    if any(a.risky_extension or a.hidden_characters for a in attachments):
        findings.append("risky_attachment_name")
    if any(p.mismatch for p in pairs):
        findings.append("display_href_mismatch")
    if any(u.has_query for u in url_iocs):
        findings.append("url_query_string")

    def registered(domains: set[str]) -> str:
        return split_host(sorted(domains)[0]).registered_domain if domains else ""

    rp_registered = registered(rp_domains)
    return IocReport(
        urls=tuple(url_iocs),
        link_pairs=tuple(pairs),
        hostnames=tuple(hostnames),
        ips=tuple(ips),
        email_addresses=tuple(email_iocs),
        attachments=attachments,
        unusual_schemes=tuple(sorted(unusual)),
        from_registered_domain=registered(from_domains),
        return_path_registered_domain=rp_registered,
        return_path_is_bulk_service=rp_registered in BULK_MAIL_DOMAINS,
        findings=tuple(sorted(findings)),
        limits_hit=tuple(sorted(hits)),
    )
