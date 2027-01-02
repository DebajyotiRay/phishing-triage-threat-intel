"""Safe email parser (Phase 3, part A).

Takes the raw bytes of one email and returns an immutable ``ParsedEmail``.

Safety properties (requirements SEC-01 to SEC-03, SEC-10, SEC-12, SEC-14, DATA-04):

- The only input is bytes. There is no path argument, so this module cannot be
  pointed at a label file, and it never opens a file, a socket or a program.
- Nothing in the email is followed, rendered or executed. HTML is kept as
  inert text. Attachments are decoded in memory, hashed and dropped.
- Every string that came from the email is untrusted. Control characters and
  bidirectional or zero-width characters in header values and file names are
  escaped as ``\\uXXXX`` text so they cannot hide a file extension or break a
  log line. Body text is kept as found, and must be escaped when displayed.
- Hard limits (see ``Limits`` and ``docs/parsing.md``) stop size, nesting, part
  count, header count and time from growing without bound. A limit that is hit
  is recorded in ``limits_hit``; the analysis then covers only what was read.
- Bad input never raises out of ``parse_email`` except ``EmailRejected``, which
  carries a fixed reason code and never any text from the email.

The parser reports facts. It does not decide whether anything is malicious.
"""

from __future__ import annotations

import hashlib
import re
import time
import unicodedata
from dataclasses import asdict, dataclass
from email.errors import HeaderParseError
from email.header import decode_header
from email.parser import BytesParser
from email.policy import compat32
from email.utils import getaddresses, parsedate_to_datetime

__all__ = [
    "Address",
    "Attachment",
    "DEFAULT_LIMITS",
    "EmailRejected",
    "Limits",
    "ParsedEmail",
    "parse_email",
]


# ----- limits and errors ---------------------------------------------------


@dataclass(frozen=True)
class Limits:
    """Resource limits (SEC-14). Defaults are recorded in docs/parsing.md."""

    max_bytes: int = 5 * 1024 * 1024
    max_headers: int = 500
    max_header_chars: int = 16384
    max_addresses: int = 200
    max_received: int = 100
    max_depth: int = 10
    max_parts: int = 200
    max_attachments: int = 100
    max_text_chars: int = 1_000_000
    max_seconds: float = 5.0


DEFAULT_LIMITS = Limits()


class EmailRejected(ValueError):
    """The input was refused. ``reason`` is a fixed code, never email text."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


REJECT_REASONS = ("not_bytes", "empty", "too_large", "nesting_too_deep", "parse_error")


# ----- result types --------------------------------------------------------


@dataclass(frozen=True)
class Address:
    display_name: str  # untrusted; never evidence of identity (SEC-04)
    addr_spec: str  # the address as written, cleaned
    local: str
    domain: str  # lower case, ASCII (punycode) where it could be converted
    valid: bool  # False if it does not look like local@domain


@dataclass(frozen=True)
class Attachment:
    filename: str  # cleaned for display; never used as a file path
    content_type: str
    disposition: str  # "attachment", "inline" or ""
    size: int  # decoded bytes
    sha256: str  # of the decoded bytes


@dataclass(frozen=True)
class ParsedEmail:
    sha256: str  # of the raw input
    size: int
    headers: tuple[tuple[str, str], ...]  # (name, cleaned value), in order
    subject: str
    from_addresses: tuple[Address, ...]
    to_addresses: tuple[Address, ...]
    cc_addresses: tuple[Address, ...]
    reply_to_addresses: tuple[Address, ...]
    return_path_addresses: tuple[Address, ...]
    message_id: str
    date_raw: str
    date_iso: str | None
    received: tuple[str, ...]  # raw hop text, cleaned, in header order
    authentication_results: tuple[str, ...]  # claims, not proof (SEC-05)
    text_plain: str
    text_html: str  # inert text, never rendered
    attachments: tuple[Attachment, ...]
    content_types: tuple[str, ...]
    part_count: int
    max_depth_seen: int
    defects: tuple[str, ...]
    limits_hit: tuple[str, ...]

    def header_values(self, name: str) -> tuple[str, ...]:
        """All values of a header, matched without regard to case."""
        wanted = name.lower()
        return tuple(v for k, v in self.headers if k.lower() == wanted)

    def to_dict(self) -> dict:
        """Plain dict for JSON export."""
        return asdict(self)


# ----- cleaning helpers ----------------------------------------------------

# Bidirectional controls and invisible characters that can disguise text.
# Zero-width joiner and non-joiner are not listed: real scripts use them.
_HIDING = frozenset(
    "\u061c\u200b\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff"
)
_UNFOLD = re.compile(r"\r?\n[ \t]+")
_DISPOSITION_NAME = re.compile(r'(?:^|;)\s*filename\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))', re.I)
_TYPE_NAME = re.compile(r'(?:^|;)\s*name\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))', re.I)
_TYPE_OK = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$")
_LOCAL_OK = re.compile(r"^[^\s@<>()\[\],;:\\\"]+$")
_DOMAIN_OK = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")


def _escape(text: str) -> tuple[str, bool]:
    """Escape control and hiding characters as text. Returns (text, changed)."""
    out: list[str] = []
    changed = False
    for ch in text:
        if ch in _HIDING or (unicodedata.category(ch) == "Cc" and ch != "\t"):
            out.append("\\u%04x" % ord(ch))
            changed = True
        else:
            out.append(ch)
    return "".join(out), changed


def _raw_to_text(raw: str) -> str:
    """Turn a header value read with surrogate escapes into text."""
    try:
        return raw.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeError:
        return raw.encode("ascii", "replace").decode("ascii")


def _decode_words(text: str, defects: set[str]) -> str:
    """Decode RFC 2047 encoded words. Never raises."""
    if "=?" not in text:
        return text
    try:
        pieces = decode_header(text)
    except (HeaderParseError, ValueError, UnicodeError, LookupError):
        defects.add("header_decode_error")
        return text
    out: list[str] = []
    for chunk, charset in pieces:
        if isinstance(chunk, bytes):
            try:
                out.append(chunk.decode(charset or "utf-8", "replace"))
            except LookupError:
                defects.add("unknown_charset")
                out.append(chunk.decode("utf-8", "replace"))
        else:
            out.append(chunk)
    return "".join(out)


class _Ctx:
    """Mutable working state; never leaves this module."""

    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self.defects: set[str] = set()
        self.hits: set[str] = set()

    def clean(self, raw: str, *, decode: bool = True) -> str:
        text = _UNFOLD.sub(" ", _raw_to_text(raw)).strip()
        if decode:
            text = _decode_words(text, self.defects)
        if len(text) > self.limits.max_header_chars:
            self.hits.add("max_header_chars")
            text = text[: self.limits.max_header_chars]
        text, changed = _escape(text)
        if changed:
            self.defects.add("control_chars_escaped")
        return text


def _getaddresses(values: list[str]) -> list[tuple[str, str]]:
    try:
        return getaddresses(values, strict=True)
    except TypeError:  # Python without the strict option
        return getaddresses(values)


def _addresses(ctx: _Ctx, raw_values: list[str]) -> tuple[Address, ...]:
    if not raw_values:
        return ()
    unfolded = [_UNFOLD.sub(" ", _raw_to_text(v)) for v in raw_values]
    found: list[Address] = []
    for name, spec in _getaddresses(unfolded):
        if not spec and not name:
            ctx.defects.add("unparseable_address_header")
            continue
        if not spec:
            continue  # a group name or an empty path such as <>
        if len(found) >= ctx.limits.max_addresses:
            ctx.hits.add("max_addresses")
            break
        display = ctx.clean(name)
        spec_clean, _ = _escape(spec.strip())
        local, _, domain = spec_clean.rpartition("@")
        domain = domain.strip().rstrip(".").lower()
        try:
            domain_ascii = domain.encode("idna").decode("ascii")
        except UnicodeError:
            domain_ascii = domain
        valid = bool(
            local and _LOCAL_OK.match(local) and _DOMAIN_OK.match(domain_ascii) and "@" in spec_clean
        )
        if not valid:
            ctx.defects.add("invalid_address")
        found.append(Address(display, spec_clean, local, domain_ascii, valid))
    return tuple(found)


# ----- parsing -------------------------------------------------------------


def _safe_type(part) -> str:
    try:
        ctype = part.get_content_type()
    except Exception:  # noqa: BLE001 - a broken header must not stop the parse
        return "invalid/type"
    return ctype if _TYPE_OK.match(ctype) and len(ctype) <= 100 else "invalid/type"


def _decode_text(payload: bytes, charset: str | None, ctx: _Ctx) -> str:
    try:
        return payload.decode(charset or "utf-8", "replace")
    except LookupError:
        ctx.defects.add("unknown_charset")
        return payload.decode("utf-8", "replace")


def _filename(part, ctx: _Ctx) -> str | None:
    """File name from Content-Disposition or Content-Type, never raising.

    The standard library replaces raw non-ASCII bytes in a header with U+FFFD
    before it reads the parameters. That would hide a raw right-to-left
    override in a file name, so when a replacement appears the value is read
    again from the raw header text.
    """
    try:
        name = part.get_filename()
    except Exception:  # noqa: BLE001
        ctx.defects.add("header_decode_error")
        name = None
    if name is None or "\ufffd" not in name:
        return name
    for header, pattern in (("content-disposition", _DISPOSITION_NAME), ("content-type", _TYPE_NAME)):
        for key, raw in part.raw_items():
            if key.lower() != header:
                continue
            found = pattern.search(_UNFOLD.sub(" ", _raw_to_text(raw)))
            if found:
                value = found.group(1) if found.group(1) is not None else (found.group(2) or "").strip()
                return re.sub(r"\\(.)", r"\1", value)
    return name


def _nested_bytes(part) -> bytes | None:
    try:
        inner = part.get_payload()
        return inner[0].as_bytes() if inner else b""
    except Exception:  # noqa: BLE001
        return None


def _walk(root, ctx: _Ctx, deadline: float):
    limits = ctx.limits
    plain: list[str] = []
    html: list[str] = []
    attachments: list[Attachment] = []
    types: list[str] = []
    parts = 0
    deepest = 0
    text_budget = limits.max_text_chars
    stack = [(root, 1)]
    while stack:
        if time.monotonic() > deadline:
            ctx.hits.add("max_seconds")
            break
        part, depth = stack.pop()
        parts += 1
        if parts > limits.max_parts:
            ctx.hits.add("max_parts")
            parts -= 1
            break
        deepest = max(deepest, depth)
        ctype = _safe_type(part)
        types.append(ctype)
        for defect in part.defects:
            ctx.defects.add(type(defect).__name__)

        if part.is_multipart() and not ctype.startswith("message/"):
            if depth >= limits.max_depth:
                ctx.hits.add("max_depth")
                continue
            for child in reversed(part.get_payload()):
                stack.append((child, depth + 1))
            continue

        try:
            disposition = part.get_content_disposition() or ""
        except Exception:  # noqa: BLE001
            disposition = ""
        filename = _filename(part, ctx)
        is_body = ctype in ("text/plain", "text/html") and disposition != "attachment" and not filename

        if ctype.startswith("message/"):
            payload = _nested_bytes(part)
            ctx.defects.add("nested_message_not_analysed")
            if payload is None:
                ctx.defects.add("header_decode_error")
                payload = b""
        else:
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:  # noqa: BLE001
                ctx.defects.add("payload_decode_error")
                payload = b""

        if is_body:
            text = _decode_text(payload, part.get_content_charset(), ctx)
            if len(text) > text_budget:
                ctx.hits.add("max_text_chars")
                text = text[:text_budget]
            text_budget -= len(text)
            (plain if ctype == "text/plain" else html).append(text)
        else:
            if len(attachments) >= limits.max_attachments:
                ctx.hits.add("max_attachments")
                continue
            name = ctx.clean(filename) if filename else ""
            attachments.append(
                Attachment(
                    filename=name,
                    content_type=ctype,
                    disposition=disposition if disposition in ("attachment", "inline") else "",
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
    return "\n".join(plain), "\n".join(html), tuple(attachments), tuple(types), parts, deepest


def parse_email(data: bytes, limits: Limits = DEFAULT_LIMITS) -> ParsedEmail:
    """Parse one raw email. See the module docstring for the guarantees."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise EmailRejected("not_bytes")
    data = bytes(data)
    if not data:
        raise EmailRejected("empty")
    if len(data) > limits.max_bytes:
        raise EmailRejected("too_large")

    deadline = time.monotonic() + limits.max_seconds
    try:
        msg = BytesParser(policy=compat32).parsebytes(data)
    except RecursionError:
        raise EmailRejected("nesting_too_deep") from None
    except Exception:  # noqa: BLE001 - fail closed with a fixed code
        raise EmailRejected("parse_error") from None

    ctx = _Ctx(limits)
    for defect in msg.defects:
        ctx.defects.add(type(defect).__name__)

    headers: list[tuple[str, str]] = []
    raw_by_name: dict[str, list[str]] = {}
    for index, (name, raw) in enumerate(msg.raw_items()):
        if index >= limits.max_headers:
            ctx.hits.add("max_headers")
            break
        key = name.lower()
        raw_by_name.setdefault(key, []).append(raw)
        clean_name, _ = _escape(name[:100])
        headers.append((clean_name, ctx.clean(raw)))

    def first(key: str) -> str:
        values = raw_by_name.get(key)
        return ctx.clean(values[0]) if values else ""

    def received_hops() -> tuple[str, ...]:
        values = raw_by_name.get("received", [])
        if len(values) > limits.max_received:
            ctx.hits.add("max_received")
        return tuple(ctx.clean(v) for v in values[: limits.max_received])

    from_addresses = _addresses(ctx, raw_by_name.get("from", []))
    if not from_addresses:
        ctx.defects.add("missing_from")

    date_raw = first("date")
    date_iso = None
    if date_raw:
        try:
            date_iso = parsedate_to_datetime(date_raw).isoformat()
        except (TypeError, ValueError, IndexError, OverflowError):
            ctx.defects.add("unparseable_date")

    text_plain, text_html, attachments, types, parts, deepest = _walk(msg, ctx, deadline)
    if time.monotonic() > deadline:
        ctx.hits.add("max_seconds")

    return ParsedEmail(
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        headers=tuple(headers),
        subject=first("subject"),
        from_addresses=from_addresses,
        to_addresses=_addresses(ctx, raw_by_name.get("to", [])),
        cc_addresses=_addresses(ctx, raw_by_name.get("cc", [])),
        reply_to_addresses=_addresses(ctx, raw_by_name.get("reply-to", [])),
        return_path_addresses=_addresses(ctx, raw_by_name.get("return-path", [])),
        message_id=first("message-id"),
        date_raw=date_raw,
        date_iso=date_iso,
        received=received_hops(),
        authentication_results=tuple(ctx.clean(v) for v in raw_by_name.get("authentication-results", [])),
        text_plain=text_plain,
        text_html=text_html,
        attachments=attachments,
        content_types=types,
        part_count=parts,
        max_depth_seen=deepest,
        defects=tuple(sorted(ctx.defects)),
        limits_hit=tuple(sorted(ctx.hits)),
    )
