"""Tests for src/email_parser.py (Phase 3, part A).

Synthetic and constructed inputs only. Real mail is never parsed here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sys
import time
from dataclasses import FrozenInstanceError, asdict
from pathlib import Path

import pytest

from src import dataset
from src.email_parser import (
    DEFAULT_LIMITS,
    EmailRejected,
    Limits,
    ParsedEmail,
    parse_email,
)

ROOT = Path(__file__).resolve().parents[1]
PARSER_SRC = ROOT / "src" / "email_parser.py"


def mail(headers: list[tuple[str, str]], body: str = "Hello\n", *, crlf: bool = False) -> bytes:
    """Build a small single-part message."""
    eol = "\r\n" if crlf else "\n"
    head = eol.join(f"{k}: {v}" for k, v in headers)
    return (head + eol + eol + body.replace("\n", eol)).encode("utf-8")


BASE = [
    ("From", "Sam <sam@example.org>"),
    ("To", "You <you@example.net>"),
    ("Subject", "Hi"),
    ("Date", "Sun, 20 Dec 2026 14:53:49 +0000"),
]


def multipart(parts: list[tuple[str, str]], kind: str = "mixed", boundary: str = "BB") -> bytes:
    """parts: (header block, body). Returns a multipart message."""
    out = [f"From: a@example.org\nTo: b@example.net\nSubject: s\nMIME-Version: 1.0\n"
           f'Content-Type: multipart/{kind}; boundary="{boundary}"\n']
    for head, body in parts:
        out.append(f"--{boundary}\n{head}\n\n{body}\n")
    out.append(f"--{boundary}--\n")
    return "\n".join(out).encode()


# ----- fixtures against the labelled dataset -------------------------------

SAMPLES = [
    (version, rec)
    for version in dataset.VERSIONS
    for rec in dataset.load_labels(version)["samples"]
]


@pytest.mark.parametrize("version,rec", SAMPLES, ids=[r["sample_id"] for _, r in SAMPLES])
def test_fixture_parses_and_matches_its_labels(version, rec):
    data = (dataset.samples_path(version) / rec["file"]).read_bytes()
    parsed = parse_email(data)
    assert parsed.sha256 == rec["sha256"]
    assert parsed.limits_hit == ()
    assert parsed.defects == ()
    assert parsed.date_iso is not None
    assert parsed.subject
    addresses = {
        a.addr_spec.lower()
        for group in (
            parsed.from_addresses,
            parsed.to_addresses,
            parsed.cc_addresses,
            parsed.reply_to_addresses,
            parsed.return_path_addresses,
        )
        for a in group
    }
    assert addresses == set(rec["expected_iocs"]["email_addresses"])
    found = sorted((a.filename, a.sha256) for a in parsed.attachments)
    expected = sorted((a["filename"], a["sha256"]) for a in rec["expected_iocs"]["attachments"])
    assert found == expected


def test_fixture_counts():
    assert len(SAMPLES) == 64
    with_attachments = sum(1 for _, r in SAMPLES if r["expected_iocs"]["attachments"])
    assert with_attachments >= 10  # the attachment path is exercised, not vacuous


def test_received_and_authentication_headers_are_exposed_as_claims():
    rec = dataset.load_labels("v2")["samples"][0]
    parsed = parse_email((dataset.samples_path("v2") / rec["file"]).read_bytes())
    assert len(parsed.received) == 2
    assert all(h.startswith("from ") for h in parsed.received)
    assert len(parsed.authentication_results) == 1
    assert parsed.authentication_results[0].startswith("mx.example.net;")


# ----- input rules ---------------------------------------------------------


def test_only_bytes_are_accepted():
    for bad in ("From: a@example.org\n\nx", 123, None, Path("x.eml")):
        with pytest.raises(EmailRejected) as exc:
            parse_email(bad)  # type: ignore[arg-type]
        assert exc.value.reason == "not_bytes"


def test_bytearray_and_memoryview_are_accepted():
    data = mail(BASE)
    assert parse_email(bytearray(data)).sha256 == parse_email(memoryview(data)).sha256


def test_empty_input_is_rejected():
    with pytest.raises(EmailRejected) as exc:
        parse_email(b"")
    assert exc.value.reason == "empty"


def test_size_limit_is_enforced_exactly():
    limits = Limits(max_bytes=100)
    parse_email(b"From: a@example.org\n\n" + b"x" * 79, limits)  # exactly 100 bytes
    with pytest.raises(EmailRejected) as exc:
        parse_email(b"From: a@example.org\n\n" + b"x" * 80, limits)
    assert exc.value.reason == "too_large"


def test_rejection_message_never_contains_email_text():
    secret = "SECRET-TOKEN-123"
    with pytest.raises(EmailRejected) as exc:
        parse_email(("From: a@example.org\n\n" + secret * 50).encode(), Limits(max_bytes=50))
    assert secret not in str(exc.value)
    assert exc.value.reason in ("too_large",)


def test_result_is_immutable_and_deterministic():
    data = mail(BASE)
    a, b = parse_email(data), parse_email(data)
    assert a == b
    assert json.dumps(a.to_dict(), sort_keys=True) == json.dumps(b.to_dict(), sort_keys=True)
    with pytest.raises(FrozenInstanceError):
        a.subject = "changed"  # type: ignore[misc]
    assert isinstance(a, ParsedEmail)


# ----- headers and addresses ----------------------------------------------


def test_folded_headers_are_unfolded():
    data = b"From: a@example.org\nSubject: one\n two\n\tthree\n\nbody\n"
    assert parse_email(data).subject == "one two three"


def test_crlf_and_lf_give_the_same_fields():
    lf = parse_email(mail(BASE, crlf=False))
    crlf = parse_email(mail(BASE, crlf=True))
    assert (lf.subject, lf.from_addresses, lf.date_iso) == (crlf.subject, crlf.from_addresses, crlf.date_iso)


@pytest.mark.parametrize(
    "encoded,expected",
    [
        ("=?utf-8?q?caf=C3=A9?=", "café"),
        ("=?utf-8?b?Y2Fmw6k=?=", "café"),
        ("=?iso-8859-1?q?caf=E9?=", "café"),
        ("Hello =?utf-8?q?W=C3=B6rld?=", "Hello Wörld"),
        ("=?utf-8?q?a?= =?utf-8?q?b?=", "ab"),
    ],
)
def test_encoded_word_subjects_are_decoded(encoded, expected):
    assert parse_email(mail([("From", "a@example.org"), ("Subject", encoded)])).subject == expected


def test_unknown_charset_in_subject_does_not_raise():
    parsed = parse_email(mail([("From", "a@example.org"), ("Subject", "=?x-nonsense?q?abc?=")]))
    assert "abc" in parsed.subject
    assert "unknown_charset" in parsed.defects


def test_malformed_encoded_word_does_not_raise():
    parsed = parse_email(mail([("From", "a@example.org"), ("Subject", "=?utf-8?q?broken")]))
    assert parsed.subject.startswith("=?utf-8?q?broken")


def test_raw_eight_bit_header_is_decoded_with_replacement():
    data = b"From: a@example.org\nSubject: caf\xe9 \xff\n\nbody\n"
    parsed = parse_email(data)
    assert parsed.subject.startswith("caf")
    assert "\ufffd" in parsed.subject


def test_display_name_with_comma_and_two_recipients():
    parsed = parse_email(mail([("From", "a@example.org"), ("To", '"Ray, Deb" <deb@example.net>, x@example.com')]))
    assert [a.addr_spec for a in parsed.to_addresses] == ["deb@example.net", "x@example.com"]
    assert parsed.to_addresses[0].display_name == "Ray, Deb"


def test_domain_is_lower_cased_and_trailing_dot_removed():
    parsed = parse_email(mail([("From", "Boss <Boss@EXAMPLE.Org.>")]))
    assert parsed.from_addresses[0].domain == "example.org"
    assert parsed.from_addresses[0].valid


def test_internationalised_domain_becomes_punycode():
    parsed = parse_email(mail([("From", "a@b\u00fccher.example")]))
    assert parsed.from_addresses[0].domain == "xn--bcher-kva.example"


def test_display_name_is_not_taken_as_the_address():
    """SEC-04: a display name that looks like another address stays a name."""
    parsed = parse_email(mail([("From", '"ceo@bank.example" <attacker@evil.example>')]))
    assert parsed.from_addresses[0].addr_spec == "attacker@evil.example"
    assert parsed.from_addresses[0].display_name == "ceo@bank.example"


def test_invalid_address_is_kept_but_marked_invalid():
    parsed = parse_email(mail([("From", "not-an-address@")]))
    assert all(not a.valid for a in parsed.from_addresses) or parsed.from_addresses == ()
    assert "invalid_address" in parsed.defects or "missing_from" in parsed.defects


def test_empty_return_path_gives_no_address():
    parsed = parse_email(mail([("Return-Path", "<>")] + BASE))
    assert parsed.return_path_addresses == ()


def test_missing_from_is_recorded_not_fatal():
    parsed = parse_email(b"Subject: x\n\nbody\n")
    assert parsed.from_addresses == ()
    assert "missing_from" in parsed.defects


def test_address_count_is_capped():
    many = ", ".join(f"u{i}@example.org" for i in range(50))
    parsed = parse_email(mail([("From", "a@example.org"), ("To", many)]), Limits(max_addresses=10))
    assert len(parsed.to_addresses) == 10
    assert "max_addresses" in parsed.limits_hit


@pytest.mark.parametrize(
    "date,ok",
    [
        ("Sun, 20 Dec 2026 14:53:49 +0000", True),
        ("20 Dec 2026 14:53 +0530", True),
        ("not a date", False),
        ("", False),
    ],
)
def test_date_parsing(date, ok):
    parsed = parse_email(mail([("From", "a@example.org"), ("Date", date)]))
    assert (parsed.date_iso is not None) is ok
    if date and not ok:
        assert "unparseable_date" in parsed.defects


# ----- untrusted strings ---------------------------------------------------


def test_control_and_bidi_characters_in_headers_are_escaped():
    subject = "Pay\u202etxt.exe now\x07"
    parsed = parse_email(mail([("From", "a@example.org"), ("Subject", subject)]))
    assert "\u202e" not in parsed.subject and "\x07" not in parsed.subject
    assert "\\u202e" in parsed.subject and "\\u0007" in parsed.subject
    assert "control_chars_escaped" in parsed.defects


def test_tab_is_kept_in_header_values():
    parsed = parse_email(mail([("From", "a@example.org"), ("Subject", "a\tb")]))
    assert parsed.subject == "a\tb"
    assert "control_chars_escaped" not in parsed.defects


def test_zero_width_space_is_escaped_but_joiners_are_kept():
    parsed = parse_email(mail([("From", "a@example.org"), ("Subject", "a\u200bb \u0915\u094d\u200d\u0937")]))
    assert "\\u200b" in parsed.subject
    assert "\u200d" in parsed.subject


def test_bidi_attachment_name_cannot_hide_the_extension():
    name = "invoice\u202egpj.exe"
    raw = multipart([(f'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="{name}"\nContent-Transfer-Encoding: 7bit', "x")])
    parsed = parse_email(raw)
    assert parsed.attachments[0].filename == "invoice\\u202egpj.exe"
    assert "\u202e" not in parsed.attachments[0].filename


def test_path_traversal_filename_is_only_text():
    raw = multipart([('Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="../../evil.exe"\nContent-Transfer-Encoding: 7bit', "x")])
    assert parse_email(raw).attachments[0].filename == "../../evil.exe"


def test_encoded_word_attachment_name_is_decoded():
    raw = multipart([('Content-Type: application/pdf\nContent-Disposition: attachment; filename="=?utf-8?q?r=C3=A9sum=C3=A9.pdf?="\nContent-Transfer-Encoding: 7bit', "x")])
    assert parse_email(raw).attachments[0].filename == "r\u00e9sum\u00e9.pdf"


def test_overlong_header_value_is_cut_and_reported():
    parsed = parse_email(mail([("From", "a@example.org"), ("Subject", "x" * 500)]), Limits(max_header_chars=100))
    assert len(parsed.subject) == 100
    assert "max_header_chars" in parsed.limits_hit


# ----- bodies, parts and attachments ---------------------------------------


def test_plain_and_html_alternatives_are_both_kept_as_text():
    raw = multipart(
        [
            ("Content-Type: text/plain; charset=us-ascii", "plain body"),
            ("Content-Type: text/html; charset=us-ascii", "<p>html <a href='https://x.example/a'>go</a></p>"),
        ],
        kind="alternative",
    )
    parsed = parse_email(raw)
    assert parsed.text_plain.strip() == "plain body"
    assert "<a href='https://x.example/a'>go</a>" in parsed.text_html
    assert parsed.attachments == ()
    assert parsed.content_types == ("multipart/alternative", "text/plain", "text/html")


def test_html_script_is_inert_text():
    raw = multipart([("Content-Type: text/html; charset=us-ascii", "<script>alert(1)</script>")])
    parsed = parse_email(raw)
    assert parsed.text_html.strip() == "<script>alert(1)</script>"
    assert parsed.attachments == ()


def test_attachment_is_decoded_and_hashed():
    payload = b"\x00\x01binary\xff" * 10
    raw = multipart(
        [
            ("Content-Type: text/plain", "see file"),
            (
                'Content-Type: application/octet-stream; name="a.bin"\nContent-Disposition: attachment; filename="a.bin"\nContent-Transfer-Encoding: base64',
                base64.b64encode(payload).decode(),
            ),
        ]
    )
    att = parse_email(raw).attachments[0]
    assert (att.filename, att.size, att.disposition) == ("a.bin", len(payload), "attachment")
    assert att.sha256 == hashlib.sha256(payload).hexdigest()


def test_quoted_printable_body_is_decoded():
    raw = multipart([("Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable", "caf=C3=A9 =3D ok")])
    assert parse_email(raw).text_plain.strip() == "café = ok"


def test_latin1_and_unknown_charset_bodies():
    latin = multipart([("Content-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: quoted-printable", "caf=E9")])
    assert parse_email(latin).text_plain.strip() == "café"
    odd = multipart([("Content-Type: text/plain; charset=x-nonsense\nContent-Transfer-Encoding: quoted-printable", "caf=C3=A9")])
    parsed = parse_email(odd)
    assert parsed.text_plain.strip() == "café"
    assert "unknown_charset" in parsed.defects


def test_inline_image_is_listed_as_inline_attachment():
    raw = multipart(
        [
            ("Content-Type: text/plain", "x"),
            ("Content-Type: image/png\nContent-Disposition: inline; filename=p.png\nContent-ID: <c1>\nContent-Transfer-Encoding: base64", base64.b64encode(b"PNG").decode()),
        ]
    )
    att = parse_email(raw).attachments[0]
    assert (att.content_type, att.disposition, att.filename) == ("image/png", "inline", "p.png")


def test_non_text_part_without_a_name_is_still_listed():
    raw = multipart([("Content-Type: application/zip\nContent-Transfer-Encoding: base64", base64.b64encode(b"PK").decode())])
    att = parse_email(raw).attachments[0]
    assert att.filename == "" and att.size == 2


def test_attached_message_is_hashed_not_opened():
    inner = "From: inner@example.org\nSubject: inner\n\ninner body https://inner.example/x\n"
    raw = multipart([("Content-Type: message/rfc822\nContent-Disposition: attachment; filename=fw.eml", inner)])
    parsed = parse_email(raw)
    assert parsed.attachments[0].content_type == "message/rfc822"
    assert "nested_message_not_analysed" in parsed.defects
    assert "inner.example" not in parsed.text_plain + parsed.text_html


def test_text_attachment_is_not_mistaken_for_the_body():
    raw = multipart([("Content-Type: text/plain\nContent-Disposition: attachment; filename=n.txt", "data"), ("Content-Type: text/plain", "real body")])
    parsed = parse_email(raw)
    assert parsed.text_plain.strip() == "real body"
    assert parsed.attachments[0].filename == "n.txt"


def test_named_inline_text_part_is_listed_not_merged_into_the_body():
    raw = multipart([("Content-Type: text/plain\nContent-Disposition: inline; filename=note.txt", "hidden text"), ("Content-Type: text/plain", "real body")])
    parsed = parse_email(raw)
    assert parsed.text_plain.strip() == "real body"
    assert [(a.filename, a.disposition) for a in parsed.attachments] == [("note.txt", "inline")]


def test_corrupt_base64_does_not_raise():
    raw = multipart([("Content-Type: application/octet-stream\nContent-Disposition: attachment; filename=b.bin\nContent-Transfer-Encoding: base64", "!!!not base64!!!")])
    assert parse_email(raw).attachments[0].filename == "b.bin"


# ----- limits (SEC-14) -----------------------------------------------------


def nested(levels: int) -> bytes:
    """A multipart chain `levels` deep with one text part at the bottom."""
    lines = ["From: a@example.org", "Subject: s", "MIME-Version: 1.0", 'Content-Type: multipart/mixed; boundary="b0"', ""]
    for i in range(levels):
        lines.append(f"--b{i}")
        if i < levels - 1:
            lines += [f'Content-Type: multipart/mixed; boundary="b{i + 1}"', ""]
        else:
            lines += ["Content-Type: text/plain", "", "deep"]
    for i in reversed(range(levels)):
        lines.append(f"--b{i}--")
    return "\n".join(lines).encode()


def test_depth_limit_stops_descent_and_is_reported():
    parsed = parse_email(nested(15))
    assert "max_depth" in parsed.limits_hit
    assert parsed.max_depth_seen == DEFAULT_LIMITS.max_depth
    assert "deep" not in parsed.text_plain


def test_nesting_inside_the_limit_is_fully_read():
    parsed = parse_email(nested(5))
    assert parsed.limits_hit == ()
    assert parsed.text_plain.strip() == "deep"
    assert parsed.max_depth_seen == 6


def test_nesting_bomb_is_rejected_quickly_and_safely():
    start = time.monotonic()
    with pytest.raises(EmailRejected) as exc:
        parse_email(nested(3000))
    assert exc.value.reason == "nesting_too_deep"
    assert time.monotonic() - start < 5


def test_part_limit():
    raw = multipart([("Content-Type: text/plain", f"p{i}") for i in range(30)])
    parsed = parse_email(raw, Limits(max_parts=10))
    assert "max_parts" in parsed.limits_hit
    assert parsed.part_count == 10


def test_attachment_limit():
    one = 'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="f{}.bin"\nContent-Transfer-Encoding: 7bit'
    raw = multipart([(one.format(i), f"x{i}") for i in range(8)])
    parsed = parse_email(raw, Limits(max_attachments=3))
    assert len(parsed.attachments) == 3
    assert "max_attachments" in parsed.limits_hit


def test_header_count_limit():
    raw = mail([("From", "a@example.org")] + [(f"X-H{i}", "v") for i in range(50)])
    parsed = parse_email(raw, Limits(max_headers=20))
    assert len(parsed.headers) == 20
    assert "max_headers" in parsed.limits_hit


def test_received_limit():
    raw = mail([("From", "a@example.org")] + [("Received", f"hop {i}") for i in range(12)])
    parsed = parse_email(raw, Limits(max_received=5))
    assert parsed.received == tuple(f"hop {i}" for i in range(5))
    assert "max_received" in parsed.limits_hit


def test_text_limit():
    raw = multipart([("Content-Type: text/plain", "a" * 500)])
    parsed = parse_email(raw, Limits(max_text_chars=100))
    assert len(parsed.text_plain) == 100
    assert "max_text_chars" in parsed.limits_hit


def test_text_limit_is_shared_across_parts():
    raw = multipart([("Content-Type: text/plain", "a" * 80), ("Content-Type: text/html", "b" * 80)])
    parsed = parse_email(raw, Limits(max_text_chars=100))
    assert len(parsed.text_plain) + len(parsed.text_html) == 100
    assert "max_text_chars" in parsed.limits_hit


def test_time_limit_returns_a_partial_result():
    raw = multipart([("Content-Type: text/plain", "a"), ("Content-Type: text/plain", "b")])
    parsed = parse_email(raw, Limits(max_seconds=-1.0))
    assert "max_seconds" in parsed.limits_hit
    assert parsed.text_plain == ""


def test_normal_mail_hits_no_limit():
    parsed = parse_email(mail(BASE))
    assert parsed.limits_hit == ()
    assert DEFAULT_LIMITS.max_bytes == 5 * 1024 * 1024


# ----- malformed input never raises ---------------------------------------


MALFORMED = {
    "no headers": b"just some text with no header at all\n",
    "headers only": b"From: a@example.org\nSubject: x\n",
    "nul bytes": b"From: a@example.org\x00\nSubject: \x00\x00\n\n\x00body\n",
    "binary junk": bytes(range(256)) * 20,
    "no colon header": b"From a@example.org\nnot a header line\n\nbody\n",
    "lone cr": b"From: a@example.org\rSubject: x\r\rbody\r",
    "boundary never closed": b'From: a@example.org\nContent-Type: multipart/mixed; boundary="Z"\n\n--Z\nContent-Type: text/plain\n\nx\n',
    "boundary missing": b"From: a@example.org\nContent-Type: multipart/mixed\n\nbody\n",
    "bad content type": b"From: a@example.org\nContent-Type: ;;;\n\nbody\n",
    "huge single line": b"From: a@example.org\nSubject: " + b"A" * 200_000 + b"\n\nbody\n",
    "only newlines": b"\n\n\n\n",
    "utf-8 bom": b"\xef\xbb\xbfFrom: a@example.org\nSubject: x\n\nbody\n",
    "group address": b"From: undisclosed-recipients:;\nSubject: x\n\nbody\n",
    "angle soup": b"From: <<<a@example.org>>>\nSubject: x\n\nbody\n",
}


@pytest.mark.parametrize("name", list(MALFORMED))
def test_malformed_input_returns_a_result(name):
    parsed = parse_email(MALFORMED[name])
    assert isinstance(parsed, ParsedEmail)
    assert parsed.size == len(MALFORMED[name])


def test_malformed_results_record_what_was_wrong():
    assert "missing_from" in parse_email(MALFORMED["no headers"]).defects
    assert "StartBoundaryNotFoundDefect" in parse_email(MALFORMED["boundary missing"]).defects or "NoBoundaryInMultipartDefect" in parse_email(MALFORMED["boundary missing"]).defects
    assert "CloseBoundaryNotFoundDefect" in parse_email(MALFORMED["boundary never closed"]).defects


def test_random_bytes_never_raise_anything_but_emailrejected():
    import random

    rng = random.Random(1234)
    for _ in range(200):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 400)))
        try:
            parse_email(blob)
        except EmailRejected:
            pass


# ----- behavioural proofs: no files, no network, no programs, no labels ---

_EVENTS: list[tuple[str, str]] = []
_ACTIVE = [False]
_WATCHED = ("open", "socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "ctypes.")


def _hook(event: str, args: tuple) -> None:
    if _ACTIVE[0] and event.startswith(_WATCHED):
        _EVENTS.append((event, repr(args[:1])))


sys.addaudithook(_hook)


def test_parsing_opens_no_file_socket_or_program():
    """SEC-01, SEC-02, DATA-04: the parser touches nothing outside memory."""
    blobs = []
    for version, rec in SAMPLES:
        blobs.append((dataset.samples_path(version) / rec["file"]).read_bytes())
    blobs += list(MALFORMED.values())
    for blob in blobs:  # warm up codecs and imports so lazy imports are not counted
        parse_email(blob)
    _EVENTS.clear()
    _ACTIVE[0] = True
    try:
        for blob in blobs:
            parse_email(blob)
    finally:
        _ACTIVE[0] = False
    assert _EVENTS == []


def test_the_audit_hook_really_sees_a_file_open():
    """Guards the proof above: the hook must catch an open when one happens."""
    _EVENTS.clear()
    _ACTIVE[0] = True
    try:
        PARSER_SRC.read_bytes()
    finally:
        _ACTIVE[0] = False
    assert any(e[0] == "open" for e in _EVENTS)
    _EVENTS.clear()


def test_importing_the_parser_does_not_load_the_dataset_or_label_code():
    code = (
        "import sys; sys.path.insert(0, %r); import src.email_parser; "
        "print(sorted(m for m in sys.modules if m in ('src.dataset', 'src.config', 'src.health')))" % str(ROOT)
    )
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, cwd=str(ROOT), check=True)
    assert out.stdout.strip() == "[]"


def test_output_is_identical_whatever_the_label_files_say(tmp_path, monkeypatch):
    """DATA-04, behavioural: point the dataset module at scrambled labels and
    parse again. The parser takes bytes only, so nothing can change."""
    before = {}
    for version, rec in SAMPLES:
        data = (dataset.samples_path(version) / rec["file"]).read_bytes()
        before[rec["sample_id"]] = json.dumps(parse_email(data).to_dict(), sort_keys=True)
    scrambled = tmp_path / "labels.json"
    scrambled.write_text(json.dumps({"samples": [{"sample_id": "x", "verdict": "benign"}]}))
    monkeypatch.setattr(dataset, "labels_path", lambda version="v2": scrambled)
    for version, rec in SAMPLES:
        data = (dataset.samples_path(version) / rec["file"]).read_bytes()
        assert json.dumps(parse_email(data).to_dict(), sort_keys=True) == before[rec["sample_id"]]


# ----- static checks and documentation ------------------------------------

ALLOWED_IMPORTS = {
    "__future__", "hashlib", "re", "time", "unicodedata", "dataclasses",
    "email.errors", "email.header", "email.parser", "email.policy", "email.utils",
}
BANNED_TOKENS = (
    "open(", "subprocess", "socket", "import os", "from os", "pathlib", "urllib", "requests",
    "eval(", "exec(", "__import__", "pickle", "shutil", "tempfile", "ctypes",
    "src.dataset", "labels", "verdict", "split",
)


def test_only_allowed_modules_are_imported():
    text = PARSER_SRC.read_text(encoding="utf-8")
    imported = set(re.findall(r"^\s*(?:import|from)\s+([\w.]+)", text, flags=re.M))
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS


def test_no_banned_tokens_in_the_source():
    text = PARSER_SRC.read_text(encoding="utf-8")
    code = "\n".join(line.split("#")[0] for line in text.splitlines())
    code = re.sub(r'""".*?"""', "", code, flags=re.S)  # the module docstring names the rules
    hits = [t for t in BANNED_TOKENS if t in code]
    assert hits == []


def test_documented_limits_match_the_code():
    doc = (ROOT / "docs" / "parsing.md").read_text(encoding="utf-8")
    table = dict(re.findall(r"^\|\s*`(max_\w+)`\s*\|\s*([\d_.,]+)\s*\|", doc, flags=re.M))
    fields = asdict(DEFAULT_LIMITS)
    assert set(table) == set(fields)
    for name, value in fields.items():
        assert float(table[name].replace(",", "").replace("_", "")) == float(value), name
