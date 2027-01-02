"""Tests for src/ioc_extractor.py (Phase 3, part B).

Synthetic and constructed inputs only. Real mail is never parsed here.
"""

from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import time
from dataclasses import FrozenInstanceError, asdict
from pathlib import Path

import pytest

from src import dataset
from src.email_parser import parse_email
from src.ioc_extractor import (
    BULK_MAIL_DOMAINS,
    DEFAULT_LIMITS,
    IocLimits,
    IocReport,
    defang_email,
    defang_host,
    defang_url,
    extract_iocs,
    split_host,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "ioc_extractor.py"

HEAD = "From: Sam <sam@example.org>\nTo: you@example.net\nSubject: s\nMIME-Version: 1.0\n"


def plain(body: str, head: str = HEAD) -> bytes:
    return (head + 'Content-Type: text/plain; charset="utf-8"\n\n' + body).encode()


def html_mail(body: str, head: str = HEAD) -> bytes:
    return (head + 'Content-Type: text/html; charset="utf-8"\n\n' + body).encode()


def iocs(raw: bytes, limits: IocLimits = DEFAULT_LIMITS) -> IocReport:
    return extract_iocs(parse_email(raw), limits)


def urls_of(raw: bytes) -> list[str]:
    return [u.url for u in iocs(raw).urls]


# ----- agreement with the labelled dataset (part C) -------------------------

SAMPLES = [(v, r) for v in dataset.VERSIONS for r in dataset.load_labels(v)["samples"]]
MECHANICAL = {
    "sender_returnpath_mismatch", "reply_to_differs_from_from", "risky_attachment_name",
    "display_href_mismatch", "url_query_string",
}


@pytest.mark.parametrize("version,rec", SAMPLES, ids=[r["sample_id"] for _, r in SAMPLES])
def test_fixture_indicators_and_findings_match_the_labels(version, rec):
    report = extract_iocs(parse_email((dataset.samples_path(version) / rec["file"]).read_bytes()))
    expected = rec["expected_iocs"]
    assert [u.url for u in report.urls] == expected["urls"]
    assert list(report.hostnames) == expected["hostnames"]
    assert [i.ip for i in report.ips] == expected["ips"]
    assert [e.address for e in report.email_addresses] == expected["email_addresses"]
    assert sorted((a.filename, a.sha256) for a in report.attachments) == sorted(
        (a["filename"], a["sha256"]) for a in expected["attachments"]
    )
    assert set(report.findings) == set(rec["expected_findings"]) & MECHANICAL
    assert report.limits_hit == ()


def test_fixture_agreement_is_not_vacuous():
    reports = [
        (r, extract_iocs(parse_email((dataset.samples_path(v) / r["file"]).read_bytes()))) for v, r in SAMPLES
    ]
    assert sum(1 for _, rep in reports if rep.urls) >= 30
    assert sum(1 for _, rep in reports if rep.attachments) >= 10
    for code in MECHANICAL:
        assert any(code in rep.findings for _, rep in reports), code
        assert any(code not in rep.findings for _, rep in reports), code


def test_fixture_domains_are_reserved_and_recognised():
    rec = dataset.load_labels("v2")["samples"][12]
    report = extract_iocs(parse_email((dataset.samples_path("v2") / rec["file"]).read_bytes()))
    for u in report.urls:
        assert u.host.reserved and not u.host.suffix_known and u.host.registered_domain.endswith(".example")


# ----- host splitting ---------------------------------------------------------


@pytest.mark.parametrize(
    "host,sub,registered,suffix,known",
    [
        ("www.example.com", "www", "example.com", "com", True),
        ("a.b.co.uk", "a", "b.co.uk", "co.uk", True),
        ("EXAMPLE.Com.", "", "example.com", "com", True),
        ("login.bank.example", "login", "bank.example", "example", False),
        ("bank.example", "", "bank.example", "example", False),
        ("a.b.c.test", "a.b", "c.test", "test", False),
        ("localhost", "", "localhost", "", False),
        ("evil.github.io", "", "evil.github.io", "github.io", True),
        ("x.y.blogspot.com", "x", "y.blogspot.com", "blogspot.com", True),
    ],
)
def test_split_host(host, sub, registered, suffix, known):
    info = split_host(host)
    assert (info.kind, info.subdomain, info.registered_domain, info.suffix, info.suffix_known) == (
        "domain", sub, registered, suffix, known,
    )


def test_two_users_of_one_hosting_suffix_are_different_registered_domains():
    assert split_host("a.github.io").registered_domain != split_host("b.github.io").registered_domain


@pytest.mark.parametrize("host", ["bank.example", "x.test", "a.invalid", "localhost", "example.com", "www.example.org"])
def test_reserved_names_are_flagged(host):
    assert split_host(host).reserved


@pytest.mark.parametrize("host", ["paypal.com", "bank.co.uk", "198.51.100.7"])
def test_real_names_are_not_reserved(host):
    assert not split_host(host).reserved


def test_ip_hosts():
    v4, v6 = split_host("198.51.100.7"), split_host("[2001:db8::1]")
    assert (v4.kind, v4.registered_domain) == ("ipv4", "")
    assert (v6.kind, v6.host) == ("ipv6", "2001:db8::1")


def test_internationalised_host_becomes_punycode():
    info = split_host("b\u00fccher.example")
    assert info.host == "xn--bcher-kva.example" and info.punycode


@pytest.mark.parametrize("host", ["", " ", "a..b.example", "-bad.example", "bad-.example", "a b.example", "x" * 64 + ".example", ("a." * 130) + "example", "exa$mple.com"])
def test_invalid_hosts_do_not_raise(host):
    info = split_host(host)
    assert info.kind == "invalid" and info.registered_domain == ""


def test_underscore_labels_are_accepted():
    assert split_host("_dmarc.example.com").kind == "domain"


# ----- defanging ------------------------------------------------------------------


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://example.com/path?x=1", "hxxps://example[.]com/path?x=1"),
        ("http://a.b.example/", "hxxp://a[.]b[.]example/"),
        ("HTTP://Example.com", "hxxp://Example[.]com"),
        ("ftp://files.example/x.zip", "ftp://files[.]example/x.zip"),
        ("https://user@evil.example/", "hxxps://user[@]evil[.]example/"),
        ("http://198.51.100.7:8080/a.b", "hxxp://198[.]51[.]100[.]7:8080/a.b"),
        ("www.example.com/login", "www[.]example[.]com/login"),
    ],
)
def test_defang_url(url, expected):
    assert defang_url(url) == expected


def test_defang_host_and_email():
    assert defang_host("a.b.example") == "a[.]b[.]example"
    assert defang_email("a.b@example.com") == "a[.]b[@]example[.]com"


def test_defanged_urls_are_never_clickable():
    for version, rec in SAMPLES:
        report = extract_iocs(parse_email((dataset.samples_path(version) / rec["file"]).read_bytes()))
        for u in report.urls:
            assert not re.search(r"(?i)\bhttps?://", u.defanged)
            authority = re.match(r"^[a-z]+://([^/?#]*)", u.defanged).group(1)
            assert "." not in authority.replace("[.]", "")


def test_canonical_value_is_kept_beside_the_defanged_one():
    report = iocs(plain("go https://a.example/x now"))
    assert report.urls[0].url == "https://a.example/x"
    assert report.urls[0].defanged == "hxxps://a[.]example/x"


# ----- URLs in text ---------------------------------------------------------------


@pytest.mark.parametrize(
    "body,expected",
    [
        ("see https://a.example/x.", ["https://a.example/x"]),
        ("(https://a.example/x)", ["https://a.example/x"]),
        ("https://a.example/wiki/Foo_(bar)", ["https://a.example/wiki/Foo_(bar)"]),
        ("<https://a.example/x>", ["https://a.example/x"]),
        ('"https://a.example/x",', ["https://a.example/x"]),
        ("go: https://a.example/x?y=1&z=2!", ["https://a.example/x?y=1&z=2"]),
        ("HTTPS://A.EXAMPLE/x and http://b.example", ["HTTPS://A.EXAMPLE/x", "http://b.example"]),
        ("visit www.a.example/login today", ["www.a.example/login"]),
        ("ftp://f.example/a.zip", ["ftp://f.example/a.zip"]),
        ("no links here", []),
        ("https://a.example/x https://a.example/x", ["https://a.example/x"]),
    ],
)
def test_urls_in_plain_text(body, expected):
    assert urls_of(plain(body)) == expected


def test_scheme_and_host_of_a_found_url():
    u = iocs(plain("https://Login.Bank.example:8443/p?q=1")).urls[0]
    assert (u.scheme, u.host.host, u.port, u.has_query, u.has_userinfo) == ("https", "login.bank.example", 8443, True, False)
    assert u.host.registered_domain == "bank.example"


def test_userinfo_trick_reports_the_real_host():
    u = iocs(plain("https://bank.com@evil.example/login")).urls[0]
    assert u.has_userinfo and u.host.host == "evil.example"


def test_ip_and_ipv6_hosts_in_urls():
    a, b = iocs(plain("http://198.51.100.7/x http://[2001:db8::1]:81/y")).urls
    assert (a.host.kind, a.host.host) == ("ipv4", "198.51.100.7")
    assert (b.host.kind, b.host.host, b.port) == ("ipv6", "2001:db8::1", 81)


@pytest.mark.parametrize("junk", ["http://", "http://[::1", "http://[", "http://:80/", "https://a b.example", "http://%zz/", "http://a.example:99999/x"])
def test_broken_urls_never_raise(junk):
    report = iocs(plain("look " + junk + " end"))
    assert isinstance(report, IocReport)


def test_overlong_url_is_cut_and_reported():
    report = iocs(plain("https://a.example/" + "x" * 500), IocLimits(max_url_chars=100))
    assert len(report.urls[0].url) == 100
    assert "max_url_chars" in report.limits_hit


def test_url_count_is_capped():
    body = " ".join(f"https://h{i}.example/" for i in range(50))
    report = iocs(plain(body), IocLimits(max_urls=10))
    assert len(report.urls) == 10 and "max_urls" in report.limits_hit


def test_control_and_right_to_left_characters_in_urls_are_escaped():
    report = iocs(html_mail('<a href="https://a.example/\u202efdp.exe">x</a>'))
    assert "\u202e" not in report.urls[0].url and "\\u202e" in report.urls[0].url


def test_tabs_and_line_breaks_inside_an_href_are_removed_like_a_browser_does():
    report = iocs(html_mail('<a href="https://evil\n.example/\tx">go</a>'))
    assert report.urls[0].url == "https://evil.example/x"


# ----- URLs in HTML ----------------------------------------------------------------


def test_html_attributes_are_collected_with_their_source():
    body = (
        '<a href="https://a.example/1">a</a><img src="https://b.example/p.png">'
        '<form action="https://c.example/post"></form><iframe src="https://d.example/f"></iframe>'
        '<script src="https://e.example/s.js"></script><link href="https://f.example/s.css">'
    )
    report = iocs(html_mail(body))
    by_host = {u.host.host: u.sources for u in report.urls}
    assert by_host["a.example"] == ("html:a:href",)
    assert "html:img:src" in by_host["b.example"] and "html:form:action" in by_host["c.example"]
    assert set(by_host) == {f"{c}.example" for c in "abcdef"}


def test_same_url_in_text_and_html_is_reported_once_with_both_sources():
    raw = (
        HEAD + 'Content-Type: multipart/alternative; boundary="B"\n\n--B\nContent-Type: text/plain\n\n'
        "go https://a.example/x\n--B\nContent-Type: text/html\n\n"
        '<a href="https://a.example/x">go</a>\n--B--\n'
    ).encode()
    report = iocs(raw)
    assert len(report.urls) == 1
    assert report.urls[0].sources == ("html:a:href", "text/plain")


def test_html_entities_in_links_are_decoded():
    report = iocs(html_mail('<a href="https://a.example/x?a=1&amp;b=2">go</a>'))
    assert [u.url for u in report.urls] == ["https://a.example/x?a=1&b=2"]


def test_mailto_link_becomes_an_email_address_not_a_url():
    report = iocs(html_mail('<a href="mailto:Help@Desk.example?subject=hi">mail</a>'))
    assert report.urls == ()
    assert "help@desk.example" in [e.address for e in report.email_addresses]
    assert [e.sources for e in report.email_addresses if e.address == "help@desk.example"] == [("html:mailto",)]


def test_unusual_schemes_are_noted_but_not_treated_as_urls():
    body = '<a href="javascript:alert(1)">x</a><a href="data:text/html;base64,AAAA">y</a><img src="cid:logo"><a href="tel:+1">t</a><a href="#top">z</a><a href="/rel">r</a>'
    report = iocs(html_mail(body))
    assert report.unusual_schemes == ("data", "javascript")
    assert report.urls == ()


def test_script_text_is_not_executed_or_followed():
    report = iocs(html_mail("<script>window.location='https://a.example/x'</script>"))
    assert [u.url for u in report.urls] == ["https://a.example/x"]  # found as text only


@pytest.mark.parametrize(
    "body",
    ["<a href=", "<<<>>>", "<a <a <a href='x'>", "<!-- never closed", "<![CDATA[ x", "&#xZZ; &bogus; &#99999999999;", "<a href='https://a.example/x'", "</a></a></a>", "<a href='https://a.example/x'><a href='https://b.example/y'>t"],
)
def test_malformed_html_never_raises(body):
    assert isinstance(iocs(html_mail(body)), IocReport)


# ----- link text against link target -----------------------------------------------


@pytest.mark.parametrize(
    "href,text,mismatch",
    [
        ("https://evil.example/x", "https://bank.example/login", True),
        ("https://bank.example/x", "https://bank.example/login", False),
        ("https://BANK.example/x", "https://bank.example/y", False),
        ("https://evil.example/x", "www.bank.example", True),
        ("https://bank.example/x", "bank.example/login", False),
        ("https://evil.example/x", "Click here", None),
        ("https://evil.example/x", "Help", None),
        ("/relative", "https://bank.example", None),
        ("https://evil.example/x", "", None),
    ],
)
def test_display_text_against_target(href, text, mismatch):
    report = iocs(html_mail(f'<a href="{href}">{text}</a>'))
    if mismatch is None:
        assert report.link_pairs == ()
        assert "display_href_mismatch" not in report.findings
    else:
        assert [p.mismatch for p in report.link_pairs] == [mismatch]
        assert ("display_href_mismatch" in report.findings) is mismatch


def test_link_text_inside_nested_tags_is_joined():
    report = iocs(html_mail('<a href="https://evil.example/x"><b>https://</b><i>bank.example</i></a>'))
    assert report.link_pairs[0].text_host == "bank.example" and report.link_pairs[0].mismatch


# ----- IP addresses from Received headers -------------------------------------------


def received(*hops: str) -> str:
    return "".join(f"Received: {h}\n" for h in hops)


def test_received_ips_in_header_order_without_duplicates():
    head = HEAD + received(
        "from a.example (a.example [198.51.100.9]) by mx.example",
        "from b.example (b.example [203.0.113.5]) by a.example",
        "from c.example (c.example [198.51.100.9]) by b.example",
    )
    report = iocs(plain("x", head))
    assert [(i.ip, i.hop) for i in report.ips] == [("198.51.100.9", 0), ("203.0.113.5", 1)]


def test_ipv6_and_invalid_ips():
    head = HEAD + received("from a (a [IPv6:2001:db8::5]) by m", "from b (b [999.1.1.1]) by m", "from c (c [1.2.3]) by m", "from d (d [::]) by m")
    report = iocs(plain("x", head))
    assert [(i.ip, i.version) for i in report.ips] == [("2001:db8::5", 6), ("::", 6)]


def test_documentation_and_private_ranges_are_not_global():
    head = HEAD + received("from a (a [198.51.100.9]) by m", "from b (b [10.0.0.4]) by m", "from c (c [8.8.8.8]) by m")
    flags = {i.ip: i.is_global for i in iocs(plain("x", head)).ips}
    assert flags == {"198.51.100.9": False, "10.0.0.4": False, "8.8.8.8": True}


def test_ip_cap():
    head = HEAD + received(*[f"from h (h [198.51.100.{i}]) by m" for i in range(1, 30)])
    report = iocs(plain("x", head), IocLimits(max_ips=5))
    assert len(report.ips) == 5 and "max_ips" in report.limits_hit


# ----- email addresses ------------------------------------------------------------------


def test_addresses_are_deduplicated_and_keep_every_source():
    head = "Return-Path: <sam@example.org>\nFrom: Sam <SAM@example.org>\nTo: you@example.net, sam@example.org\nReply-To: sam@example.org\nSubject: s\n"
    report = iocs(plain("x", head))
    by = {e.address: e.sources for e in report.email_addresses}
    assert list(by) == ["sam@example.org", "you@example.net"]
    assert by["sam@example.org"] == ("From", "Reply-To", "Return-Path", "To")
    assert report.email_addresses[0].registered_domain == "example.org"


def test_invalid_addresses_are_not_indicators():
    head = "From: not-an-address@\nTo: a@example.net\nSubject: s\n"
    assert [e.address for e in iocs(plain("x", head)).email_addresses] == ["a@example.net"]


def test_address_cap():
    head = "From: a@example.org\nTo: " + ", ".join(f"u{i}@example.net" for i in range(40)) + "\nSubject: s\n"
    report = iocs(plain("x", head), IocLimits(max_emails=10))
    assert len(report.email_addresses) == 10 and "max_emails" in report.limits_hit


# ----- findings: sender and reply-to ------------------------------------------------------


def head_with(**headers: str) -> str:
    base = {"From": "Sam <sam@example.org>", "To": "you@example.net", "Subject": "s"}
    base.update({k.replace("_", "-"): v for k, v in headers.items()})
    return "".join(f"{k}: {v}\n" for k, v in base.items())


@pytest.mark.parametrize(
    "extra,expected",
    [
        ({"Return_Path": "<sam@example.org>"}, False),
        ({"Return_Path": "<bounce@other.example>"}, True),
        ({"Return_Path": "<bounce@mail.example.org>"}, True),  # exact comparison; Phase 6 weighs subdomains
        ({"Return_Path": "<>"}, False),
        ({}, False),
    ],
)
def test_sender_returnpath_mismatch(extra, expected):
    report = iocs(plain("x", head_with(**extra)))
    assert ("sender_returnpath_mismatch" in report.findings) is expected


@pytest.mark.parametrize(
    "reply,expected",
    [("sam@example.org", False), ("other@evil.example", True), ("a@example.org, b@evil.example", True), ("", False)],
)
def test_reply_to_differs_from_from(reply, expected):
    extra = {"Reply_To": reply} if reply else {}
    assert ("reply_to_differs_from_from" in iocs(plain("x", head_with(**extra))).findings) is expected


def test_missing_from_gives_no_sender_findings():
    report = iocs(plain("x", "Return-Path: <a@other.example>\nReply-To: b@evil.example\nSubject: s\n"))
    assert report.findings == ()


def test_return_path_on_a_bulk_mail_service_is_reported_not_excused():
    head = head_with(Return_Path="<bounce-123@mail.sendgrid.net>")
    report = iocs(plain("x", head))
    assert "sender_returnpath_mismatch" in report.findings
    assert report.return_path_registered_domain == "sendgrid.net"
    assert report.return_path_is_bulk_service is True
    assert report.from_registered_domain == "example.org"


def test_ordinary_return_path_is_not_a_bulk_service():
    report = iocs(plain("x", head_with(Return_Path="<a@other.example>")))
    assert report.return_path_is_bulk_service is False


def test_bulk_service_list_is_small_and_lower_case():
    assert 0 < len(BULK_MAIL_DOMAINS) < 30
    assert all(d == d.lower() and "." in d for d in BULK_MAIL_DOMAINS)


# ----- findings: attachments ------------------------------------------------------------------


def with_attachment(name: str) -> bytes:
    return (
        HEAD + 'Content-Type: multipart/mixed; boundary="B"\n\n--B\nContent-Type: text/plain\n\nx\n--B\n'
        f'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="{name}"\n\nDATA\n--B--\n'
    ).encode("utf-8")


@pytest.mark.parametrize(
    "name,risky,double",
    [
        ("report.pdf", False, False),
        ("invoice.pdf.exe", True, True),
        ("INVOICE.PDF.EXE", True, True),
        ("scan.docm", True, False),
        ("setup.exe", True, False),
        ("notes.txt.js", True, True),
        ("archive.exe.pdf", False, False),
        ("photo.jpg", False, False),
        ("noextension", False, False),
        ("trailing.exe ", True, False),
        ("dots.exe.", True, False),
        ("a.b.c.scr", True, False),
        ("..\\..\\evil.ps1", True, False),
    ],
)
def test_attachment_names(name, risky, double):
    report = iocs(with_attachment(name))
    att = report.attachments[0]
    assert (att.risky_extension, att.double_extension) == (risky, double)
    assert ("risky_attachment_name" in report.findings) is risky


def test_right_to_left_override_in_a_file_name_is_a_finding():
    report = iocs(with_attachment("invoice\u202egpj.pdf"))
    assert report.attachments[0].hidden_characters
    assert "risky_attachment_name" in report.findings


def test_plain_file_name_has_no_hidden_characters():
    assert not iocs(with_attachment("report.pdf")).attachments[0].hidden_characters


def test_attachment_facts_are_copied_from_the_parser():
    parsed = parse_email(with_attachment("report.pdf"))
    att = extract_iocs(parsed).attachments[0]
    assert (att.filename, att.sha256, att.size, att.content_type) == (
        parsed.attachments[0].filename, parsed.attachments[0].sha256, parsed.attachments[0].size, parsed.attachments[0].content_type,
    )


# ----- findings: query strings -----------------------------------------------------------------


@pytest.mark.parametrize("body,expected", [("https://a.example/x?y=1", True), ("https://a.example/x", False), ("https://a.example/x?", False), ("Is it https://a.example/x?", False), ("no links", False)])
def test_url_query_string(body, expected):
    assert ("url_query_string" in iocs(plain(body)).findings) is expected


# ----- limits and robustness ----------------------------------------------------------------------


def test_time_limit_returns_a_partial_result():
    body = "".join(f'<a href="https://h{i}.example/">t{i}</a>' for i in range(200))
    report = iocs(html_mail(body), IocLimits(max_seconds=-1.0))
    assert "max_seconds" in report.limits_hit


def test_link_cap():
    body = "".join(f'<a href="https://evil{i}.example/">https://bank{i}.example</a>' for i in range(30))
    report = iocs(html_mail(body), IocLimits(max_links=5))
    assert len(report.link_pairs) == 5 and "max_links" in report.limits_hit


ADVERSARIAL_HTML = {
    "open tags": "<a " * 50_000,
    "open comments": "<!--" * 50_000,
    "open cdata": "<![CDATA[" * 30_000,
    "entities": "&#" * 100_000,
    "deep anchors": "<a href='https://a.example'>" * 20_000,
    "long attribute": "<a href='" + "x" * 900_000,
    "many urls": " ".join(f"https://h{i}.example/p" for i in range(20_000)),
}


@pytest.mark.parametrize("name", list(ADVERSARIAL_HTML))
def test_adversarial_html_finishes_quickly(name):
    raw = html_mail(ADVERSARIAL_HTML[name])
    start = time.monotonic()
    report = iocs(raw)
    assert isinstance(report, IocReport)
    assert time.monotonic() - start < 10, name


def test_result_is_immutable_json_ready_and_deterministic():
    raw = html_mail('<a href="https://a.example/x">https://b.example</a>')
    a, b = iocs(raw), iocs(raw)
    assert a == b
    assert json.dumps(a.to_dict(), sort_keys=True) == json.dumps(asdict(b), sort_keys=True)
    with pytest.raises(FrozenInstanceError):
        a.findings = ()  # type: ignore[misc]


def test_default_limits():
    assert DEFAULT_LIMITS.max_urls == 1000 and DEFAULT_LIMITS.max_seconds == 5.0


# ----- behavioural proofs: offline, no files, no labels -------------------------------------------

_EVENTS: list[str] = []
_ACTIVE = [False]
_WATCHED = ("open", "socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "ctypes.")


def _hook(event: str, args: tuple) -> None:
    if _ACTIVE[0] and event.startswith(_WATCHED):
        _EVENTS.append(event)


sys.addaudithook(_hook)


def _all_reports():
    parsed = [parse_email((dataset.samples_path(v) / r["file"]).read_bytes()) for v, r in SAMPLES]
    parsed += [parse_email(html_mail(b)) for b in ADVERSARIAL_HTML.values()]
    return parsed


def test_extraction_opens_no_file_socket_or_program():
    parsed = _all_reports()
    for p in parsed:  # warm up codecs, the suffix snapshot and lazy imports
        extract_iocs(p)
    _EVENTS.clear()
    _ACTIVE[0] = True
    try:
        for p in parsed:
            extract_iocs(p)
    finally:
        _ACTIVE[0] = False
    assert _EVENTS == []


def test_extraction_works_with_the_network_switched_off(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network used")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    for v, r in SAMPLES[:10]:
        extract_iocs(parse_email((dataset.samples_path(v) / r["file"]).read_bytes()))
    report = iocs(plain("https://www.example.co.uk/x"))
    assert report.urls[0].host.registered_domain == "example.co.uk"


def test_the_suffix_list_is_the_bundled_snapshot_with_no_updates_or_cache():
    from src import ioc_extractor as mod

    assert mod._EXTRACT.suffix_list_urls == ()
    assert mod._EXTRACT.fallback_to_snapshot is True
    assert mod._EXTRACT._cache.enabled is False


def test_importing_the_extractor_does_not_load_the_dataset_code():
    code = (
        "import sys; sys.path.insert(0, %r); import src.ioc_extractor; "
        "print(sorted(m for m in sys.modules if m in ('src.dataset', 'src.config', 'src.health')))" % str(ROOT)
    )
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, cwd=str(ROOT), check=True)
    assert out.stdout.strip() == "[]"


def test_output_is_identical_whatever_the_label_files_say(tmp_path, monkeypatch):
    before = {}
    for v, r in SAMPLES:
        before[r["sample_id"]] = json.dumps(extract_iocs(parse_email((dataset.samples_path(v) / r["file"]).read_bytes())).to_dict(), sort_keys=True)
    scrambled = tmp_path / "labels.json"
    scrambled.write_text(json.dumps({"samples": []}))
    monkeypatch.setattr(dataset, "labels_path", lambda version="v2": scrambled)
    for v, r in SAMPLES:
        now = json.dumps(extract_iocs(parse_email((dataset.samples_path(v) / r["file"]).read_bytes())).to_dict(), sort_keys=True)
        assert now == before[r["sample_id"]]


# ----- static checks and documentation -------------------------------------------------------------

ALLOWED_IMPORTS = {"__future__", "html", "ipaddress", "re", "time", "dataclasses", "html.parser", "tldextract", ".email_parser"}
BANNED_TOKENS = (
    "open(", "subprocess", "socket", "import os", "from os", "pathlib", "urllib", "requests", "urlopen",
    "eval(", "exec(", "__import__", "pickle", "shutil", "tempfile", "ctypes", "gethostbyname",
    "src.dataset", "labels", "verdict", "split(\"ham", "resolve(",
)


def _code() -> str:
    text = SRC.read_text(encoding="utf-8")
    text = re.sub(r'""".*?"""', "", text, flags=re.S)
    return "\n".join(line.split("  #")[0] for line in text.splitlines())


def test_only_allowed_modules_are_imported():
    imported = set(re.findall(r"^\s*(?:import|from)\s+([\w.]+)", SRC.read_text(encoding="utf-8"), flags=re.M))
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS


def test_no_banned_tokens_in_the_source():
    code = _code()
    assert [t for t in BANNED_TOKENS if t in code] == []


def test_documented_limits_match_the_code():
    doc = (ROOT / "docs" / "indicators.md").read_text(encoding="utf-8")
    table = dict(re.findall(r"^\|\s*`(max_\w+)`\s*\|\s*([\d_.,]+)\s*\|", doc, flags=re.M))
    fields = asdict(DEFAULT_LIMITS)
    assert set(table) == set(fields)
    for name, value in fields.items():
        assert float(table[name].replace(",", "").replace("_", "")) == float(value), name


# ----- gaps found by the deliberate-breakage check --------------------------

def test_an_upper_case_scheme_is_recorded_in_lower_case():
    [url] = iocs(plain("go HTTPS://Evil.example/x now")).urls
    assert url.scheme == "https"
    assert url.host.host == "evil.example"


def test_an_address_the_parser_marked_invalid_is_not_an_indicator():
    report = iocs(plain("hi", HEAD.replace("you@example.net", "you@example.net, not-an-address")))
    assert report.email_addresses
    assert all("not-an-address" not in e.address for e in report.email_addresses)
    assert {e.address for e in report.email_addresses} >= {"sam@example.org", "you@example.net"}


def _with_attachment(name: str) -> bytes:
    return (
        HEAD + 'Content-Type: multipart/mixed; boundary="B"\n\n--B\n'
        'Content-Type: text/plain\n\nbody\n--B\n'
        f'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="{name}"\n\n'
        "data\n--B--\n"
    ).encode()


@pytest.mark.parametrize("name", ["invoice.exe.", "invoice.exe ", "invoice.exe. ."])
def test_trailing_dots_and_spaces_do_not_hide_a_risky_extension(name):
    [att] = iocs(_with_attachment(name)).attachments
    assert att.risky_extension is True
    assert att.extension == ".exe"
    assert "risky_attachment_name" in iocs(_with_attachment(name)).findings


def test_a_link_inside_an_html_comment_is_still_an_indicator():
    report = iocs(html_mail("<p>hi</p><!-- https://hidden.example/x -->"))
    assert [u.host.host for u in report.urls] == ["hidden.example"]
    assert report.urls[0].sources == ("html:text",)


def test_anchor_text_is_read_with_its_whitespace_trimmed():
    report = iocs(html_mail('<a href="https://real.example/x">\n   https://shown.example/p\t </a>'))
    [pair] = report.link_pairs
    assert pair.text == "https://shown.example/p"
    assert pair.href_host == "real.example"
    assert pair.text_host == "shown.example"
    assert pair.mismatch is True


def test_if_the_html_reader_fails_the_source_is_still_scanned_as_text(monkeypatch):
    from src import ioc_extractor as mod

    def boom(self, data):
        raise RuntimeError("parser failure")

    monkeypatch.setattr(mod._Collector, "feed", boom)
    report = iocs(html_mail("<p>see https://fallback.example/a</p>"))
    assert "html_parse_error" in report.limits_hit
    assert [u.host.host for u in report.urls] == ["fallback.example"]
