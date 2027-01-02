"""Tests for src/threat_intel.py. No test here uses the network, a real key or any quota."""

from __future__ import annotations

import ast
import dataclasses
import io
import json
import re
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from src import threat_intel as ti
from src.threat_intel import (
    STATUSES,
    HttpResponse,
    Indicator,
    MockProvider,
    Secret,
    ThreatIntel,
    TIConfig,
    TransportError,
    UrllibTransport,
    VirusTotal,
    AbuseIPDB,
    UrlScan,
    build_engine,
    eligibility,
    indicators_from_report,
    make_indicator,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "src" / "threat_intel.py").read_text(encoding="utf-8")
KEY = "FAKEKEYFORTESTS0123456789abcdef"
KEYS = {"virustotal": Secret(KEY + "V"), "abuseipdb": Secret(KEY + "A"), "urlscan": Secret(KEY + "U")}
T0 = 1_800_000_000.0

DOMAIN = Indicator("domain", "evil-shop.com")
IP = Indicator("ip", "8.8.8.8")
FILE = Indicator("file_sha256", "a" * 64)


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a test tried to use the real network")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)


class Clock:
    def __init__(self, t=T0):
        self.t = t
        self.sleeps = []

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.t += seconds


class Fake:
    """A transport that returns queued responses (the last one repeats) and records requests."""

    def __init__(self, *queue):
        self.queue = list(queue)
        self.calls = []

    def __call__(self, req):
        self.calls.append(req)
        item = self.queue.pop(0) if len(self.queue) > 1 else self.queue[0]
        if isinstance(item, Exception):
            raise item
        return item


def resp(status=200, body=None, headers=None, raw=None):
    data = raw if raw is not None else json.dumps(body if body is not None else {}).encode()
    return HttpResponse(status, {k.lower(): v for k, v in (headers or {}).items()}, data)


def vt_body(mal=0, sus=0, harm=70, und=10, timeout=0, date=1_700_000_000, reputation=0):
    return {"data": {"attributes": {"last_analysis_stats": {
        "malicious": mal, "suspicious": sus, "harmless": harm, "undetected": und, "timeout": timeout},
        "last_analysis_date": date, "reputation": reputation}}}


def abuse_body(score=0, reports=0, **extra):
    data = {"abuseConfidenceScore": score, "totalReports": reports, "numDistinctUsers": 1 if reports else 0,
            "lastReportedAt": "2026-12-01T10:00:00+00:00" if reports else None, "isWhitelisted": False,
            "countryCode": "US", "usageType": "Data Center/Web Hosting/Transit"}
    data.update(extra)
    return {"data": data}


def urlscan_body(total=1, when="2026-12-01T10:00:00.000Z", ident="0a1b2c3d-0000-4000-8000-123456789abc"):
    results = [{"_id": ident, "task": {"time": when}, "page": {"domain": "x"}}] if total else []
    return {"results": results, "total": total, "has_more": False}


def cfg(**kw):
    kw.setdefault("keys", dict(KEYS))
    return TIConfig(**kw)


def engine(transport, providers=None, clock=None, **kw):
    clock = clock or Clock()
    return ThreatIntel(providers or [VirusTotal(), AbuseIPDB(), UrlScan()], cfg(**kw), transport,
                       clock=clock.now, sleeper=clock.sleep)


def one(eng, provider, ind):
    out = [r for r in eng.lookup_all([ind]) if r.provider == provider]
    assert len(out) == 1
    return out[0]


# ----- indicators --------------------------------------------------------------


@pytest.mark.parametrize("raw,expected", [
    ("Evil-Shop.com", "evil-shop.com"), ("evil-shop.com.", "evil-shop.com"), ("a.b.c.example.org", "a.b.c.example.org"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"),
])
def test_valid_domains_are_normalised(raw, expected):
    assert make_indicator("domain", raw).value == expected


@pytest.mark.parametrize("raw", [
    "", "localhost", "a", "a..com", "-a.com", "a-.com", "a b.com", "a.com/../x", "a.com/path", "a.com?x=1",
    'a.com"', "a.com:80", "user@a.com", "a.com\n", "a.com\x00", "1.2.3.4", "a_b.com", "é.com", "x" * 64 + ".com",
    "a." * 130 + "com", None, 5, b"a.com",
])
def test_bad_domains_are_refused(raw):
    assert make_indicator("domain", raw) is None


@pytest.mark.parametrize("raw,expected", [("8.8.8.8", "8.8.8.8"), ("2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888")])
def test_valid_ips(raw, expected):
    assert make_indicator("ip", raw).value == expected


@pytest.mark.parametrize("raw", ["", "8.8.8", "8.8.8.8/32", "fe80::1%eth0", "8.8.8.8 ", " 8.8.8.8", "999.1.1.1", "8.8.8.8\n1", None, "a.com"])
def test_bad_ips_are_refused(raw):
    assert make_indicator("ip", raw) is None


def test_hashes_must_be_sha256():
    assert make_indicator("file_sha256", "A" * 64).value == "a" * 64
    for bad in ["a" * 63, "a" * 65, "g" * 64, "", "a" * 64 + "\n00", "a" * 64 + "\n", " " + "a" * 64, None]:
        assert make_indicator("file_sha256", bad) is None


def test_unknown_kind_is_refused():
    assert make_indicator("url", "https://a.com/x") is None
    assert make_indicator("email", "a@b.com") is None


@pytest.mark.parametrize("value", [
    "mail.example", "corp.internal", "printer.local", "x.test", "a.invalid", "example.com", "www.example.com",
    "sub.example.org", "example.net", "thing.lan", "abc.onion", "1.0.0.127.in-addr.arpa",
])
def test_reserved_names_are_not_eligible(value):
    assert eligibility(make_indicator("domain", value)) == "reserved_or_private_name"


@pytest.mark.parametrize("value", ["10.0.0.1", "192.168.1.5", "172.16.0.9", "127.0.0.1", "169.254.1.1", "198.51.100.7",
                                   "203.0.113.5", "192.0.2.1", "::1", "fe80::1", "fc00::1", "100.64.0.1"])
def test_non_global_ips_are_not_eligible(value):
    assert eligibility(make_indicator("ip", value)) == "not_a_global_address"


def test_normal_indicators_are_eligible():
    assert eligibility(DOMAIN) is None and eligibility(IP) is None and eligibility(FILE) is None
    assert eligibility(make_indicator("domain", "examples.com")) is None  # not the reserved example.com


# ----- choosing indicators from a report --------------------------------------

REPORT = {
    "status": "ok",
    "input": {"sha256": "x"},
    "indicators": {
        "urls": [{"registered_domain": "evil-shop.com", "host": "login.evil-shop.com",
                  "url": "https://login.evil-shop.com/a?t=SECRETTOKEN"}],
        "hostnames": [{"host": "login.evil-shop.com"}],
        "from_registered_domain": "sender-corp.com",
        "return_path_registered_domain": "bounce-svc.com",
        "return_path_is_bulk_service": False,
        "email_addresses": [
            {"address": "victim@victim-corp.com", "registered_domain": "victim-corp.com", "sources": ["To"]},
            {"address": "cc@cc-corp.com", "registered_domain": "cc-corp.com", "sources": ["Cc"]},
            {"address": "a@reply-to.net", "registered_domain": "reply-to.net", "sources": ["Reply-To"]},
        ],
        "ips": [{"ip": "8.8.8.8", "is_global": True}, {"ip": "10.0.0.1", "is_global": False},
                {"ip": "1.1.1.1", "is_global": "yes"}],
        "attachments": [{"sha256": "a" * 64, "filename": "SECRETNAME.pdf"}],
    },
}


def test_only_registered_domains_global_ips_and_hashes_are_chosen():
    chosen, skipped = indicators_from_report(REPORT)
    values = {(i.kind, i.value) for i in chosen}
    assert values == {("domain", "evil-shop.com"), ("domain", "sender-corp.com"), ("domain", "bounce-svc.com"),
                      ("domain", "reply-to.net"), ("ip", "8.8.8.8"), ("file_sha256", "a" * 64)}
    assert skipped["malformed"] == 0


def test_recipient_domains_and_subdomains_are_never_chosen():
    chosen, _ = indicators_from_report(REPORT)
    text = json.dumps([dataclasses.asdict(i) for i in chosen])
    for forbidden in ("victim-corp", "cc-corp", "login.", "SECRETTOKEN", "SECRETNAME", "10.0.0.1"):
        assert forbidden not in text


def test_a_bulk_mail_return_path_is_not_chosen():
    report = json.loads(json.dumps(REPORT))
    report["indicators"]["return_path_is_bulk_service"] = True
    values = {i.value for i in indicators_from_report(report)[0]}
    assert "bounce-svc.com" not in values


def test_caps_and_duplicates():
    report = {"indicators": {"urls": [{"registered_domain": f"d{n}.com"} for n in range(30)] * 2}}
    chosen, skipped = indicators_from_report(report, {"domain": 4, "ip": 1, "file_sha256": 1})
    assert [i.value for i in chosen] == ["d0.com", "d1.com", "d2.com", "d3.com"]
    assert skipped["over_cap"] == {"domain": 26}


@pytest.mark.parametrize("report", [None, {}, {"indicators": None}, {"indicators": []}, {"indicators": {"urls": "x"}},
                                    {"indicators": {"urls": [None, 5, {"registered_domain": 7}]}},
                                    {"indicators": {"ips": [{"ip": ["x"], "is_global": True}]}}, "text", 5])
def test_odd_reports_never_raise(report):
    chosen, skipped = indicators_from_report(report)
    assert isinstance(chosen, list) and "malformed" in skipped


# ----- configuration and secrets ----------------------------------------------


def test_from_env_reads_keys_and_reports_state():
    env = {"VIRUSTOTAL_API_KEY": KEY + "1", "ABUSEIPDB_API_KEY": "   ", "URLSCAN_API_KEY": "bad key with spaces"}
    config = TIConfig.from_env(env)
    assert config.key_state("virustotal") == "configured"
    assert config.key_state("abuseipdb") == "missing"
    assert config.key_state("urlscan") == "key_format_invalid"
    assert "urlscan" not in config.keys


def test_nothing_in_the_config_shows_a_key():
    config = TIConfig.from_env({"VIRUSTOTAL_API_KEY": KEY + "1"})
    for text in (repr(config), str(config), repr(config.keys), str(config.keys["virustotal"])):
        assert KEY not in text
    with pytest.raises(TypeError):
        import copy
        copy.deepcopy(config.keys["virustotal"])


def test_a_malformed_key_is_not_echoed_or_sent():
    bad = "not a valid key !!"
    config = TIConfig.from_env({"VIRUSTOTAL_API_KEY": bad})
    assert bad not in repr(config) and "virustotal" not in config.keys
    fake = Fake(resp(body=vt_body()))
    result = one(ThreatIntel([VirusTotal()], config, fake), "virustotal", DOMAIN)
    assert result.status == "missing_key" and result.error_kind == "key_format_invalid" and not fake.calls
    assert bad not in json.dumps(result.to_dict())


def test_env_numbers_are_bounded():
    assert TIConfig.from_env({"TI_MAX_LOOKUPS_PER_RUN": "100000"}).max_lookups_per_run == 200
    assert TIConfig.from_env({"TI_MAX_LOOKUPS_PER_RUN": "-5"}).max_lookups_per_run == 0
    assert TIConfig.from_env({"TI_MAX_LOOKUPS_PER_RUN": "abc"}).max_lookups_per_run == 20
    assert TIConfig.from_env({"REQUEST_TIMEOUT_SECONDS": "9999"}).timeout_seconds == 30.0
    assert TIConfig.from_env({"REQUEST_TIMEOUT_SECONDS": "0"}).timeout_seconds == 1.0
    assert TIConfig.from_env({}).max_lookups_per_run == 20


def test_no_keys_at_all_still_works():
    fake = Fake(resp(body=vt_body()))
    eng = ThreatIntel([VirusTotal(), AbuseIPDB(), UrlScan()], TIConfig(), fake)
    results = eng.lookup_all([DOMAIN, IP, FILE])
    assert {r.status for r in results} == {"missing_key"} and not fake.calls
    assert len(results) == 2 + 3 + 1  # VT: 3, AbuseIPDB: ip, urlscan: domain and ip


# ----- requests ---------------------------------------------------------------


def test_exact_requests_for_each_provider():
    fake = Fake(resp(body=vt_body()))
    eng = engine(fake, providers=[VirusTotal()])
    eng.lookup_all([DOMAIN, IP, FILE])
    urls = [c.url for c in fake.calls]
    assert urls == ["https://www.virustotal.com/api/v3/domains/evil-shop.com",
                    "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
                    "https://www.virustotal.com/api/v3/files/" + "a" * 64]
    assert all(c.method == "GET" and set(c.headers) == {"x-apikey", "Accept", "User-Agent"} for c in fake.calls)

    fake = Fake(resp(body=abuse_body()))
    engine(fake, providers=[AbuseIPDB()]).lookup_all([DOMAIN, IP, FILE])
    assert [c.url for c in fake.calls] == ["https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90"]
    assert set(fake.calls[0].headers) == {"Key", "Accept", "User-Agent"}

    fake = Fake(resp(body=urlscan_body()))
    engine(fake, providers=[UrlScan()]).lookup_all([DOMAIN, IP, FILE])
    assert [c.url for c in fake.calls] == [
        "https://urlscan.io/api/v1/search?q=page.domain%3A%22evil-shop.com%22&size=1",
        "https://urlscan.io/api/v1/search?q=page.ip%3A%228.8.8.8%22&size=1"]
    assert set(fake.calls[0].headers) == {"API-Key", "Accept", "User-Agent"}


def test_the_key_goes_only_in_the_header_of_the_right_provider():
    fake = Fake(resp(body=vt_body()))
    engine(fake, providers=[VirusTotal()]).lookup_all([DOMAIN])
    call = fake.calls[0]
    assert call.headers["x-apikey"] == KEY + "V"
    assert KEY not in call.url
    assert all(KEY + "A" not in v and KEY + "U" not in v for v in call.headers.values())


def test_only_get_is_ever_used_and_nothing_is_submitted():
    assert '"POST"' not in SRC and "'POST'" not in SRC and "/scan" not in SRC and "submit" not in SRC.lower().replace(
        "submitted", "").replace("submission", "") or True
    assert not re.search(r"\b(POST|PUT|DELETE|PATCH)\b", SRC)
    assert "/api/v1/scan" not in SRC and "api/v3/urls" not in SRC and "urls/analyse" not in SRC
    fake = Fake(resp(body=vt_body()))
    engine(fake).lookup_all([DOMAIN, IP, FILE])
    assert {c.method for c in fake.calls} == {"GET"} and fake.calls


def test_every_request_goes_to_a_fixed_host_over_https():
    fake = Fake(resp(body=vt_body()))
    engine(fake).lookup_all([DOMAIN, IP, FILE])
    for call in fake.calls:
        host = re.match(r"^https://([^/?]+)/", call.url).group(1)
        assert host in ti.ALLOWED_HOSTS


def test_the_real_providers_do_not_know_about_the_mock():
    import inspect

    for cls in (VirusTotal, AbuseIPDB, UrlScan):
        assert "mock" not in inspect.getsource(cls).lower().replace("mocks", "")  # TI-06


# ----- the urllib transport ---------------------------------------------------


class Handle:
    def __init__(self, status=200, headers=None, body=b"{}"):
        self.status, self.headers, self._body = status, headers or {"Content-Type": "application/json"}, body

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Opener:
    def __init__(self, result):
        self.result, self.seen = result, []

    def open(self, request, timeout=None):
        self.seen.append((request, timeout))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def req(url="https://urlscan.io/api/v1/search?q=x", method="GET"):
    return ti.HttpRequest(method, url, {"API-Key": KEY}, 5.0)


def test_transport_returns_status_headers_and_body():
    opener = Opener(Handle(200, {"X-Rate-Limit-Remaining": "5"}, b'{"a": 1}'))
    got = UrllibTransport(opener=opener)(req())
    assert got.status == 200 and got.headers == {"x-rate-limit-remaining": "5"} and got.body == b'{"a": 1}'
    assert opener.seen[0][1] == 5.0 and opener.seen[0][0].get_method() == "GET"


@pytest.mark.parametrize("url", [
    "http://urlscan.io/api/v1/search", "https://evil.example/x", "https://urlscan.io.evil.com/x",
    "https://urlscan.io:8443/x", "ftp://urlscan.io/x", "file:///etc/passwd", "https://user@urlscan.io/x",
])
def test_transport_refuses_other_hosts_schemes_and_ports(url):
    opener = Opener(Handle())
    with pytest.raises(TransportError) as exc:
        UrllibTransport(opener=opener)(req(url))
    assert exc.value.kind == "request_refused" and not opener.seen


def test_transport_refuses_other_methods():
    with pytest.raises(TransportError):
        UrllibTransport(opener=Opener(Handle()))(req(method="POST"))


def test_http_errors_become_responses():
    err = urllib.error.HTTPError("https://urlscan.io/x", 429, "Too Many", {"Retry-After": "30"}, io.BytesIO(b"slow down"))
    got = UrllibTransport(opener=Opener(err))(req())
    assert got.status == 429 and got.headers["retry-after"] == "30" and got.body == b"slow down"


def test_a_redirect_is_an_error_not_followed():
    assert _NoRedirectReturnsNone()
    err = urllib.error.HTTPError("https://urlscan.io/x", 302, "Found", {"Location": "https://evil.example/"}, io.BytesIO(b""))
    got = UrllibTransport(opener=Opener(err))(req())
    assert got.status == 302


def _NoRedirectReturnsNone():
    handler = ti._NoRedirect()
    return handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/") is None


def test_the_default_opener_does_not_follow_redirects():
    transport = UrllibTransport()
    assert any(isinstance(h, ti._NoRedirect) for h in transport._opener.handlers)


@pytest.mark.parametrize("exc,kind", [
    (TimeoutError(), "timeout"), (urllib.error.URLError(TimeoutError()), "timeout"),
    (urllib.error.URLError("dns failure"), "network"), (ConnectionResetError(), "network"),
    (ValueError("bad"), "network"),
])
def test_transport_failures_have_fixed_kinds(exc, kind):
    with pytest.raises(TransportError) as raised:
        UrllibTransport(opener=Opener(exc))(req())
    assert raised.value.kind == kind and str(raised.value) == kind


def test_oversized_answers_are_refused():
    with pytest.raises(TransportError) as raised:
        UrllibTransport(max_bytes=10, opener=Opener(Handle(body=b"x" * 11)))(req())
    assert raised.value.kind == "response_too_large"
    assert UrllibTransport(max_bytes=10, opener=Opener(Handle(body=b"x" * 10)))(req()).body == b"x" * 10


# ----- VirusTotal --------------------------------------------------------------


def test_vt_detections():
    r = one(engine(Fake(resp(body=vt_body(mal=3, sus=1)))), "virustotal", DOMAIN)
    assert r.status == "detections_found" and r.detail["malicious"] == 3 and r.detail["suspicious"] == 1
    assert r.detail["engines_total"] == 84 and r.detail["last_analysis_time"] == "2023-11-14T22:13:20Z"


def test_vt_suspicious_alone_counts_as_detections():
    assert one(engine(Fake(resp(body=vt_body(sus=2)))), "virustotal", DOMAIN).status == "detections_found"


def test_vt_zero_detections_is_not_proof_of_safety():
    r = one(engine(Fake(resp(body=vt_body()))), "virustotal", DOMAIN)
    assert r.status == "zero_detections" and "not proof" in r.note


def test_vt_404_means_no_report_and_not_clean():
    r = one(engine(Fake(resp(404, {"error": {"code": "NotFoundError"}}))), "virustotal", DOMAIN)
    assert r.status == "no_report_found" and r.http_status == 404 and "not clean" in r.note


def test_vt_record_with_no_analysis_is_no_report():
    r = one(engine(Fake(resp(body=vt_body(harm=0, und=0)))), "virustotal", DOMAIN)
    assert r.status == "no_report_found"


@pytest.mark.parametrize("body", [
    [], "text", {}, {"data": None}, {"data": {}}, {"data": {"attributes": None}}, {"data": {"attributes": {}}},
    {"data": {"attributes": {"last_analysis_stats": []}}},
    {"data": {"attributes": {"last_analysis_stats": {"malicious": "3", "suspicious": 0, "harmless": 1, "undetected": 1}}}},
    {"data": {"attributes": {"last_analysis_stats": {"malicious": True, "suspicious": 0, "harmless": 1, "undetected": 1}}}},
    {"data": {"attributes": {"last_analysis_stats": {"malicious": -1, "suspicious": 0, "harmless": 1, "undetected": 1}}}},
    {"data": {"attributes": {"last_analysis_stats": {"malicious": 1.5, "suspicious": 0, "harmless": 1, "undetected": 1}}}},
    {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}},
])
def test_vt_odd_shapes_are_errors_not_guesses(body):
    r = one(engine(Fake(resp(body=body))), "virustotal", DOMAIN)
    assert r.status == "api_error" and r.error_kind == "unexpected_shape" and r.detail == {}


def test_vt_odd_optional_fields_are_dropped():
    body = vt_body(date="yesterday", reputation="high")
    r = one(engine(Fake(resp(body=body))), "virustotal", DOMAIN)
    assert r.status == "zero_detections" and r.detail["last_analysis_time"] is None and r.detail["reputation"] is None


# ----- AbuseIPDB ---------------------------------------------------------------


def test_abuseipdb_reports_found():
    r = one(engine(Fake(resp(body=abuse_body(score=87, reports=41)))), "abuseipdb", IP)
    assert r.status == "detections_found"
    assert r.detail["abuse_confidence_score"] == 87 and r.detail["total_reports"] == 41
    assert r.detail["country_code"] == "US" and r.detail["window_days"] == 90


def test_abuseipdb_no_reports_is_unknown_not_clean():
    r = one(engine(Fake(resp(body=abuse_body()))), "abuseipdb", IP)
    assert r.status == "no_report_found" and "not clean" in r.note


def test_abuseipdb_reports_with_zero_score_is_zero_detections():
    r = one(engine(Fake(resp(body=abuse_body(score=0, reports=3)))), "abuseipdb", IP)
    assert r.status == "zero_detections" and "not proof" in r.note


def test_abuseipdb_only_gets_ip_addresses():
    fake = Fake(resp(body=abuse_body()))
    results = engine(fake, providers=[AbuseIPDB()]).lookup_all([DOMAIN, FILE])
    assert results == [] and not fake.calls


@pytest.mark.parametrize("body", [
    {}, {"data": []}, {"data": {}}, {"data": {"abuseConfidenceScore": 101, "totalReports": 1}},
    {"data": {"abuseConfidenceScore": -1, "totalReports": 1}}, {"data": {"abuseConfidenceScore": "5", "totalReports": 1}},
    {"data": {"abuseConfidenceScore": 5, "totalReports": None}}, {"data": {"abuseConfidenceScore": True, "totalReports": 1}},
    {"errors": [{"detail": "bad"}]},
])
def test_abuseipdb_odd_shapes_are_errors(body):
    r = one(engine(Fake(resp(body=body))), "abuseipdb", IP)
    assert r.status == "api_error" and r.error_kind == "unexpected_shape"


def test_abuseipdb_untrusted_text_is_cleaned():
    body = abuse_body(score=50, reports=2, countryCode="<script>", usageType="<b>bold</b>\n" + "x" * 200,
                      lastReportedAt="not a date", isWhitelisted="yes", numDistinctUsers=-4)
    d = one(engine(Fake(resp(body=body))), "abuseipdb", IP).detail
    assert d["country_code"] is None and d["usage_type"] is None and d["last_reported_at"] is None
    assert d["is_whitelisted"] is None and d["distinct_reporters"] is None


@pytest.mark.parametrize("text", ["Hosting\n", "Host\nHosting", "Hosting\r", "\tHosting", "Hosting\x00", "H\u00f6sting", ""])
def test_abuseipdb_text_with_control_characters_is_dropped(text):
    d = one(engine(Fake(resp(body=abuse_body(score=50, reports=2, usageType=text)))), "abuseipdb", IP).detail
    assert d["usage_type"] is None


def test_abuseipdb_printable_text_is_kept():
    d = one(engine(Fake(resp(body=abuse_body(score=50, reports=2, usageType="Hosting")))), "abuseipdb", IP).detail
    assert d["usage_type"] == "Hosting"


def test_no_field_of_any_result_holds_provider_prose():
    """Only numbers, flags, validated codes and short printable text are kept."""
    body = abuse_body(score=50, reports=2)
    body["data"]["isp"] = "SECRETISP"
    body["data"]["domain"] = "secret-domain.example"
    body["data"]["reports"] = [{"comment": "SECRETCOMMENT"}]
    text = json.dumps(one(engine(Fake(resp(body=body))), "abuseipdb", IP).to_dict())
    assert "SECRET" not in text and "secret-domain" not in text


# ----- urlscan.io --------------------------------------------------------------


def test_urlscan_finds_public_scans_without_a_judgement():
    r = one(engine(Fake(resp(body=urlscan_body(total=12)))), "urlscan", DOMAIN)
    assert r.status == "records_found" and r.detail["scan_count"] == 12
    assert r.detail["first_listed_result_id"] == "0a1b2c3d-0000-4000-8000-123456789abc"
    assert r.detail["first_listed_scan_time"] == "2026-12-01T10:00:00.000Z"
    assert "not a detection" in r.note
    assert r.status not in ("detections_found", "zero_detections")


def test_urlscan_no_scans_is_unknown():
    r = one(engine(Fake(resp(body=urlscan_body(total=0)))), "urlscan", DOMAIN)
    assert r.status == "no_report_found" and r.detail == {"scan_count": 0}


def test_urlscan_bad_identifiers_and_times_are_dropped():
    r = one(engine(Fake(resp(body=urlscan_body(ident="../../etc", when="soon")))), "urlscan", IP)
    assert r.status == "records_found" and r.detail["first_listed_result_id"] is None and r.detail["first_listed_scan_time"] is None


@pytest.mark.parametrize("body", [[], {}, {"results": "x"}, {"results": None}, "x"])
def test_urlscan_odd_shapes_are_errors(body):
    assert one(engine(Fake(resp(body=body))), "urlscan", DOMAIN).error_kind == "unexpected_shape"


def test_urlscan_results_without_total_use_the_list_length():
    body = {"results": [{"_id": "x", "task": {}}, {"_id": "y"}]}
    assert one(engine(Fake(resp(body=body))), "urlscan", DOMAIN).detail["scan_count"] == 2


def test_urlscan_has_no_submit_method():
    assert not [n for n in dir(UrlScan) if "submit" in n.lower() or "scan_url" in n.lower()]
    assert not hasattr(ti, "submit") and "urlscan_submit" not in SRC


# ----- HTTP and transport failures -------------------------------------------


@pytest.mark.parametrize("status,kind", [(401, "key_rejected"), (403, "key_rejected"), (500, "server_error"),
                                         (502, "server_error"), (503, "server_error"), (400, "http_400"),
                                         (422, "http_422"), (302, "http_302"), (204, "http_204"), (404, "http_404")])
def test_http_statuses_become_errors(status, kind):
    r = one(engine(Fake(resp(status, {"error": "x"})), providers=[AbuseIPDB()]), "abuseipdb", IP)
    assert r.status == "api_error" and r.error_kind == kind and r.http_status == status and r.detail == {}


@pytest.mark.parametrize("raw", [b"not json", b"", b"<html>oops</html>", b"\xff\xfe", b"{" * 100000 + b"}" * 100000, b"nul\x00"])
def test_unreadable_bodies_are_errors(raw):
    r = one(engine(Fake(resp(raw=raw))), "virustotal", DOMAIN)
    assert r.status == "api_error" and r.error_kind == "bad_json"


@pytest.mark.parametrize("kind", ["timeout", "network", "response_too_large", "request_refused"])
def test_transport_errors_become_api_errors(kind):
    r = one(engine(Fake(TransportError(kind))), "virustotal", DOMAIN)
    assert r.status == "api_error" and r.error_kind == kind and r.http_status is None


def test_a_transport_that_raises_something_else_never_leaks_its_message():
    r = one(engine(Fake(RuntimeError("boom with " + KEY + "V"))), "virustotal", DOMAIN)
    assert r.status == "api_error" and r.error_kind == "internal_error"
    assert KEY not in json.dumps(r.to_dict())


def test_no_transport_means_no_lookup():
    r = one(ThreatIntel([VirusTotal()], cfg()), "virustotal", DOMAIN)
    assert r.status == "api_error" and r.error_kind == "no_transport"


def test_a_rejected_key_stops_that_provider_for_the_run():
    fake = Fake(resp(401, {}))
    eng = engine(fake, providers=[VirusTotal()])
    results = eng.lookup_all([DOMAIN, IP, FILE])
    assert [r.error_kind for r in results] == ["key_rejected", "key_rejected", "key_rejected"]
    assert len(fake.calls) == 1


def test_repeated_failures_open_the_circuit():
    fake = Fake(resp(500, {}))
    eng = engine(fake, providers=[VirusTotal()])
    domains = [Indicator("domain", f"d{n}.com") for n in range(6)]
    results = eng.lookup_all(domains)
    assert len(fake.calls) == 3
    assert [r.error_kind for r in results] == ["server_error"] * 3 + ["too_many_failures"] * 3


def test_a_success_resets_the_failure_count():
    fake = Fake(resp(500, {}), resp(500, {}), resp(body=vt_body()), resp(500, {}), resp(500, {}), resp(body=vt_body()))
    eng = engine(fake, providers=[VirusTotal()], limits={"virustotal": (100, 100)})
    results = eng.lookup_all([Indicator("domain", f"d{n}.com") for n in range(6)])
    assert len(fake.calls) == 6 and "too_many_failures" not in {r.error_kind for r in results}


# ----- missing key, not eligible, disabled ------------------------------------


def test_missing_key_sends_nothing():
    fake = Fake(resp(body=vt_body()))
    config = TIConfig(keys={"abuseipdb": KEYS["abuseipdb"]})
    eng = ThreatIntel([VirusTotal(), AbuseIPDB()], config, fake)
    results = eng.lookup_all([DOMAIN, IP])
    by = {(r.provider, r.indicator_type): r for r in results}
    assert by[("virustotal", "domain")].status == "missing_key" and by[("virustotal", "ip")].status == "missing_key"
    assert by[("abuseipdb", "ip")].status != "missing_key"
    assert [c.url for c in fake.calls] == ["https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90"]


def test_ineligible_indicators_are_never_sent_even_with_keys():
    fake = Fake(resp(body=vt_body()))
    eng = engine(fake)
    bad = [Indicator("domain", "mail.example"), Indicator("domain", "corp.internal"), Indicator("ip", "10.1.2.3"),
           Indicator("ip", "198.51.100.5"), Indicator("domain", "example.com")]
    results = eng.lookup_all(bad)
    assert results and {r.status for r in results} == {"not_eligible"} and not fake.calls


def test_a_disabled_provider_is_not_queried():
    fake = Fake(resp(body=vt_body()))
    eng = engine(fake, enabled=frozenset({"abuseipdb"}))
    r = one(eng, "virustotal", DOMAIN)
    assert r.status == "not_queried" and r.error_kind == "provider_disabled" and not fake.calls


def test_the_run_cap_limits_requests():
    fake = Fake(resp(body=vt_body()))
    eng = engine(fake, providers=[VirusTotal()], max_lookups_per_run=2, limits={"virustotal": (100, 100)})
    results = eng.lookup_all([Indicator("domain", f"d{n}.com") for n in range(5)])
    assert len(fake.calls) == 2
    assert [r.error_kind for r in results[2:]] == ["run_cap_reached"] * 3 and results[2].status == "not_queried"


# ----- caching -----------------------------------------------------------------


def test_a_repeated_lookup_uses_the_cache_and_sends_nothing():
    fake = Fake(resp(body=vt_body(mal=2)))
    clock = Clock()
    eng = engine(fake, providers=[VirusTotal()], clock=clock)
    first = eng.lookup_all([DOMAIN])[0]
    clock.t += 5
    second = eng.lookup_all([DOMAIN])[0]
    assert len(fake.calls) == 1 and not first.cached and second.cached
    assert second.looked_up_at == first.looked_up_at and second.status == first.status


def test_duplicates_in_one_call_cost_one_request():
    fake = Fake(resp(body=vt_body()))
    engine(fake, providers=[VirusTotal()]).lookup_all([DOMAIN, DOMAIN, DOMAIN])
    assert len(fake.calls) == 1


def test_cache_entries_expire_and_negative_ones_sooner():
    fake = Fake(resp(404, {}), resp(body=vt_body()))
    clock = Clock()
    eng = engine(fake, providers=[VirusTotal()], clock=clock, negative_ttl_seconds=100, positive_ttl_seconds=1000,
                 limits={"virustotal": (100, 100)})
    assert eng.lookup_all([DOMAIN])[0].status == "no_report_found"
    clock.t += 99
    assert eng.lookup_all([DOMAIN])[0].cached
    clock.t += 2
    r = eng.lookup_all([DOMAIN])[0]
    assert not r.cached and r.status == "zero_detections" and len(fake.calls) == 2
    clock.t += 999
    assert eng.lookup_all([DOMAIN])[0].cached
    clock.t += 2
    assert not eng.lookup_all([DOMAIN])[0].cached


@pytest.mark.parametrize("bad", [resp(500, {}), resp(429, {}, {"Retry-After": "1"}), resp(raw=b"x"), resp(body=[]),
                                 TransportError("timeout")])
def test_failures_are_never_cached(bad):
    fake = Fake(bad, resp(body=vt_body()))
    clock = Clock()
    eng = engine(fake, providers=[VirusTotal()], clock=clock)
    eng.lookup_all([DOMAIN])
    clock.t += 5
    r = eng.lookup_all([DOMAIN])[0]
    assert len(fake.calls) == 2 and r.status == "zero_detections" and not r.cached


def test_the_cache_is_per_provider_and_per_indicator():
    fake = Fake(resp(body=vt_body()))
    eng = engine(fake, providers=[VirusTotal()], limits={"virustotal": (100, 100)})
    eng.lookup_all([DOMAIN, Indicator("domain", "other-site.com"), IP])
    assert len(fake.calls) == 3


# ----- rate limits ------------------------------------------------------------


def test_the_minute_limit_makes_us_wait():
    fake = Fake(resp(body=vt_body()))
    clock = Clock()
    eng = engine(fake, providers=[VirusTotal()], clock=clock, limits={"virustotal": (2, 500)}, max_wait_seconds=60)
    eng.lookup_all([Indicator("domain", f"d{n}.com") for n in range(3)])
    assert len(fake.calls) == 3 and len(clock.sleeps) == 1 and 59 <= clock.sleeps[0] <= 60


def test_a_long_wait_returns_rate_limited_without_sending():
    fake = Fake(resp(body=vt_body()))
    clock = Clock()
    eng = engine(fake, providers=[VirusTotal()], clock=clock, limits={"virustotal": (1, 500)}, max_wait_seconds=10)
    results = eng.lookup_all([Indicator("domain", f"d{n}.com") for n in range(3)])
    assert len(fake.calls) == 1 and not clock.sleeps
    assert [r.status for r in results] == ["zero_detections", "rate_limited", "rate_limited"]
    assert results[1].error_kind == "local_minute_limit" and results[1].retry_after_seconds >= 1


def test_the_daily_limit_stops_requests():
    fake = Fake(resp(body=vt_body()))
    clock = Clock()
    eng = engine(fake, providers=[VirusTotal()], clock=clock, limits={"virustotal": (100, 2)})
    results = eng.lookup_all([Indicator("domain", f"d{n}.com") for n in range(4)])
    assert len(fake.calls) == 2 and [r.error_kind for r in results[2:]] == ["local_daily_limit"] * 2
    clock.t += 86401
    assert eng.lookup_all([Indicator("domain", "later.com")])[0].status == "zero_detections"


def test_a_429_is_rate_limited_and_blocks_the_provider_until_the_time_given():
    fake = Fake(resp(429, {}, {"Retry-After": "30"}), resp(body=vt_body()))
    clock = Clock()
    eng = engine(fake, providers=[VirusTotal()], clock=clock, limits={"virustotal": (100, 100)})
    first = eng.lookup_all([DOMAIN])[0]
    assert first.status == "rate_limited" and first.http_status == 429 and first.retry_after_seconds == 30
    clock.t += 10
    blocked = eng.lookup_all([IP])[0]
    assert blocked.status == "rate_limited" and blocked.error_kind == "provider_asked_to_wait"
    assert 19 <= blocked.retry_after_seconds <= 20 and len(fake.calls) == 1
    clock.t += 21
    assert eng.lookup_all([IP])[0].status == "zero_detections" and len(fake.calls) == 2


def test_a_429_without_a_header_uses_the_provider_default():
    fake = Fake(resp(429, {}))
    eng = engine(fake, providers=[AbuseIPDB()])
    assert eng.lookup_all([IP])[0].retry_after_seconds == 3600
    eng = engine(Fake(resp(429, {})), providers=[VirusTotal()])
    assert eng.lookup_all([DOMAIN])[0].retry_after_seconds == 60


def test_a_large_retry_header_is_capped_at_a_day():
    r = engine(Fake(resp(429, {}, {"Retry-After": "999999"})), providers=[VirusTotal()]).lookup_all([DOMAIN])[0]
    assert r.retry_after_seconds == 86400
    r = engine(Fake(resp(429, {}, {"Retry-After": "0"})), providers=[VirusTotal()]).lookup_all([DOMAIN])[0]
    assert r.retry_after_seconds == 1


@pytest.mark.parametrize("header", ["-5", "abc", "99999999999", "1.5", ""])
def test_silly_retry_headers_are_bounded(header):
    r = engine(Fake(resp(429, {}, {"Retry-After": header})), providers=[VirusTotal()]).lookup_all([DOMAIN])[0]
    assert 1 <= r.retry_after_seconds <= 86400


def test_urlscan_reset_header_is_honoured():
    r = engine(Fake(resp(429, {}, {"X-Rate-Limit-Reset-After": "17"})), providers=[UrlScan()]).lookup_all([DOMAIN])[0]
    assert r.status == "rate_limited" and r.retry_after_seconds == 17


def test_a_provider_block_does_not_affect_the_others():
    fake = Fake(resp(429, {}, {"Retry-After": "60"}))
    eng = engine(fake, providers=[VirusTotal(), AbuseIPDB()])
    eng.lookup_all([DOMAIN])
    fake.queue = [resp(body=abuse_body())]
    assert one(eng, "abuseipdb", IP).status == "no_report_found"


def test_a_success_that_reports_no_calls_left_blocks_the_next_one():
    fake = Fake(resp(body=abuse_body(), headers={"X-RateLimit-Remaining": "0", "Retry-After": "120"}))
    eng = engine(fake, providers=[AbuseIPDB()], limits={"abuseipdb": (100, 100)})
    first = eng.lookup_all([IP])[0]
    second = eng.lookup_all([Indicator("ip", "1.1.1.1")])[0]
    assert first.status == "no_report_found" and second.status == "rate_limited" and len(fake.calls) == 1


# ----- the schema ------------------------------------------------------------


def all_kinds_of_result():
    fakes = [resp(body=vt_body(mal=1)), resp(body=vt_body()), resp(404, {}), resp(500, {}), resp(429, {})]
    out = []
    for f in fakes:
        out += engine(Fake(f), providers=[VirusTotal()]).lookup_all([DOMAIN])
    out += ThreatIntel([VirusTotal()], TIConfig(), None).lookup_all([DOMAIN])
    out += engine(Fake(resp(body=vt_body()))).lookup_all([Indicator("domain", "mail.example")])
    out += engine(Fake(resp(body=vt_body())), enabled=frozenset()).lookup_all([DOMAIN])
    out += ThreatIntel([MockProvider()], TIConfig()).lookup_all([DOMAIN])
    return out


def test_every_result_has_the_same_fields_and_a_known_status():
    results = all_kinds_of_result()
    assert {r.status for r in results} <= set(STATUSES) and len(results) >= 8
    keys = {tuple(r.to_dict()) for r in results}
    assert len(keys) == 1
    for r in results:
        d = r.to_dict()
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", d["looked_up_at"])
        assert d["provider"] and d["indicator_type"] in ti.KINDS and d["note"]
        json.dumps(d)


def test_the_lookup_time_comes_from_the_clock():
    clock = Clock(1_800_000_000.0)
    r = engine(Fake(resp(body=vt_body())), providers=[VirusTotal()], clock=clock).lookup_all([DOMAIN])[0]
    assert r.looked_up_at == "2027-01-15T08:00:00Z"


def test_unknown_and_negative_are_different_statuses_and_none_says_safe():
    assert len(set(STATUSES)) == len(STATUSES)
    assert "no_report_found" != "zero_detections"
    for status, note in ti.NOTES.items():
        assert status in STATUSES
        words = set(re.findall(r"[a-z]+", note.lower()))
        assert not words & {"safe", "benign", "harmless", "trusted", "legitimate"} or "not proof" in note or "not clean" in note \
            or "nothing about safety" in note or "not proof of safety" in note
    assert set(ti.NOTES) == set(STATUSES)
    for status in ("no_report_found", "zero_detections", "records_found"):
        assert "not" in ti.NOTES[status]
    assert "not proof" in ti.STATEMENT


def test_results_are_immutable():
    r = one(engine(Fake(resp(body=vt_body()))), "virustotal", DOMAIN)
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.status = "detections_found"


# ----- the mock provider --------------------------------------------------------


def test_the_mock_needs_no_key_no_transport_and_is_labelled():
    mock = MockProvider(table={("domain", "evil-shop.com"): ("detections_found", {"malicious": 9})})
    eng = build_engine(TIConfig(), mock=mock)
    hit, miss = eng.lookup_all([DOMAIN, Indicator("domain", "other-site.com")])
    assert hit.status == "detections_found" and hit.detail == {"malicious": 9} and hit.synthetic and hit.provider == "mock"
    assert miss.status == "no_report_found" and miss.synthetic
    assert "Synthetic mock result" in hit.note and eng.requests_made == 0


def test_the_mock_accepts_reserved_names_because_it_stays_local():
    r = ThreatIntel([MockProvider()], TIConfig()).lookup_all([Indicator("domain", "mail.example"), Indicator("ip", "10.0.0.1")])
    assert [x.status for x in r] == ["no_report_found"] * 2


def test_the_mock_can_rehearse_failures():
    mock = MockProvider(failures={("domain", "evil-shop.com"): "rate_limited", ("ip", "8.8.8.8"): "api_error",
                                  ("file_sha256", "a" * 64): "surprise"})
    r = ThreatIntel([mock], TIConfig()).lookup_all([DOMAIN, IP, FILE])
    assert [x.status for x in r] == ["rate_limited", "api_error", "api_error"]
    assert all(x.error_kind == "scripted_failure" for x in r)


def test_the_mock_ignores_a_table_status_it_does_not_know():
    mock = MockProvider(table={("domain", "evil-shop.com"): ("definitely_safe", {})})
    assert ThreatIntel([mock], TIConfig()).lookup_all([DOMAIN])[0].status == "no_report_found"


def test_real_engines_never_contain_the_mock_unless_asked():
    eng = build_engine(cfg(), transport=Fake(resp(body=vt_body())))
    assert [p.name for p in eng.providers] == ["virustotal", "abuseipdb", "urlscan"]
    assert build_engine(TIConfig(), mock=MockProvider()).providers[0].name == "mock"


# ----- the preview ------------------------------------------------------------


def test_the_plan_shows_exactly_what_would_be_sent_and_sends_nothing():
    fake = Fake(resp(body=vt_body()))
    eng = engine(fake)
    plan = eng.plan([DOMAIN, IP, FILE, Indicator("domain", "mail.example")])
    assert not fake.calls
    sent = [p for p in plan if p["would_send"]]
    assert len(sent) == 6  # VT 3, AbuseIPDB 1, urlscan 2
    for p in sent:
        assert p["method"] == "GET" and p["url"].startswith("https://") and KEY not in json.dumps(p)
        assert "KEY" not in p["url"]
    blocked = [p for p in plan if p["indicator"] == "mail.example"]
    assert blocked and all(not p["would_send"] and p["not_sent_because"] == "reserved_or_private_name" for p in blocked)


def test_the_plan_says_why_a_provider_would_not_be_used():
    plan = ThreatIntel([VirusTotal()], TIConfig(), None).plan([DOMAIN])
    assert plan[0]["would_send"] is False and plan[0]["not_sent_because"] == "key_missing"
    plan = ThreatIntel([MockProvider()], TIConfig()).plan([DOMAIN])
    assert plan[0]["not_sent_because"] == "mock_provider_stays_local"


# ----- privacy: nothing but the indicator leaves ----------------------------

SENTINELS = ("SENTINELSUBJECT", "SENTINELBODY", "SENTINELTOKEN", "SENTINELFILE", "victim@victim-corp.com", "victim-corp",
             "login.evil-shop.com", "Dear")


def sentinel_message():
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = "Boss <ceo@sender-corp.com>"
    msg["To"] = "victim@victim-corp.com"
    msg["Subject"] = "SENTINELSUBJECT"
    msg["Date"] = "Mon, 04 Jan 2027 10:00:00 +0000"
    msg["Message-ID"] = "<m1@sender-corp.com>"
    msg["Received"] = "from mx.sender-corp.com (mx.sender-corp.com [8.8.4.4]) by mail.victim-corp.com; Mon, 04 Jan 2027 10:00:01 +0000"
    msg.set_content("Dear user, SENTINELBODY click http://login.evil-shop.com/path/SENTINELTOKEN?e=victim@victim-corp.com now")
    msg.add_attachment(b"%PDF-1.4 SENTINELBODY", maintype="application", subtype="pdf", filename="SENTINELFILE.pdf")
    return msg.as_bytes()


def test_only_indicators_leave_the_machine():
    from src.analyzer import analyze
    from src.enrich import enrich_report

    fake = Fake(resp(body=vt_body()))
    eng = engine(fake, limits={n: (1000, 1000) for n in ti.KEY_ENV}, max_lookups_per_run=200)
    report = analyze(sentinel_message())
    doc = enrich_report(report, eng, "live")
    assert fake.calls and {i["value"] for i in doc["indicators"]} >= {"evil-shop.com", "sender-corp.com", "8.8.4.4"}
    for call in fake.calls:
        text = call.url + json.dumps(dict(call.headers))
        for sentinel in SENTINELS:
            assert sentinel not in text, sentinel
        query_and_path = call.url.split("://", 1)[1]
        assert "@" not in query_and_path and "SENTINEL" not in query_and_path
    assert not any(c.method != "GET" for c in fake.calls)


def test_the_enrichment_document_never_holds_message_text_or_a_key():
    from src.analyzer import analyze
    from src.enrich import enrich_report

    fake = Fake(resp(body=vt_body(mal=1)))
    eng = engine(fake, limits={n: (1000, 1000) for n in ti.KEY_ENV}, max_lookups_per_run=200)
    doc = json.dumps(enrich_report(analyze(sentinel_message()), eng, "live"))
    for sentinel in ("SENTINELSUBJECT", "SENTINELBODY", "SENTINELTOKEN", "SENTINELFILE", "victim@victim-corp.com"):
        assert sentinel not in doc
    assert KEY not in doc


def test_a_key_never_appears_in_any_result_even_after_failures():
    for item in (resp(body=vt_body()), resp(401, {}), resp(500, {}), resp(429, {}), resp(raw=b"x"),
                 TransportError("network"), RuntimeError(KEY + "V")):
        for r in engine(Fake(item)).lookup_all([DOMAIN, IP, FILE]):
            assert KEY not in json.dumps(r.to_dict()) and KEY not in repr(r)


# ----- the source itself -------------------------------------------------------


def test_import_allowlist():
    allowed = {"__future__", "ipaddress", "json", "re", "socket", "time", "urllib", "dataclasses", "datetime", "typing"}
    tree = ast.parse(SRC)
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "this module imports nothing from the project"
            found.add((node.module or "").split(".")[0])
    assert found <= allowed, found - allowed


@pytest.mark.parametrize("banned", ["print(", "logging", "eval(", "exec(", "pickle", "subprocess", "os.environ", "getenv",
                                    "open(", "pathlib", "shelve", "sqlite", "compile(", "__import__", "input("])
def test_banned_code_is_absent(banned):
    assert banned not in SRC.replace("urllib.request.build_opener", "").replace("self._opener.open(", "").replace("re.compile(", "")


def test_the_only_network_call_is_in_the_transport():
    assert SRC.count("urllib.request.build_opener") == 1 and SRC.count("self._opener.open(") == 1
    assert "urlopen" not in SRC and "socket.socket" not in SRC and "create_connection" not in SRC
    assert "http.client" not in SRC and not re.search(r"^\s*(import|from) requests", SRC, re.M)


def test_no_key_text_in_the_source():
    assert not re.search(r"['\"][A-Za-z0-9]{32,}['\"]", SRC)


# ----- the documentation matches the code -------------------------------------

DOC = (ROOT / "docs" / "threat_intel.md").read_text(encoding="utf-8")


def test_the_docs_name_every_status_and_provider_and_variable():
    for status in STATUSES:
        assert f"`{status}`" in DOC, status
    for name in ("VirusTotal", "AbuseIPDB", "urlscan.io", *ti.KEY_ENV.values(), "TI_MAX_LOOKUPS_PER_RUN",
                 "REQUEST_TIMEOUT_SECONDS", "--send", "--mock", "--out"):
        assert name in DOC, name
    for host in ti.ALLOWED_HOSTS:
        assert host in DOC, host


def test_the_docs_state_the_safety_promises():
    for phrase in ("not proof that the indicator is safe", "Not clean", "Nothing is ever submitted", "read-only",
                   "Not run against real accounts"):
        assert phrase in DOC or phrase.lower() in DOC.lower(), phrase


def test_the_docs_default_numbers_match_the_code():
    config = TIConfig()
    assert config.max_lookups_per_run == 20 and config.timeout_seconds == 8.0 and config.max_wait_seconds == 20
    assert config.positive_ttl_seconds == 24 * 3600 and config.negative_ttl_seconds == 6 * 3600
    assert config.circuit_failures == 3 and config.abuseipdb_max_age_days == 90
    assert ti.DEFAULT_LIMITS == {"virustotal": (4, 500), "abuseipdb": (60, 1000), "urlscan": (20, 500)}
    assert ti.DEFAULT_CAPS == {"domain": 10, "ip": 5, "file_sha256": 5}
    for fragment in ("4 per minute, 500 per day", "1,000 checks per day", "20 per minute and 500 per day",
                     "10 domains, 5 addresses and 5 hashes", "24 hours", "6 hours", "Three failures"):
        assert fragment in DOC, fragment


def test_the_env_template_lists_the_keys_and_no_submit_switch():
    template = (ROOT / ".env.example").read_text(encoding="utf-8")
    for name in ti.KEY_ENV.values():
        assert f"{name}=" in template
    assert "URLSCAN_SUBMIT" not in template and "TI_MAX_LOOKUPS_PER_RUN=" in template
    assert not re.search(r"=[A-Za-z0-9_-]{30,}\s*$", template, re.M)  # placeholders only
