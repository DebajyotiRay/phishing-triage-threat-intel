"""Threat-intelligence enrichment (Phase 5): VirusTotal, AbuseIPDB and urlscan.io.

What this module does, and what it refuses to do (SEC-07, SEC-08, TI-01..TI-07):

- It looks up three kinds of indicator: a registered domain name, a global IP
  address and the SHA-256 of an attachment. Nothing else is ever sent: no
  message text, no subject, no e-mail address, no full link, no attachment bytes.
- Every request is a GET to a fixed provider host over HTTPS with no redirects.
  There is no code that submits anything for scanning (urlscan.io is read-only,
  TI-02).
- A provider without a key is never contacted. With no keys at all the tool
  still works and every lookup says ``missing_key``.
- A result says what the provider returned and never more. A missing report is
  "unknown", a zero-detection report is "zero detections", and neither is
  proof that an indicator is safe (TI-04).
- Every provider answer is untrusted input: it is size-limited, parsed as JSON,
  type-checked field by field, and only a few numbers and validated short
  strings are kept. The raw answer is never stored or shown.
- Keys live in environment variables, are held in an object that hides them, and
  are sent only in a request header. They never appear in a result, a message or
  a representation.
- The network is reached through one small object (the transport) that a test
  replaces, so automated tests use no network, no key and no quota (TI-06).

This module reads no files and keeps no state on disk. Its cache and its rate
counters live in memory for one run.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, Mapping

# ----- vocabulary -------------------------------------------------------------

KINDS = ("domain", "ip", "file_sha256")

#: Every status a lookup can end in. None of them means "safe".
STATUSES = (
    "no_report_found",  # the provider has no record: unknown, not clean
    "zero_detections",  # a record exists and nothing flags it: not proof of safety
    "detections_found",  # the provider reports detections or abuse reports
    "records_found",  # urlscan.io only: public scans exist; no judgement is made
    "api_error",  # the request failed or the answer was unusable (see error_kind)
    "rate_limited",  # the provider, or our own limit, says wait
    "missing_key",  # no usable key is configured, so nothing was sent
    "not_eligible",  # the indicator may not be sent to a public service
    "not_queried",  # skipped on purpose (provider disabled, run cap reached)
)

STATEMENT = (
    "Each result is what one outside service said about one indicator at the time shown. "
    "'no_report_found' means unknown. 'zero_detections' means nothing was flagged in that service's data "
    "and is not proof that an indicator is safe. One service is not a verdict."
)

NOTES = {
    "no_report_found": "The provider has no record of this indicator. That means unknown, not clean.",
    "zero_detections": "Zero detections in this provider's data at lookup time. This is not proof of safety.",
    "detections_found": "The provider reports detections or abuse reports. One provider is not a verdict.",
    "records_found": "Public scans of this name exist at urlscan.io. A scan existing is not a detection and says "
    "nothing about safety.",
    "api_error": "The lookup failed or the answer could not be used. Nothing is known from this provider.",
    "rate_limited": "The provider's limit, or this tool's own limit, stopped the lookup. Nothing is known yet.",
    "missing_key": "No usable key is configured for this provider, so nothing was sent.",
    "not_eligible": "This indicator is not sent to public services.",
    "not_queried": "This lookup was skipped on purpose. Nothing is known from this provider.",
}

ALLOWED_HOSTS = frozenset({"www.virustotal.com", "api.abuseipdb.com", "urlscan.io"})
USER_AGENT = "phishing-triage-threat-intel/0.1 (portfolio project, read-only lookups)"

# ----- small helpers ----------------------------------------------------------

_LABEL = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_KEY_FORMAT = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
_PRINTABLE = re.compile(r"^[ -~]{1,80}$")

# Names that are reserved or private by design; they are never sent to a public service.
_RESERVED_SUFFIXES = (
    "example", "test", "invalid", "localhost", "local", "internal", "lan", "home", "corp", "onion", "arpa",
)
_RESERVED_DOMAINS = ("example.com", "example.net", "example.org")


def _utc_iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_int(value: object, low: int = 0, high: int = 10**9) -> int | None:
    """An int in range. Booleans, floats and strings are not accepted."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if low <= value <= high else None


def _clean_iso(value: object) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool) and 946684800 <= value <= 4102444800:
        return _utc_iso(value)
    if isinstance(value, str) and len(value) <= 40 and _ISO.fullmatch(value):
        return value
    return None


def _clean_text(value: object) -> str | None:
    return value if isinstance(value, str) and _PRINTABLE.fullmatch(value) else None


def _retry_seconds(headers: Mapping[str, str], default: int | None = None) -> int | None:
    for name in ("retry-after", "x-rate-limit-reset-after"):
        raw = headers.get(name, "")
        if raw.isdigit() and len(raw) <= 6:
            return max(1, min(int(raw), 86400))
    return default


def _remaining_is_zero(headers: Mapping[str, str]) -> bool:
    return any(headers.get(n, "").strip() == "0" for n in ("x-ratelimit-remaining", "x-rate-limit-remaining"))


def defang(kind: str, value: str) -> str:
    return value.replace(".", "[.]") if kind in ("domain", "ip") else value


# ----- indicators -------------------------------------------------------------


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str

    @property
    def defanged(self) -> str:
        return defang(self.kind, self.value)


def make_indicator(kind: str, raw: object) -> Indicator | None:
    """A validated, normalised indicator, or None. Strict on purpose: the value goes into a URL."""
    if not isinstance(raw, str) or not raw or len(raw) > 260:
        return None
    if kind == "domain":
        value = raw.lower().rstrip(".")
        labels = value.split(".")
        if len(value) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
            return None
        if labels[-1].isdigit():  # "1.2.3.4" is an address, not a name
            return None
        return Indicator("domain", value)
    if kind == "ip":
        if "%" in raw:  # a scope id has no meaning outside this machine
            return None
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            return None
        return Indicator("ip", str(address))
    if kind == "file_sha256":
        value = raw.lower()
        return Indicator("file_sha256", value) if _SHA256.fullmatch(value) else None
    return None


def eligibility(indicator: Indicator) -> str | None:
    """None if the indicator may be sent to a public service, else the reason it may not."""
    if indicator.kind == "ip":
        return None if ipaddress.ip_address(indicator.value).is_global else "not_a_global_address"
    if indicator.kind == "domain":
        value = indicator.value
        if value.rsplit(".", 1)[-1] in _RESERVED_SUFFIXES:
            return "reserved_or_private_name"
        if any(value == d or value.endswith("." + d) for d in _RESERVED_DOMAINS):
            return "reserved_or_private_name"
    return None


#: Report fields that carry an address we are willing to look up (never To or Cc).
_SENDER_SOURCES = frozenset({"From", "Reply-To", "Return-Path", "Sender"})
DEFAULT_CAPS = {"domain": 10, "ip": 5, "file_sha256": 5}


def indicators_from_report(report: Mapping, caps: Mapping[str, int] = DEFAULT_CAPS) -> tuple[list[Indicator], dict]:
    """Pick the indicators worth looking up from a triage report.

    Only registered domains of link hosts and of the sender-side addresses, global IPs from the
    Received headers, and attachment SHA-256 values. Never a full link, a host name with a
    subdomain, a recipient address or its domain.
    """
    ind = report.get("indicators") if isinstance(report, Mapping) else None
    if not isinstance(ind, Mapping):
        return [], {"malformed": 0, "over_cap": {}}
    found: dict[str, list[Indicator]] = {k: [] for k in KINDS}
    seen: set[tuple[str, str]] = set()
    malformed = 0

    def add(kind: str, raw: object) -> None:
        nonlocal malformed
        made = make_indicator(kind, raw)
        if made is None:
            if raw not in (None, ""):
                malformed += 1
            return
        if (made.kind, made.value) not in seen:
            seen.add((made.kind, made.value))
            found[kind].append(made)

    for u in ind.get("urls") or []:
        if isinstance(u, Mapping):
            add("domain", u.get("registered_domain"))
    add("domain", ind.get("from_registered_domain"))
    if not ind.get("return_path_is_bulk_service"):
        add("domain", ind.get("return_path_registered_domain"))
    for e in ind.get("email_addresses") or []:
        if isinstance(e, Mapping) and _SENDER_SOURCES & set(e.get("sources") or []):
            add("domain", e.get("registered_domain"))
    for ip in ind.get("ips") or []:
        if isinstance(ip, Mapping) and ip.get("is_global") is True:
            add("ip", ip.get("ip"))
    for a in ind.get("attachments") or []:
        if isinstance(a, Mapping):
            add("file_sha256", a.get("sha256"))

    chosen: list[Indicator] = []
    over_cap: dict[str, int] = {}
    for kind in KINDS:
        limit = max(0, int(caps.get(kind, 0)))
        chosen.extend(found[kind][:limit])
        if len(found[kind]) > limit:
            over_cap[kind] = len(found[kind]) - limit
    return chosen, {"malformed": malformed, "over_cap": over_cap}


# ----- secrets and configuration ---------------------------------------------


class Secret:
    """Holds a key. Its representation and its string form hide it."""

    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(<hidden>)"

    __str__ = __repr__

    def __reduce__(self):  # a copy must not carry the value by accident
        raise TypeError("Secret cannot be copied")


KEY_ENV = {"virustotal": "VIRUSTOTAL_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY", "urlscan": "URLSCAN_API_KEY"}

#: (requests per minute, requests per day). VirusTotal's public API is 4 per minute and 500 per day;
#: AbuseIPDB's free plan is 1,000 checks per day. urlscan.io's quotas differ by account, so the numbers
#: here are cautious defaults; the provider's own headers and 429 answers always win.
DEFAULT_LIMITS = {"virustotal": (4, 500), "abuseipdb": (60, 1000), "urlscan": (20, 500)}


@dataclass(frozen=True)
class TIConfig:
    keys: Mapping[str, Secret] = field(default_factory=dict, repr=False)
    key_problems: Mapping[str, str] = field(default_factory=dict)
    enabled: frozenset = frozenset(KEY_ENV)
    timeout_seconds: float = 8.0
    max_response_bytes: int = 1_000_000
    max_lookups_per_run: int = 20
    positive_ttl_seconds: int = 24 * 3600
    negative_ttl_seconds: int = 6 * 3600
    limits: Mapping[str, tuple[int, int]] = field(default_factory=lambda: dict(DEFAULT_LIMITS))
    max_wait_seconds: float = 20.0
    abuseipdb_max_age_days: int = 90
    circuit_failures: int = 3

    @classmethod
    def from_env(cls, environ: Mapping[str, str]) -> "TIConfig":
        """Read keys from an environment mapping. A malformed key is not used and not echoed."""
        keys: dict[str, Secret] = {}
        problems: dict[str, str] = {}
        for provider, env_name in KEY_ENV.items():
            raw = (environ.get(env_name) or "").strip()
            if not raw:
                continue
            if _KEY_FORMAT.fullmatch(raw):
                keys[provider] = Secret(raw)
            else:
                problems[provider] = "key_format_invalid"
        try:
            cap = int((environ.get("TI_MAX_LOOKUPS_PER_RUN") or "").strip() or 20)
        except ValueError:
            cap = 20
        try:
            timeout = float((environ.get("REQUEST_TIMEOUT_SECONDS") or "").strip() or 8)
        except ValueError:
            timeout = 8.0
        return cls(
            keys=keys,
            key_problems=problems,
            max_lookups_per_run=max(0, min(cap, 200)),
            timeout_seconds=max(1.0, min(timeout, 30.0)),
        )

    def key_state(self, provider: str) -> str:
        if provider in self.keys:
            return "configured"
        return self.key_problems.get(provider, "missing")


# ----- transport --------------------------------------------------------------


@dataclass(frozen=True)
class HttpRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    timeout: float


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]  # lower-case names
    body: bytes


class TransportError(Exception):
    """A transport failure. Only a fixed kind is kept, never the underlying message."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


Transport = Callable[[HttpRequest], HttpResponse]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None  # a redirect is surfaced as an error and never followed


def _read_limited(handle, limit: int) -> bytes:
    data = handle.read(limit + 1)
    if len(data) > limit:
        raise TransportError("response_too_large")
    return data


class UrllibTransport:
    """The only code here that touches the network. HTTPS to three fixed hosts, no redirects."""

    def __init__(self, max_bytes: int = 1_000_000, opener=None):
        self._max = max_bytes
        self._opener = opener if opener is not None else urllib.request.build_opener(_NoRedirect)

    def __call__(self, req: HttpRequest) -> HttpResponse:
        parts = urllib.parse.urlsplit(req.url)
        if req.method != "GET" or parts.scheme != "https" or parts.netloc not in ALLOWED_HOSTS:
            raise TransportError("request_refused")
        request = urllib.request.Request(req.url, headers=dict(req.headers), method="GET")
        try:
            with self._opener.open(request, timeout=req.timeout) as handle:
                return HttpResponse(int(handle.status), _lower(handle.headers), _read_limited(handle, self._max))
        except urllib.error.HTTPError as exc:
            try:
                body = _read_limited(exc, self._max)
            except (TransportError, OSError):
                body = b""
            return HttpResponse(int(exc.code), _lower(exc.headers), body)
        except TransportError:
            raise
        except (TimeoutError, socket.timeout):
            raise TransportError("timeout") from None
        except urllib.error.URLError as exc:
            raise TransportError("timeout" if isinstance(exc.reason, (TimeoutError, socket.timeout)) else "network") from None
        except (OSError, ValueError):
            raise TransportError("network") from None


def _lower(headers) -> dict[str, str]:
    try:
        return {str(k).lower(): str(v) for k, v in headers.items()}
    except AttributeError:
        return {}


# ----- results ----------------------------------------------------------------


@dataclass(frozen=True)
class LookupResult:
    provider: str
    indicator_type: str
    indicator: str
    status: str
    looked_up_at: str
    cached: bool = False
    synthetic: bool = False
    detail: Mapping[str, object] = field(default_factory=dict)
    note: str = ""
    http_status: int | None = None
    error_kind: str | None = None
    retry_after_seconds: int | None = None

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "indicator_type": self.indicator_type,
            "indicator": self.indicator,
            "indicator_defanged": defang(self.indicator_type, self.indicator),
            "status": self.status,
            "looked_up_at": self.looked_up_at,
            "cached": self.cached,
            "synthetic": self.synthetic,
            "detail": dict(self.detail),
            "note": self.note,
            "http_status": self.http_status,
            "error_kind": self.error_kind,
            "retry_after_seconds": self.retry_after_seconds,
        }


@dataclass(frozen=True)
class Parsed:
    status: str
    detail: Mapping[str, object]
    note: str = ""


# ----- providers --------------------------------------------------------------


class Provider:
    name = ""
    kinds: frozenset = frozenset()
    network = True
    not_found_means_no_report = False
    default_retry_seconds = 60

    def supports(self, kind: str) -> bool:
        return kind in self.kinds

    def request(self, ind: Indicator, key: str, config: TIConfig) -> HttpRequest:  # pragma: no cover
        raise NotImplementedError

    def parse(self, ind: Indicator, body: object, config: TIConfig) -> Parsed | None:  # pragma: no cover
        raise NotImplementedError


class VirusTotal(Provider):
    name = "virustotal"
    kinds = frozenset({"domain", "ip", "file_sha256"})
    not_found_means_no_report = True
    default_retry_seconds = 60
    _PATH = {"domain": "domains", "ip": "ip_addresses", "file_sha256": "files"}

    def request(self, ind, key, config):
        path = urllib.parse.quote(ind.value, safe=":")
        return HttpRequest(
            "GET",
            f"https://www.virustotal.com/api/v3/{self._PATH[ind.kind]}/{path}",
            {"x-apikey": key, "Accept": "application/json", "User-Agent": USER_AGENT},
            config.timeout_seconds,
        )

    def parse(self, ind, body, config):
        attrs = ((body or {}).get("data") or {}).get("attributes") if isinstance(body, dict) else None
        stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
        if not isinstance(stats, dict):
            return None
        counts = {}
        for name in ("malicious", "suspicious", "harmless", "undetected"):
            value = _clean_int(stats.get(name))
            if value is None:
                return None
            counts[name] = value
        counts["timeout"] = _clean_int(stats.get("timeout", 0)) or 0
        total = sum(counts.values())
        detail = {
            **counts,
            "engines_total": total,
            "last_analysis_time": _clean_iso(attrs.get("last_analysis_date")),
            "reputation": _clean_int(attrs.get("reputation"), -10**6, 10**6),
        }
        if total == 0:
            return Parsed("no_report_found", detail, "A record exists but it has no analysis results yet. Unknown, not clean.")
        if counts["malicious"] + counts["suspicious"] > 0:
            return Parsed("detections_found", detail)
        return Parsed("zero_detections", detail)


class AbuseIPDB(Provider):
    name = "abuseipdb"
    kinds = frozenset({"ip"})
    default_retry_seconds = 3600

    def request(self, ind, key, config):
        query = urllib.parse.urlencode({"ipAddress": ind.value, "maxAgeInDays": config.abuseipdb_max_age_days})
        return HttpRequest(
            "GET",
            f"https://api.abuseipdb.com/api/v2/check?{query}",
            {"Key": key, "Accept": "application/json", "User-Agent": USER_AGENT},
            config.timeout_seconds,
        )

    def parse(self, ind, body, config):
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            return None
        score = _clean_int(data.get("abuseConfidenceScore"), 0, 100)
        reports = _clean_int(data.get("totalReports"))
        if score is None or reports is None:
            return None
        whitelisted = data.get("isWhitelisted")
        country = data.get("countryCode")
        detail = {
            "abuse_confidence_score": score,
            "total_reports": reports,
            "distinct_reporters": _clean_int(data.get("numDistinctUsers")),
            "last_reported_at": _clean_iso(data.get("lastReportedAt")),
            "is_whitelisted": whitelisted if isinstance(whitelisted, bool) else None,
            "country_code": country if isinstance(country, str) and _COUNTRY.fullmatch(country) else None,
            "usage_type": _clean_text(data.get("usageType")),
            "window_days": config.abuseipdb_max_age_days,
        }
        if reports == 0:
            return Parsed(
                "no_report_found", detail,
                f"No abuse reports in the last {config.abuseipdb_max_age_days} days. Unknown, not clean.",
            )
        if score > 0:
            return Parsed("detections_found", detail)
        return Parsed("zero_detections", detail)


class UrlScan(Provider):
    """Read-only: searches existing public scans. It never submits anything (TI-02)."""

    name = "urlscan"
    kinds = frozenset({"domain", "ip"})
    default_retry_seconds = 60

    def request(self, ind, key, config):
        field_name = "page.domain" if ind.kind == "domain" else "page.ip"
        query = urllib.parse.urlencode({"q": f'{field_name}:"{ind.value}"', "size": 1})
        return HttpRequest(
            "GET",
            f"https://urlscan.io/api/v1/search?{query}",
            {"API-Key": key, "Accept": "application/json", "User-Agent": USER_AGENT},
            config.timeout_seconds,
        )

    def parse(self, ind, body, config):
        results = body.get("results") if isinstance(body, dict) else None
        if not isinstance(results, list):
            return None
        total = _clean_int(body.get("total"))
        count = total if total is not None else len(results)
        if count == 0 or not results:
            return Parsed("no_report_found", {"scan_count": 0}, "No public scans found at urlscan.io. Unknown, not clean.")
        first = results[0] if isinstance(results[0], dict) else {}
        task = first.get("task") if isinstance(first.get("task"), dict) else {}
        ident = first.get("_id")
        detail = {
            "scan_count": count,
            "first_listed_scan_time": _clean_iso(task.get("time")),
            "first_listed_result_id": ident if isinstance(ident, str) and _UUID.fullmatch(ident) else None,
        }
        return Parsed("records_found", detail)


class MockProvider(Provider):
    """For tests and sample mode. It never touches the network and every result is labelled synthetic.

    ``table`` maps ``(kind, value)`` to ``(status, detail)``; anything not listed is ``no_report_found``.
    ``failures`` maps ``(kind, value)`` to ``"rate_limited"`` or ``"api_error"`` to rehearse those paths.
    """

    name = "mock"
    kinds = frozenset(KINDS)
    network = False

    def __init__(self, table: Mapping | None = None, failures: Mapping | None = None):
        self.table = dict(table or {})
        self.failures = dict(failures or {})

    def local(self, ind: Indicator) -> Parsed | str:
        key = (ind.kind, ind.value)
        if key in self.failures:
            return self.failures[key]
        status, detail = self.table.get(key, ("no_report_found", {}))
        if status not in ("no_report_found", "zero_detections", "detections_found", "records_found"):
            status = "no_report_found"
        return Parsed(status, dict(detail), "Synthetic mock result, not real intelligence. " + NOTES[status])


REAL_PROVIDERS = (VirusTotal, AbuseIPDB, UrlScan)


# ----- rate limiting ----------------------------------------------------------


class _Limiter:
    def __init__(self, per_minute: int, per_day: int):
        self.per_minute = max(1, per_minute)
        self.per_day = max(1, per_day)
        self.stamps: list[float] = []
        self.day_count = 0
        self.day_start: float | None = None

    def wait_needed(self, now: float) -> float | None:
        """Seconds to wait before one more request, or None if today's quota is used up."""
        if self.day_start is None or now - self.day_start >= 86400:
            self.day_start, self.day_count = now, 0
        if self.day_count >= self.per_day:
            return None
        self.stamps = [t for t in self.stamps if now - t < 60]
        if len(self.stamps) < self.per_minute:
            return 0.0
        return max(0.0, 60 - (now - self.stamps[0]))

    def record(self, now: float) -> None:
        self.stamps.append(now)
        self.day_count += 1


# ----- the engine -------------------------------------------------------------


class ThreatIntel:
    def __init__(
        self,
        providers: Iterable[Provider],
        config: TIConfig,
        transport: Transport | None = None,
        clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
    ):
        self.providers = list(providers)
        self.config = config
        self._transport = transport
        self._clock = clock
        self._sleep = sleeper
        self._cache: dict[tuple[str, str, str], tuple[float, LookupResult]] = {}
        self._limiters: dict[str, _Limiter] = {}
        self._blocked_until: dict[str, float] = {}
        self._failures: dict[str, int] = {}
        self._stopped: dict[str, str] = {}
        self.requests_made = 0

    # -- planning: exactly what would be sent, without sending anything ----------
    def plan(self, indicators: Iterable[Indicator]) -> list[dict]:
        rows = []
        for provider in self.providers:
            for ind in indicators:
                if not provider.supports(ind.kind):
                    continue
                row = {"provider": provider.name, "indicator_type": ind.kind, "indicator": ind.value,
                       "indicator_defanged": ind.defanged}
                if provider.network:
                    reason = eligibility(ind)
                    state = self.config.key_state(provider.name)
                    row["would_send"] = reason is None and state == "configured" and provider.name in self.config.enabled
                    row["not_sent_because"] = reason or (None if state == "configured" else "key_" + state)
                    if reason is None:
                        req = provider.request(ind, "KEY", self.config)
                        row["method"] = req.method
                        row["url"] = req.url
                        row["header_names"] = sorted(req.headers)
                else:
                    row.update({"would_send": False, "not_sent_because": "mock_provider_stays_local"})
                rows.append(row)
        return rows

    # -- lookups --------------------------------------------------------------
    def lookup_all(self, indicators: Iterable[Indicator]) -> list[LookupResult]:
        out: list[LookupResult] = []
        for ind in indicators:
            for provider in self.providers:
                if provider.supports(ind.kind):
                    out.append(self._lookup(provider, ind))
        return out

    def _result(self, provider: Provider, ind: Indicator, status: str, **kw) -> LookupResult:
        note = kw.pop("note", "") or NOTES[status]
        return LookupResult(
            provider=provider.name, indicator_type=ind.kind, indicator=ind.value, status=status,
            looked_up_at=_utc_iso(self._clock()), synthetic=not provider.network, note=note, **kw,
        )

    def _lookup(self, provider: Provider, ind: Indicator) -> LookupResult:
        if not provider.network:
            return self._lookup_mock(provider, ind)
        if provider.name not in self.config.enabled:
            return self._result(provider, ind, "not_queried", error_kind="provider_disabled")
        reason = eligibility(ind)
        if reason:
            return self._result(provider, ind, "not_eligible", error_kind=reason)
        key = self.config.keys.get(provider.name)
        if key is None:
            return self._result(provider, ind, "missing_key", error_kind=self.config.key_state(provider.name))
        if provider.name in self._stopped:
            return self._result(provider, ind, "api_error", error_kind=self._stopped[provider.name])

        cache_key = (provider.name, ind.kind, ind.value)
        now = self._clock()
        hit = self._cache.get(cache_key)
        if hit and hit[0] > now:
            return LookupResult(**{**hit[1].__dict__, "cached": True})

        blocked = self._blocked_until.get(provider.name)
        if blocked is not None and blocked > now:
            return self._result(provider, ind, "rate_limited", error_kind="provider_asked_to_wait",
                                retry_after_seconds=max(1, int(blocked - now)))
        if self.requests_made >= self.config.max_lookups_per_run:
            return self._result(provider, ind, "not_queried", error_kind="run_cap_reached")
        if self._transport is None:
            return self._result(provider, ind, "api_error", error_kind="no_transport")

        per_min, per_day = self.config.limits.get(provider.name, (1, 1))
        limiter = self._limiters.setdefault(provider.name, _Limiter(per_min, per_day))
        wait = limiter.wait_needed(now)
        if wait is None:
            return self._result(provider, ind, "rate_limited", error_kind="local_daily_limit")
        if wait > self.config.max_wait_seconds:
            return self._result(provider, ind, "rate_limited", error_kind="local_minute_limit",
                                retry_after_seconds=int(wait) + 1)
        if wait > 0:
            self._sleep(wait)
        limiter.record(self._clock())
        self.requests_made += 1

        result = self._fetch(provider, ind, key.reveal())
        if result.status in ("no_report_found", "zero_detections", "detections_found", "records_found"):
            ttl = self.config.negative_ttl_seconds if result.status == "no_report_found" else self.config.positive_ttl_seconds
            self._cache[cache_key] = (self._clock() + ttl, result)
            self._failures[provider.name] = 0
        elif result.status == "api_error":
            self._failures[provider.name] = self._failures.get(provider.name, 0) + 1
            if result.error_kind == "key_rejected":
                self._stopped[provider.name] = "key_rejected"
            elif self._failures[provider.name] >= self.config.circuit_failures:
                self._stopped[provider.name] = "too_many_failures"
        return result

    def _fetch(self, provider: Provider, ind: Indicator, key: str) -> LookupResult:
        try:
            response = self._transport(provider.request(ind, key, self.config))
        except TransportError as exc:
            return self._result(provider, ind, "api_error", error_kind=exc.kind)
        except Exception:  # a misbehaving transport must not leak its message, which could hold the key
            return self._result(provider, ind, "api_error", error_kind="internal_error")

        status, headers = response.status, response.headers
        if status == 429 or (status == 200 and _remaining_is_zero(headers)):
            wait = _retry_seconds(headers, provider.default_retry_seconds)
            self._blocked_until[provider.name] = self._clock() + wait
            if status == 429:
                return self._result(provider, ind, "rate_limited", http_status=429, error_kind="provider_429",
                                    retry_after_seconds=wait)
        if status == 404 and provider.not_found_means_no_report:
            return self._result(provider, ind, "no_report_found", http_status=404)
        if status in (401, 403):
            return self._result(provider, ind, "api_error", http_status=status, error_kind="key_rejected")
        if status >= 500:
            return self._result(provider, ind, "api_error", http_status=status, error_kind="server_error")
        if status != 200:
            return self._result(provider, ind, "api_error", http_status=status, error_kind=f"http_{status}")
        try:
            body = json.loads(response.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return self._result(provider, ind, "api_error", http_status=200, error_kind="bad_json")
        parsed = provider.parse(ind, body, self.config)
        if parsed is None:
            return self._result(provider, ind, "api_error", http_status=200, error_kind="unexpected_shape")
        return self._result(provider, ind, parsed.status, http_status=200, detail=parsed.detail,
                            note=parsed.note or NOTES[parsed.status])

    def _lookup_mock(self, provider: MockProvider, ind: Indicator) -> LookupResult:
        outcome = provider.local(ind)
        if isinstance(outcome, str):
            status = outcome if outcome in ("rate_limited", "api_error") else "api_error"
            return self._result(provider, ind, status, error_kind="scripted_failure")
        return self._result(provider, ind, outcome.status, detail=outcome.detail, note=outcome.note)


def build_engine(config: TIConfig, transport: Transport | None = None, mock: MockProvider | None = None, **kw) -> ThreatIntel:
    """Real providers for the ones with keys (or all, so missing keys are reported), or the mock alone."""
    if mock is not None:
        return ThreatIntel([mock], config, None, **kw)
    return ThreatIntel([cls() for cls in REAL_PROVIDERS], config, transport, **kw)
