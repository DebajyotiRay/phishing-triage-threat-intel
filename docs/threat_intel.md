# Threat-intelligence enrichment (Phase 5)

`src/threat_intel.py` looks up indicators from a saved message at three public services and
turns each answer into one plain record. `src/enrich.py` is the command. Requirements: TI-01
to TI-07, SEC-07, SEC-08, SEC-09, SEC-11.

**What you can rely on:** nothing is sent unless you run `--send`; only an indicator is ever sent;
a missing report is "unknown", never "clean"; and a zero-detection report is never described as safe.
**What you cannot rely on:** the live answers themselves. The tests use invented answers shaped like the
providers' documented ones. Nothing here has been run against a real account yet (see "Known gaps").

## What is sent, and what never is

| Sent | Only as | To |
|---|---|---|
| Registered domain of each link, and of the sender-side addresses (From, Reply-To, Return-Path, Sender) | a domain name such as `evil-shop.com` | VirusTotal, urlscan.io |
| Global IP addresses from the `Received` headers | an address | VirusTotal, AbuseIPDB, urlscan.io |
| SHA-256 of each attachment | the hash, never the file | VirusTotal |

Never sent: message text, subject, any e-mail address, recipient or copied-in domains, full links or
link paths (they can hold a per-recipient token), host names with a sub-domain, file names, attachment
bytes. Private, reserved and documentation names and addresses (`.example`, `.internal`, `10.x.x.x`,
`198.51.100.x`, and so on) are never sent either, which is why no synthetic sample can reach a provider.
At most 10 domains, 5 addresses and 5 hashes are chosen per message; the rest are counted in `skipped`.

The providers still learn the indicator you ask about and from which key. Two limits of the selection:
the `Received` chain can contain your own mail gateway's address, and a sender domain may be a shared
service. Read the preview first.

## Setup (optional: the tool works with no keys)

Every key is optional. With none, each lookup says `missing_key` and nothing is sent.

1. Make one free account at each service you want: VirusTotal, AbuseIPDB, urlscan.io. Use one account
   per service; the terms forbid making several to get around limits.
2. Copy each account's API key from its profile or API page.
3. In the project folder copy `.env.example` to `.env` yourself and paste the keys into it, on the lines
   `VIRUSTOTAL_API_KEY=`, `ABUSEIPDB_API_KEY=`, `URLSCAN_API_KEY=`. `.env` is git-ignored. Do not paste a
   key into a chat, an issue, a screenshot or a commit.
4. Check: `python -m src.enrich data\samples\synthetic_v2\syn-1002.eml` shows each provider as
   `configured`, `missing` or `key_format_invalid`. It shows the state only, never the key. A key with
   spaces or other odd characters is not used and is not sent anywhere.

## Commands

| Command | What it does |
|---|---|
| `python -m src.enrich a.eml` | **Preview** (the default). Lists the chosen indicators and exactly which request each provider would get (method, address, header names). Sends nothing. |
| `python -m src.enrich a.eml --mock` | Offline. Every result comes from the mock provider and is labelled `synthetic: true`; with no table it answers `no_report_found` for everything. No keys, no network. |
| `python -m src.enrich a.eml --send` | Real read-only lookups, only at providers with a valid key. |
| `--out DIR` | Write `<sha256>.enrich.json` files. Several inputs need `--out`. |

The inputs are read as bytes, never from `data/raw`. Exit codes: 0 done, 1 an input could not be
analysed (no lookups are made for it), 2 the command line or a path was refused.

Settings (environment variables or `.env`): `TI_MAX_LOOKUPS_PER_RUN` (default 20, at most 200 requests
per run), `REQUEST_TIMEOUT_SECONDS` (default 8 here, limited to 1 to 30).

## Providers

Endpoints and limits checked in the providers' public documentation on 2027-01-02.

| Provider | Request (always GET over HTTPS, no redirects followed) | Key header | Free limits used as defaults |
|---|---|---|---|
| VirusTotal | `/api/v3/domains/{domain}`, `/api/v3/ip_addresses/{ip}`, `/api/v3/files/{sha256}` on `www.virustotal.com` | `x-apikey` | 4 per minute, 500 per day; public API is for non-commercial use |
| AbuseIPDB | `/api/v2/check?ipAddress=...&maxAgeInDays=90` on `api.abuseipdb.com` | `Key` | 1,000 checks per day (the tool allows 60 per minute) |
| urlscan.io | `/api/v1/search?q=page.domain:"..."` or `page.ip:"..."`, `size=1` on `urlscan.io` | `API-Key` | account-specific; the tool assumes 20 per minute and 500 per day, and honours the provider's rate-limit headers |

urlscan.io is used **read-only**: it searches scans that already exist. Nothing is ever submitted for
scanning, there is no code for it, and a test checks the source for it. Any submission feature would need its own
privacy and consent review first (TI-02). The `URLSCAN_SUBMIT_ENABLED` setting from the first template
is gone because it would have suggested a feature that does not exist.

Only the three fixed host names can be contacted; a test checks that another host, `http`, a port,
a user name in the address or another method is refused before anything is sent.

## Statuses

| Status | Meaning | What it is not |
|---|---|---|
| `no_report_found` | The provider has no record (or no reports in the window, or an empty analysis). | Not clean. It means unknown. |
| `zero_detections` | A record exists and nothing is flagged. | Not proof that the indicator is safe. |
| `detections_found` | VirusTotal: at least one engine says malicious or suspicious. AbuseIPDB: reports exist and the confidence score is above 0. | Not a verdict. One provider is one opinion. |
| `records_found` | urlscan.io only: public scans of the name exist. | Not a detection, and nothing about safety. |
| `api_error` | The request failed or the answer was unusable; `error_kind` says how (`timeout`, `network`, `server_error`, `key_rejected`, `bad_json`, `unexpected_shape`, `response_too_large`, `http_NNN`, `too_many_failures`, ...). | Not evidence either way. |
| `rate_limited` | The provider (429 or no calls left) or this tool's own limit said wait; `retry_after_seconds` may say how long. | Not evidence either way. |
| `missing_key` | No usable key, so nothing was sent. | |
| `not_eligible` | A private, reserved or documentation name or address. Never sent. | |
| `not_queried` | Skipped on purpose: provider disabled or the run cap was reached. | |

Every result has the same fields: `provider`, `indicator_type`, `indicator`, `indicator_defanged`, `status`,
`looked_up_at` (UTC), `cached`, `synthetic`, `detail`, `note`, `http_status`, `error_kind`,
`retry_after_seconds`. `detail` holds only numbers, flags, a two-letter country code, times and one short
printable text field (AbuseIPDB `usage_type`), each checked before it is kept. Provider prose (comments,
names, ISP, the raw answer) is dropped, because answers are untrusted input.

## Behaviour

- **Cache.** Answers are kept in memory for the run: 24 hours for a found record, 6 hours for an
  unknown. Errors, rate limits and missing keys are never cached. A repeated indicator costs no request.
- **Rate limits.** Each provider has a per-minute and per-day allowance. If the wait is 20 seconds or less
  the tool waits; if longer it returns `rate_limited` without sending. A 429, or an answer that says no
  calls are left, stops that provider until the time it gave (or 60 seconds, or an hour for AbuseIPDB).
- **Failures.** Three failures in a row stop a provider for the rest of the run, and one rejected key
  (401 or 403) stops it at once, so a bad key is not retried against the provider.
- **Run cap.** At most 20 requests per run by default.

## Known gaps

- **Not run against real accounts.** The request shapes follow the providers' documentation, and the
  tests use invented answers of the documented shape. A live check with your own keys is optional and is
  recorded separately when done.
- **The daily allowance is counted per run.** Nothing is kept on disk, so two runs in one day do not share
  a count; the providers' own 429 answers stop a run that goes over.
- **No full-link lookups.** Links are looked up by their registered domain only, so a lookup says nothing
  about one page of a site. urlscan's `page.domain` search also matches sub-domains.
- **`first_listed_*` is the first result urlscan.io returns**, which the tool does not claim is the newest.
- **A VirusTotal record can be old.** `last_analysis_time` is kept so a stale "zero detections" is visible.
- **Limits change.** Free tiers and terms can change without notice; the numbers above were read on the date shown.
