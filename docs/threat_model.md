# Threat model

**Project:** Phishing Email Triage & Threat Intelligence Platform
**Status:** DRAFT v0.1 for review (Phase 0), 2026-12-29
**Related:** `docs/requirements.md` (requirement IDs such as SEC-01 are defined there)

This document describes what could go wrong when a tool reads untrusted email, talks to third-party
services, and feeds a SIEM, and what the project does about it. A mitigation listed here is a
**requirement**, not a claim that it already works. Each one is marked as met only after the
verification named in `requirements.md` has been done and recorded.

## 1. Scope

**In scope:** the Python analysis code, the Streamlit app (local and the optional hosted safe-mode
demo), threat-intelligence lookups, Splunk export, the Sigma/SPL/KQL files, the datasets and
fixtures, the repository, and the documentation.

**Out of scope:** the security of the user's operating system, of Splunk itself, of the third-party
services, and of any mail system the email came from. The project assumes a single trusted local
user on their own machine.

## 2. What we protect (assets)

| Asset | Why it matters |
|---|---|
| The analyst's machine | Opening a malicious link or file from an email would compromise it. |
| API keys and the Splunk HEC token | Leaked keys can be abused or exhaust the owner's quota. |
| Email content (headers, bodies, attachments) | May contain personal data, internal names, and links with tokens inside them. |
| Indicators sent to third parties | A lookup tells the provider what the user is investigating. |
| Integrity of verdicts and metrics | A wrong or inflated result misleads an analyst or a reviewer. |
| The public repository and demo | They carry the author's reputation and must never leak secrets or private data. |

## 3. Trust boundaries

```
 [Untrusted email file / pasted text]
              |  (boundary 1: nothing here is trusted)
              v
   [Parser + indicator extractor]  -- inert text only, size and depth limits
              |
              v
   [Authentication analysis] -- separates trusted / unverified / missing evidence
              |
              +---- (boundary 2: only minimal indicators leave) ----> [VirusTotal, AbuseIPDB, urlscan.io]
              |
              v
   [Scoring, optional ML]
              |
              +---- (boundary 3: sanitised events only) -----------> [Local Splunk via HEC or file]
              |
              +---- (boundary 4: escaped display) ------------------> [Streamlit page in the user's browser]
```

Everything that crosses boundary 1 is attacker-controlled. Boundaries 2 to 4 are where the tool could
leak data or be tricked into acting.

## 4. Who might cause harm (actors)

| Actor | Goal |
|---|---|
| Phishing email author | Make the tool run code, fetch a URL, crash, hide the real indicators, or mislead the analyst. |
| Visitor to the public demo | Abuse the service, exhaust resources, or learn what earlier visitors pasted. |
| Careless user (including the author) | Paste a real private email into a public demo, or commit a secret, a real sample or a screenshot with personal data. |
| Third-party service | Retains or reveals the indicators it receives, or changes its terms. |
| Malicious dependency or dataset | Supply a tampered package or a mislabelled or booby-trapped sample. |

## 5. Data flows that leave the machine

| Destination | What is sent | What is never sent | When |
|---|---|---|---|
| VirusTotal | A single indicator (domain, IP, URL or file hash), as the documented endpoint requires. Phase 5 records exactly what is sent. | Email bodies, attachments, headers, recipient data | Only if a key is configured and enrichment is enabled |
| AbuseIPDB | A single IP address | Anything else | Same |
| urlscan.io | A search for existing results for a domain or URL | Submissions (disabled by default) | Same |
| Splunk (user's own instance) | A sanitised event as defined in the event schema | Full bodies, attachment contents, secrets | Only if configured |
| Azure Data Explorer (development test only) | Synthetic events only | Any real or personal data | Phase 9 testing, never at runtime |
| GitHub (public repository) | Code, documents, synthetic fixtures | Secrets, real samples, local notes | On commit |

Before any lookup the tool shows the user which indicators will go to which service (SEC-07). Query
strings and fragments in URLs are removed or avoided where the provider's documented endpoint allows,
because they can carry personal tokens.

## 6. Threats and mitigations

| ID | Threat | Impact | Mitigation (requirement) | Residual risk |
|---|---|---|---|---|
| T-01 | A crafted email exploits the parser (huge, deeply nested, pathological encodings, regex slowdown). | Crash or hang; denial of service | Size, nesting-depth, part-count and time limits (SEC-14); standard-library parsing; fuzz-style tests on malformed input (IN-04); safe regular expressions reviewed in Phase 11 | Unknown bugs in the standard library or dependencies |
| T-02 | The tool follows or fetches a URL from the email (SSRF, tracking pixel, malware download). | Host compromise; tipping off the attacker | No code path fetches email-derived URLs (SEC-01); outbound requests go only to fixed provider hosts; test with network blocked | A future code change introduces a fetch; Phase 11 audit re-checks |
| T-03 | An attachment or HTML is executed or rendered. | Host compromise | Attachments are read as bytes for hashing only; HTML is inert text; no `unsafe_allow_html` with email data (SEC-02, UI-06) | Browser or library bugs when displaying text |
| T-04 | Email text is crafted to attack the analyst's screen or any tool that reads it (script in a subject line, instructions aimed at automated assistants, look-alike characters). | UI injection; misleading display | All email-derived strings are escaped and shown as text (SEC-03, UI-06); homoglyph checks in domains (RISK-07); no language model reads email content (ML-05) | Analyst still reads attacker-written text |
| T-05 | The sender display name or a forged `Authentication-Results` header is believed. | False sense of safety | Display name is not evidence (SEC-04); authentication headers are claims unless provenance is trusted (SEC-05); evidence classes (AUTH-02) | An analyst may still over-trust a "pass" |
| T-06 | The tool invents or implies a result when evidence is missing (authentication, lookup, score). | Wrong verdicts | No invented results (SEC-06); missing data never raises the score (RISK-04); lookup failures are never evidence either way (SEC-11) | Rule design errors; reviewed per rule (RISK-02) |
| T-07 | Indicators or email content leak to third-party services. | Privacy breach; tipping off | Minimal indicators only; preview of what is sent; no bodies or attachments (SEC-07); enrichment off without a key; urlscan submission off (TI-02) | The provider still learns the indicator |
| T-08 | API keys, the HEC token or other secrets are committed, logged, shown or screenshotted. | Account abuse | Keys only in environment variables or a git-ignored `.env`; placeholders in `.env.example`; keys never logged or shown (SEC-09); secret scan in Phase 11; screenshot review (DOC-03) | Human error; the last line of defence is reviewing `git status` before every commit |
| T-09 | Real phishing samples, real private emails or personal data are committed. | Privacy breach; malware in the repository | Real samples stay outside the repository and are git-ignored; only synthetic fixtures are committed (SEC-13, DATA-06); defanged examples only | Human error; same review |
| T-10 | A visitor to the public demo pastes a private email, or the host stores or logs it. | Privacy breach | Safe-mode design: in-session only, no storage, no logging of content, redaction warning, small size limit (DEMO-03, DEMO-04, DEMO-06) | The hosting platform may keep its own request logs; checked before deploying (DEMO-07) |
| T-11 | A visitor abuses the demo (floods it, uploads huge files, uses it to reach other hosts). | Outage; cost; abuse | No outbound lookups on visitor input (DEMO-05); size limits; no keys on the server; the deployment is withdrawn if it cannot be run safely (DEMO-07) | Resource exhaustion on a free host |
| T-12 | Splunk integration leaks data or trusts email text. | Sensitive data in the SIEM; weak transport | Sanitised events only (SIEM-02); token from the environment (SIEM-04); TLS verification on by default (SIEM-03); email-derived values are data in saved searches and are never interpolated into search or rule text | Self-signed local certificates need a documented, explicit override |
| T-13 | Detection rules are over-claimed or wrongly tagged. | Misleading credibility | Technique tags only with a written rationale (DET-04); no claim of complete coverage (DET-07); executed-vs-converted table (DET-05) | Real telemetry differs from our custom log source |
| T-14 | Test labels leak into the analyzer, or the same author writes both samples and rules, so metrics look better than reality. | Inflated, misleading results | Label fields never read by the analyzer (DATA-04); test set frozen before rules (DATA-05); baselines and per-class results (EVAL-02); synthetic-data caveat (EVAL-04); no tuning on the test set (EVAL-05) | Synthetic data remains easier than real mail |
| T-15 | A dependency, model file or public dataset is tampered with or carries restrictive terms. | Compromise; licence breach | Versions recorded; dependency vulnerability check chosen and verified in Phase 11; no model files committed; dataset provenance and terms recorded before use (DATA-06) | Zero-day issues in dependencies |
| T-16 | Free API tiers change, rate-limit or are used outside their terms. | Broken or non-compliant lookups | Documented endpoints and terms checked in Phase 5 (SEC-08); caching; mock provider for tests (TI-05, TI-06); the free VirusTotal tier is for non-commercial use, so this project stays a personal and educational one | Terms can change without notice |
| T-17 | Documentation or screenshots expose real data (paths, usernames, emails, indicators). | Privacy breach | Review before publishing; defanged indicators; no real addresses (DOC-03, SEC-10) | Human error |

## 7. What the tool must never do

1. Open, fetch or click a URL from an email.
2. Execute, open or render an attachment, macro, script or active HTML.
3. Send an email body, attachment or personal data to an outside service.
4. Treat a missing result, a failed lookup or an absent header as proof of anything.
5. Invent an authentication result, a threat-intelligence result or a metric.
6. Print, log, display or commit a secret.
7. Submit a URL to a scanning service without an explicit, reviewed opt-in.
8. Store or log visitor email content in the hosted demo.
9. Present simulated results as real.

## 8. Assumptions and limits

- The user runs the tool locally as a single trusted user; the local operating system is not hostile.
- The standard-library email parser and the listed dependencies behave as documented. This is verified only by tests, not proven.
- A saved `.eml` often cannot be authenticated offline (SPF, DKIM and DMARC need the original delivery context). The tool reports such cases as indeterminate.
- The free threat-intelligence tiers are rate-limited and incomplete. "No result" never means "safe".
- Synthetic evaluation data is easier than real mail and says nothing about real-world accuracy.
- The hosted demo, if it ever exists, runs on a third-party platform whose own logging this project does not control.

## 9. Review triggers

Review and update this document when: a new external service or data flow is added; a new input
type is added; the hosted demo is first deployed; a security issue is found; or a dependency with
network or parsing behaviour is added or replaced.

## 10. Change log

| Date | Change |
|---|---|
| 2026-12-29 | Draft v0.1 written for review |
