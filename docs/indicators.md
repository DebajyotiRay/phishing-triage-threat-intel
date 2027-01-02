# Indicator extraction (Phase 3, part B)

Status: built and tested on synthetic data and constructed input. Real mail has
not been run through it. Requirements covered: IOC-01 to IOC-04, SEC-01, SEC-03,
SEC-10, SEC-11, SEC-12, DATA-04. Related: `docs/parsing.md`.

## 1. What it does

`extract_iocs(parsed_email, limits)` takes the record from `src/email_parser.py`
and returns an immutable `IocReport` with:

- **URLs** found in the plain-text body, in the HTML source, and in HTML
  attributes (`a href`, `area href`, `img src`, `iframe src`, `script src`,
  `form action` and a few more). Each URL appears once, with every place it was
  found (`sources`), its scheme, port, host, registered domain, public suffix,
  and flags for a query string and for the `user@host` trick.
- **Hostnames**: the unique URL hosts, first seen first.
- **IP addresses** written in square brackets in `Received` headers (IPv4 and
  IPv6), with the hop number and whether the range is globally routable.
- **Email addresses** from Return-Path, From, To, Reply-To, Cc and `mailto:`
  links, each once, with every place it was found.
- **Attachment facts**: last extension, whether a document-like extension is
  followed by a risky one (`invoice.pdf.exe`), and whether the parser had to
  escape hidden characters in the name.
- **Link pairs**: anchors whose visible text is a URL or host name, with the text
  host, the target host and whether they differ.
- **Defanged copies** of every URL for display (`hxxps://example[.]com/x`). The
  canonical value is kept and is never changed by defanging.

## 2. Findings (observations, not verdicts)

| Code | True when |
|---|---|
| `sender_returnpath_mismatch` | both a From and a Return-Path domain exist and they share no exact domain. Subdomain differences count; Phase 6 decides their weight. |
| `reply_to_differs_from_from` | a Reply-To exists and one of its domains is not a From domain |
| `risky_attachment_name` | an attachment's last extension is in the risky list, or its name contains escaped hidden characters |
| `display_href_mismatch` | an anchor's visible text is a URL or host name whose host differs from the link target's host |
| `url_query_string` | some URL contains `?` (a single `?` at the very end of a URL found in text is treated as sentence punctuation) |

A missing header is never a finding. The authentication codes (`auth_fail_claimed`,
`auth_missing`) belong to Phase 4. The judgement codes in `docs/label_schema.md`
(urgency, look-alike domain and so on) are not produced here.

`return_path_is_bulk_service` is reported beside the mismatch finding. It does not
remove the finding. The bulk-service list is small, was written from general
knowledge and has not been checked against the providers' documentation.

## 3. Rules it follows

| Rule | How it holds |
|---|---|
| No network, no files (SEC-01) | URLs are text and are never resolved. The public-suffix data is the snapshot inside the `tldextract` package, with update URLs and the disk cache switched off. A test records Python audit events while extracting from 64 samples and 7 adversarial HTML inputs and finds no file open, socket or program start; another runs it with the network functions replaced by failures. |
| Input is a parsed email (DATA-04) | There is no path argument, and a test shows identical output when the label loader is pointed at a scrambled file. |
| Untrusted text (SEC-03) | Control and right-to-left characters in URLs are escaped as text. Tabs and line breaks inside a link are removed, as browsers do. |
| Defanging (SEC-10) | Display only: `hxxp` scheme, `[.]` for dots and `[@]` for at-signs in the host part. |
| Missing is not evidence (SEC-11) | Unreadable or missing fields give no finding. |
| HTML is text (SEC-02) | The standard HTML tokenizer only splits tags and text. Nothing runs or loads. |

## 4. Limits

A test checks this table against the code. Values are design choices, not
measured on real mail.

| Limit | Default | What happens at the limit |
|---|---|---|
| `max_urls` | 1000 | Further URLs ignored; `max_urls` recorded. |
| `max_url_chars` | 4096 | URL cut; `max_url_chars` recorded. |
| `max_links` | 1000 | Further link pairs ignored; `max_links` recorded. |
| `max_ips` | 200 | Further addresses ignored; `max_ips` recorded. |
| `max_emails` | 400 | Further addresses ignored; `max_emails` recorded. |
| `max_anchor_text_chars` | 2000 | Anchor text cut (no record). |
| `max_seconds` | 5.0 | HTML reading stops; `max_seconds` recorded. |

The time limit is checked at each HTML tag, not inside the standard tokenizer.
Speed on adversarial HTML is measured in section 6.

## 5. Host handling

Hosts are split with the public-suffix snapshot. Names under a suffix the
snapshot does not know (such as the fixtures' `.example`) use the last two labels
as the registered domain, with `suffix_known` false. Names reserved for
documentation and testing (`.example`, `.test`, `.invalid`, `.localhost`, and
`example.com`, `.net`, `.org`) are flagged `reserved`. Private suffixes such as
`github.io` count as suffixes, so `a.github.io` and `b.github.io` are different
registered domains. Internationalised names become punycode and are flagged.
Homograph and look-alike checks are Phase 6.

## 6. Known gaps

- Only bracketed addresses in `Received` headers are read, and a hop that writes
  an address without brackets is missed.
- `List-Unsubscribe` targets are not extracted.
- An attached email is not opened, so its links are not extracted.
- Links that a script or stylesheet would build are not seen.
- `hxxp`-style text already written by a sender is not turned back into a URL.
- The attachment "risky" list is a design choice, not a vendor list.
- The list of bulk-mail services (`BULK_MAIL_DOMAINS`) was written from general
  knowledge and is not checked against a vendor list. It only sets
  `return_path_is_bulk_service`; it never changes a finding.
- The agreement with the labels (section 7) shows consistency with definitions I
  wrote in Phase 2, not independent validation.

### Measured speed on adversarial HTML

Measured in the cloud workspace (not on the Windows machine), time for
`extract_iocs` alone on an already parsed message, Python 3.13 and 3.12. The
3.12 figure is in brackets where it was measured.

| Input | Size | Seconds 3.13 (3.12) | Result |
|---|---|---|---|
| 50,000 unclosed `<a ` | 150,000 chars | 0.03 (0.03) | no URL |
| 50,000 unclosed `<!--` | 200,000 chars | 0.002 (0.004) | no URL |
| 30,000 unclosed `<![CDATA[` | 270,000 chars | 0.000 (0.000) | no URL |
| 100,000 `&#` | 200,000 chars | 0.005 (0.007) | no URL |
| 20,000 nested anchors with a link | 560,000 chars | 0.094 (0.131) | 1 URL |
| one 900,000-character unclosed attribute | 900,009 chars | 0.001 (0.002) | no URL |
| 20,000 different URLs in one message | 488,889 chars | 0.059 | stopped at `max_urls` = 1000 |

All are far under the 5-second limit. The time limit is checked as the HTML reader
advances, so one single very slow step inside the standard library could still
overrun it; none was found.

## 7. Agreement with the labelled dataset

On all 64 synthetic samples the extractor's URLs, hostnames, `Received` addresses,
email addresses and attachment name and SHA-256 equal the labels, and its five
findings equal the matching label codes in both directions. The fixture domains
all end in `.example`, so the public-suffix behaviour for real suffixes is tested
with constructed hosts, not with the samples. Nothing here has been run on real mail.
