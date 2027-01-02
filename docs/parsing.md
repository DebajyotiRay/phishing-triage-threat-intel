# Email parsing (Phase 3)

Status: part A (`src/email_parser.py`) built and tested on synthetic data and
constructed bad input. Part B (indicator extraction) is not built yet. Real mail
has not been parsed by this module. Requirements covered so far: SEC-01 to
SEC-03, SEC-10 (escaping part), SEC-12, SEC-14, DATA-04.

## 1. What the parser does

`parse_email(data: bytes, limits=DEFAULT_LIMITS) -> ParsedEmail` reads one raw
email from memory and returns an immutable record: header list, subject,
addresses (From, To, Cc, Reply-To, Return-Path), Message-ID, date, `Received`
and `Authentication-Results` text, the plain-text and HTML bodies as inert
text, and a list of attachments (name, type, size, SHA-256 of the decoded
bytes). It reports facts. It does not decide whether an email is malicious.

## 2. What it guarantees

| Rule | How it holds |
|---|---|
| Bytes in, nothing else (DATA-04) | The only input is `bytes`. There is no path argument, so the parser cannot be pointed at a label file. A test passes a string and a path and expects a refusal. |
| No files, network or programs (SEC-01, SEC-02) | The module imports only `hashlib`, `re`, `time`, `unicodedata`, `dataclasses` and the standard `email` package, checked by a test. A second test records Python audit events while parsing 64 samples and 14 malformed inputs and finds no file open, socket or program start. A third proves the recorder would catch a file open. |
| Nothing is rendered or run (SEC-02) | HTML is stored as text. Attachments are decoded in memory, hashed and dropped. An attached email (`message/rfc822`) is hashed and listed, not parsed further. |
| Untrusted text is escaped (SEC-03, SEC-10) | Control characters and bidirectional or zero-width characters in header values and file names are replaced by `\uXXXX` text, so a name such as `invoice` + right-to-left override + `gpj.exe` cannot hide its extension. Zero-width joiner and non-joiner are kept because real scripts use them. File names are never used as paths. Body text is kept as found and must be escaped when displayed. |
| Fails safely (SEC-12) | Bad input returns a result with `defects` filled in. The only exception is `EmailRejected` with a fixed reason code (`not_bytes`, `empty`, `too_large`, `nesting_too_deep`, `parse_error`) that never contains email text. |
| Missing is not evidence | A missing header is a missing field (empty value), never a finding. `missing_from` is a defect record, not a verdict. |

## 3. Limits (SEC-14)

These are the values set in Phase 3. A test checks this table against the code.

| Limit | Default | What happens at the limit |
|---|---|---|
| `max_bytes` | 5242880 | Input refused (`too_large`). Matches the upload cap in `src/config.py`. |
| `max_headers` | 500 | Extra headers ignored; `max_headers` recorded. |
| `max_header_chars` | 16384 | Value cut; `max_header_chars` recorded. |
| `max_addresses` | 200 | Extra addresses ignored; `max_addresses` recorded. |
| `max_received` | 100 | Extra hops ignored; `max_received` recorded. |
| `max_depth` | 10 | Parts below this nesting depth are not read; `max_depth` recorded. |
| `max_parts` | 200 | Reading stops; `max_parts` recorded. |
| `max_attachments` | 100 | Extra attachments not listed; `max_attachments` recorded. |
| `max_text_chars` | 1000000 | Body text cut; `max_text_chars` recorded. |
| `max_seconds` | 5.0 | Reading stops between parts; `max_seconds` recorded. |

When any limit is hit, `limits_hit` names it and later stages must say the
analysis covered only part of the email.

Known gaps in the limits:

- The time limit is checked between parts, not inside the standard library's own
  parsing step. What bounds that step is the size limit and the nesting
  rejection, not the clock.
- Nesting deeper than Python's recursion limit makes the standard parser fail;
  the result is a refusal (`nesting_too_deep`), not a partial read. Measured in
  the cloud workspace (Python 3.13, one run): a chain of 400 nested levels was
  read down to the depth limit in about 0.03 s, and chains of 1,000, 3,000 and
  20,000 levels were refused in about 0.1 s each. The exact refusal depth
  depends on the Python build; it is a measurement, not a guarantee.
- The values above are first choices. They were set from the design, not
  measured on real mail. Speed and memory are measured in Phase 12 (NFR-06).

## 4. Fields that need care

- `from_addresses[i].display_name` is untrusted and never evidence of identity.
- `authentication_results` holds claims written by whoever handled the mail.
  Phase 4 decides how far they can be trusted (SEC-05).
- `date_iso` is `None` when the date cannot be read. It is not guessed.
- `defects` lists problems found (for example `missing_from`, `unknown_charset`,
  `control_chars_escaped`) together with names of defects reported by the
  standard parser.

## 5. Not done yet

Indicator extraction (URLs, domains, IP addresses, defanging, de-duplication),
sender and Reply-To comparison, and URL pattern flags are part B. Nothing here
has been run on real mail.
