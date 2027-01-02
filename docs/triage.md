# Provisional triage report (Phase 3b)

`python -m src.triage message.eml` reads one raw email and prints a JSON report.
It is the thin end-to-end slice: safe parser, indicator extractor, three
provisional rules. It is not the scoring engine. Phase 6 replaces the rules and
adds a score and a category.

Schema version `0.2` and ruleset `provisional-0.1`. Version 0.x may change until
Phase 8 fixes the event schema.

## 1. Command

| Command | What it does |
|---|---|
| `python -m src.triage a.eml` | one report to the screen |
| `python -m src.triage a.eml b.eml --out reports` | one `<sha256>.json` per input, named by the hash of the input |
| `python -m src.triage a.eml --csv indicators.csv` | also a CSV indicator report (defanged values only) |
| `python -m src.triage a.eml --trusted-authserv mx.example.net` | treat the topmost `Authentication-Results` from that receiver as `trusted_reported`; without it every result is an unverified claim |
| `python scripts/triage_fixtures.py` | runs the synthetic dev split and links each report to its label by SHA-256 |

Exit codes: 0 every input reported, 1 some input was rejected or failed (its report
is still written), 2 an option or path was refused.

## 2. What the command will not do

- It reads each input as bytes only. It never opens a link or an attachment, never
  renders anything, never uses the network.
- It refuses folders, symbolic links, and anything under `data/raw`. It refuses to
  write under `data/raw`.
- It reads at most the parser's size limit plus one byte of any file.
- Output is plain ASCII JSON, so message text cannot steer a terminal.
- The module does not import the dataset code, so it cannot read labels (DATA-04).
  Tests prove this by behaviour (section 6).

## 3. The report

Top level keys: `schema_version`, `report_type`, `ruleset_version`, `input`
(`sha256`, `size`), `status`, `provisional_flag`, `parse`, `message`,
`indicators`, `authentication`, `rules`, `fired_rule_ids`, `not_applicable_rule_ids`, `disclaimer`.

| Field | Values and meaning |
|---|---|
| `status` | `ok`; `partial` (a parser or extractor limit was hit, so the result may be incomplete); `rejected` (the parser refused the input, with `rejected_reason`); `error` (an unexpected failure, with `error_type` only) |
| `provisional_flag` | `flagged` (a rule fired); `no_rule_fired` (this does not mean safe); `not_analysed` |
| `message` | `subject_sha256`, `subject_chars`, `date_iso`. The subject text and the body are never in the report (SIEM-02) |
| `indicators` | URLs, link pairs, host names, IP addresses from `Received`, email addresses, attachments, the findings from `docs/indicators.md`. Each shown value has a `defanged` form next to the canonical value |
| `authentication` | SPF, DKIM and DMARC claims read from the headers, each with an evidence class, plus alignment and observations; see `docs/authentication.md`. Schema 0.2 added this section |
| `rules` | each rule with `state` and `evidence` |

There is no clock, no random value and no host detail in a report, so the same input
always gives the same file.

## 4. The three provisional rules

A rule has three states. `fired` and `not_fired` mean the rule had the data it needs.
`not_applicable` means it did not, and that is neither a hit nor a miss (SEC-11, RISK-04).

| Rule | Name | Fires when | Needs | Main limit |
|---|---|---|---|---|
| `PR-01` | `risky_attachment_name` | an attachment has a risky extension, a document-like name before one, or hidden or right-to-left characters | an attachment | Judged from the file name only; the file is never opened |
| `PR-02` | `link_text_shows_other_host` | an HTML link's visible text looks like an address on a different host than the link | a link whose text looks like an address | Tracking links often show one host and open another; links built by scripts are not seen |
| `PR-03` | `sender_identity_mismatch` | Reply-To is on another registered domain than From, or Return-Path is, unless Return-Path belongs to a known bulk-mail service | a From domain and a Return-Path or Reply-To | Common in forwarding, mailing lists and support desks; the bulk-mail list is from general knowledge and unchecked |

The rules are written from the five mechanical findings that Phase 3 already defined.
They were not tuned on any result. The frozen test split has not been run through
them.

## 5. Descriptive result on the dev split (16 synthetic emails, v2)

This is a count, not accuracy. It is 16 emails I wrote myself, and the rules were not
tuned on them, but 16 is too few to say anything about performance.

| Label | Flagged | No rule fired |
|---|---|---|
| malicious (8) | 6 | 2 |
| suspicious (2) | 0 | 2 |
| benign (6) | 1 | 5 |

What the misses and the false flag show (facts about the rules, not a fix):

- Both look-alike-domain business-email-compromise samples in the dev split were not
  flagged. No provisional rule looks at look-alike domains; that check is Phase 6.
- One benign newsletter was flagged by `PR-03`, because its Return-Path domain is not
  on the short bulk-mail list. This is the limit named in section 4.

## 6. How "never reads labels" is shown (DATA-04)

1. The analyzer and the command take bytes or a file path to an `.eml`, and import no
   dataset code. A source scan checks the imports and banned words.
2. A recorder of Python audit events sees no file, network or program event while the
   analyzer runs on all 64 samples. A control test shows the recorder does see an open.
3. With the dataset loader replaced by code that fails on any call, all 64 reports are
   unchanged.
4. A copy of `src/` in a new folder with no `data/` folder beside it gives the same 32
   reports for the v2 samples as the repository does.

## 7. Known gaps

- No authentication check (Phase 4), no threat-intelligence lookup (Phase 5), no
  look-alike domain check and no score (Phase 6).
- No body-language rules (urgency, credential or payment requests): they would need
  text reading, which Phase 6 and 7 add with their own tests.
- Nothing here has run on real mail. The real archives are not read by this command.
