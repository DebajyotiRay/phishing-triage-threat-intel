# Label schema, split and freeze (Phase 2)

Status: schema version 1.0, split `split_v1`. Synthetic data only.
Requirements covered: DATA-01 to DATA-05, SEC-13. Related: `docs/datasets.md`,
`docs/sample_handling.md`.

## 1. What the dataset is

32 invented emails in `data/samples/synthetic/`, one label record per email in
`data/labels/labels_v1.json`, and one split file `data/splits/split_v1.json`.
`scripts/make_fixtures.py` writes all of them and is deterministic: the same
script gives the same bytes, and `--check` compares the script output with the
files on disk. Every "random" choice comes from SHA-256, not from a random
number generator, so the output does not depend on the Python version.

## 2. Files and isolation

| Path | Holds |
|---|---|
| `data/samples/synthetic/syn-NNNN.eml` | The email. The name carries no label word. |
| `data/labels/labels_v1.json` | One record per sample, plus dataset metadata. |
| `data/splits/split_v1.json` | `dev` and `test` ID lists and the test manifest. |
| `src/dataset.py` | The only module that reads labels or the split. |

The analyzer (from Phase 3) takes raw email bytes and nothing else. A test
scans every source module except `src/dataset.py` and `app.py` for label paths
and field names. That is static evidence only. The behavioural proof, that the
analyzer gives the same output whatever the label files contain, comes in Phase 3.

## 3. Label record (schema 1.0)

| Field | Type | Meaning |
|---|---|---|
| `sample_id` | string `syn-NNNN` | Assigned by sorting on a hash, so the number does not follow scenario or split order. |
| `schema_version` | string | `1.0`. |
| `synthetic` | boolean | Always `true` in this file. |
| `file` | string | `<sample_id>.eml`. |
| `sha256` | string | SHA-256 of the file bytes. |
| `verdict` | string | `malicious`, `suspicious` or `benign`. |
| `scenario` | string | One of the 8 scenarios in section 4. |
| `group_id` | string | Template group. Used for the split, never for scoring. |
| `attack_techniques` | list | ATT&CK IDs. Required for `malicious`, empty otherwise. |
| `expected_iocs` | object | `urls`, `hostnames`, `ips` (from `Received`), `email_addresses` (Return-Path, From, To, Reply-To) and `attachments` (file name plus SHA-256). |
| `expected_findings` | list | Codes from section 5, each at most once. |
| `expected_auth_claims` | object | `spf`, `dkim`, `dmarc`, each one of `pass`, `fail`, `softfail`, `neutral`, `none`, `permerror`, `temperror`, `absent`. `absent` means the header is missing. |
| `rationale` | string | One sentence on why the verdict was chosen. |

`suspicious` means a human would want a second look; it is not a weaker
`malicious`. Missing data is never counted as evidence in either direction.

## 4. Scenarios and ATT&CK mapping

ATT&CK is pinned to version v20.2 (`attack_version` in the labels file). The
mapping is a judgement by the author, made for the scenario as designed.

| Scenario | Verdict | Technique |
|---|---|---|
| `credential_link` | malicious | T1566.002 Spearphishing Link |
| `attachment_double_ext` | malicious | T1566.001 Spearphishing Attachment |
| `spoofed_sender_auth_fail` | malicious | T1684.002 Email Spoofing |
| `lookalike_domain_bec` | malicious | T1684.001 Impersonation |
| `ambiguous_bulk_or_forwarded` | suspicious | none |
| `benign_newsletter` | benign | none |
| `benign_service_notification` | benign | none |
| `benign_personal_business` | benign | none |

Each scenario has 4 samples. Counts: 16 malicious, 4 suspicious, 12 benign.
Older IDs for impersonation and spoofing exist in earlier ATT&CK releases; if
the pin moves, the mapping must be reviewed by hand, not renamed by script.

## 5. Finding codes

13 codes. Seven are mechanical: a test recomputes each from the raw email and
fails if the label and the file disagree, in both directions.

| Code | Kind |
|---|---|
| `sender_returnpath_mismatch` | mechanical |
| `reply_to_differs_from_from` | mechanical |
| `auth_fail_claimed` | mechanical |
| `auth_missing` | mechanical |
| `risky_attachment_name` | mechanical |
| `display_href_mismatch` | mechanical |
| `url_query_string` | mechanical |
| `lookalike_sender_domain` | judgement |
| `urgency_language` | judgement |
| `credential_or_sensitive_request` | judgement |
| `payment_request_or_change` | judgement |
| `display_name_impersonation` | judgement |
| `url_shortener_or_redirector` | judgement |

The six judgement codes were assigned by the author while writing the samples
and are not machine-checked. Treat agreement with them as weaker evidence.

## 6. Split

Method: group-based. Every `group_id` sits wholly on one side. Each scenario
has two groups, one for `dev` and one for `test`, and each group is sent
twice with small variations. So near-duplicates stay on the same side, and the
test group of a scenario is an unseen template of its dev group. Counts: 16 dev,
16 test, 2 test samples per scenario.

Investigation write-ups (D17) are drawn from `dev` only.

## 7. Freeze

The test set was written before any scoring rule exists. It is protected by:

1. A manifest in the split file: the SHA-256 of each test email and of its
   canonical label JSON.
2. A digest of that manifest, held twice: in the split file and as the constant
   `FROZEN_TEST_DIGEST_V1` in `tests/test_dataset.py`. Changing the test data
   means editing test code, which shows in the diff.
3. A suggested git tag `test-set-v1-frozen` on the commit that adds the data.
4. A rule: any change to a test email or label needs a new split ID
   (`split_v2`), and old results are then reported against the old split.

Tests show the check works: a one-byte edit to a test email, or a changed test
label, makes `verify-freeze` fail.

## 8. Export

`python -m src.dataset export --out outputs/dataset` writes two files.

- `dataset.json`: full records with IOCs, plus `split`, `split_id`, `attack_version`
  and a note that the data is synthetic.
- `dataset.csv`: flat fields only. List values are joined with `;`. Columns:
  `sample_id`, `schema_version`, `synthetic`, `file`, `sha256`, `split`, `verdict`,
  `scenario`, `group_id`, `attack_techniques`, `expected_findings`, `auth_spf`,
  `auth_dkim`, `auth_dmarc`, `rationale`.

Other commands: `python -m src.dataset validate` and `python -m src.dataset verify-freeze`.
A separate later project may reuse the export.

## 9. Authoring rules

- Reserved names only: `.example` for every organisation, so the top-level
  domain cannot leak the label, plus `example.com`, `example.net`, `example.org`.
- Documentation IP ranges only (RFC 5737).
- Fictional organisations and people. Attachments hold a one-line marker text.
- All 32 samples carry the same core headers (From, To, Subject, Date,
  Message-ID, Received, Return-Path, MIME-Version, Content-Type). They are not
  identical in every header; see the known shortcuts in section 10.
- Line endings are CRLF and protected by `.gitattributes` (`-text`), so hashes
  hold on Windows. In a test with `core.autocrlf=true`, without the attribute Git
  stored the `.eml` with LF; with it, the stored bytes matched the working file.

## 10. Limits

- 16 test samples is a regression guard, not an accuracy estimate. One sample
  is 6.25 percentage points.
- Results on this data are not real-world accuracy.
- One author wrote the generator and will write the rules. That is the circular
  evaluation risk. Mitigations: the test set is frozen before rules exist, and
  baselines are reported.
- Authentication headers are authored claims, not the result of a real check.
  Many malicious samples claim `spf=pass`, because the attacker owns the
  look-alike domain.
- Known shortcuts, counted from the files on 2027-01-01: `List-Unsubscribe` is
  present in 4 benign and 2 suspicious samples and in 0 malicious ones;
  `Reply-To` is present in 2 malicious samples and in no others;
  `Authentication-Results` is missing in 2 suspicious samples. A model or rule that
  keys on one of these headers can score well without detecting phishing.
  `List-Unsubscribe` is not a finding code, so no scoring rule should use it as
  evidence of safety. A systematic check of trivial features is planned for
  Phase 7 and is not done yet.
- Reserved top-level domains are not in the public suffix list. Whether the
  parser handles `.example` correctly is not yet verified; it is tested in Phase 3.
- Some scenarios differ in more than one way. A rule that separates two
  scenarios may be using a side effect, not the intended signal.
