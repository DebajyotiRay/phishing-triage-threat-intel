# Label schema, split and freeze (Phase 2)

Status: schema version 1.0. Dataset **v2** (`split_v2`) is current. Dataset v1
(`split_v1`) is kept unchanged and is deprecated (section 6). Synthetic data only.
Requirements covered: DATA-01 to DATA-05, SEC-13. Related: `docs/datasets.md`,
`docs/sample_handling.md`.

## 1. What the dataset is

Two versions of 32 invented emails each, with one label record per email and one
split file per version. `scripts/make_fixtures.py` writes all of them and is
deterministic: the same script gives the same bytes, and `--check` compares the
script output with the files on disk. Every "random" choice comes from SHA-256,
not from a random number generator, so the output does not depend on the Python
version.

| | v1 (deprecated, frozen) | v2 (current, frozen) |
|---|---|---|
| Emails | `data/samples/synthetic/syn-0001.eml` to `syn-0032.eml` | `data/samples/synthetic_v2/syn-1001.eml` to `syn-1032.eml` |
| Labels | `data/labels/labels_v1.json` | `data/labels/labels_v2.json` |
| Split | `data/splits/split_v1.json` | `data/splits/split_v2.json` |

Sample IDs are unique across versions, and no email is byte-identical in both
(a test checks this).

## 2. Files and isolation

| Path | Holds |
|---|---|
| `syn-NNNN.eml` | The email. The name carries no label word. |
| `labels_vN.json` | One record per sample, plus dataset metadata. |
| `split_vN.json` | `dev` and `test` ID lists and the test manifest. |
| `src/dataset.py` | The only module that reads labels or the split. |
| `scripts/shortcut_probe.py` | Evaluation tool: reads labels to score one-feature rules. Not part of the analyzer. |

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

## 6. Dataset versions and the shortcut audit

### 6.1 Why there is a v2

v1 was committed first (commit `ca0811d`, tag `test-set-v1-frozen`). Counting
headers by class showed `List-Unsubscribe` in 4 benign and 2 suspicious samples
and in no malicious one, and `Reply-To` only in 2 malicious samples. A probe then
measured the structural shortcuts directly (section 6.3). On v1, the rule
"malicious unless SPF, DKIM and DMARC all pass" scored 1.000 on the test set,
because every benign sample passed all three checks and, in the test set, no malicious sample did (on dev, 2 malicious samples did, which is why dev scored 0.857).
A score on such data would say little about detecting phishing, so v2 was
built before any scoring rule existed. v1 was not edited: its files, its tag and
its digest stay as committed.

### 6.2 What v2 changes

Same 8 scenarios, 16 groups, verdict counts and split design. Within the groups,
the second copy of each template now varies in ways that real mail varies:

- Authentication: attacker-owned look-alike domains can pass SPF, DKIM and DMARC
  (credential, attachment and impersonation scenarios, one copy each or more).
  Benign mail shows a bulk-mail provider in the return path, SPF soft-fail after
  forwarding, no DKIM with DMARC passing through SPF, and a missing authentication header.
- `List-Unsubscribe` appears in 4 malicious samples as well as in newsletters.
  `Reply-To` appears in 3 malicious and 2 benign samples (the benign ones on the
  sender's own domain).
- HTML, attachments and URLs appear in both classes, and each class also has
  samples without them. Some malicious samples contain no link.
- The two suspicious groups are unchanged in content.

### 6.3 The audit

`scripts/shortcut_probe.py` asks whether one yes/no structural feature can
separate malicious from benign samples. Features come from the raw bytes only:
which headers are present, the three authentication claims, how Return-Path,
Message-ID and Reply-To relate to From, and whether the body has HTML, an
attachment, a URL, a query string or two or more URLs. Each feature is used as a
one-feature rule in both directions. Accuracy is measured on malicious and benign
samples only (14 per split, 28 in all). The probe also picks the best rule on dev
and scores it on test.

The pass bar was fixed before v2 was generated: no one-feature rule may be
perfect, and none may score above 0.80 on dev, test or all. Always guessing
"malicious" scores 0.571 (8 of 14, 16 of 28).

| Best one-feature rule | dev | test | all | Perfect rules | Dev-picked rule on test |
|---|---|---|---|---|---|
| v1 | 0.857 | 1.000 | 0.929 | 4 on test (all authentication) | 1.000 |
| v2 | 0.714 | 0.714 | 0.714 | 0 | 0.714 |

In v2 the best rule is "malicious when DMARC did not pass" (10 of 14 on each
split). Tests pin two things: v1 must still show a perfect test-set result from
the authentication rule, so the reason for v2 stays checkable and the probe is
shown to detect a real shortcut; and v2 must stay under the bar.

Tuning note: v2 was probed twice. The first version passed the bar with a best
rule of 0.786, at the edge. I then gave the attachment scenario the
passing-authentication case and probed again. The audited features are the ones I
tuned against, so features outside the audit may still leak.

### 6.4 What the audit does not cover

Wording is not audited. Sender-domain identity is not gated either. For
information, the probe prints one lexical rule, "malicious when the sender's
domain name contains a hyphen or a digit": it scores 0.857 on dev, test and all,
in both versions. That is the look-alike signal the scenarios are built around, so
an analyzer should find it, but a scoring rule built on domain shape alone would
look good here for the wrong reason. It is a known limit, not fixed.

### 6.5 Which version to use

Use v2 for every result. v1 exists as the record of what was wrong and for the
test that pins it; never report a detection result on v1. A later version is
allowed only before any scoring rule is written. After that, test sets are not
edited.

## 7. Split

Method (both versions): group-based. Every `group_id` sits wholly on one side.
Each scenario has two groups, one for `dev` and one for `test`, and each group is
two copies of one template with small variations. So near-duplicates stay on the
same side, and the test group of a scenario is an unseen template of its dev
group. Counts: 16 dev, 16 test, 2 test samples per scenario.

Investigation write-ups (D17) are drawn from v2 `dev` only.

## 8. Freeze

Each test set was written before any scoring rule exists. Each is protected by:

1. A manifest in the split file: the SHA-256 of each test email and of its
   canonical label JSON.
2. A digest of that manifest, held twice: in the split file and in the constant
   `FROZEN_TEST_DIGESTS` in `tests/test_dataset.py`. Changing the test data
   means editing test code, which shows in the diff.
3. A git tag on the commit that adds the data: `test-set-v1-frozen` (pushed) and
   `test-set-v2-frozen` (suggested).
4. A rule: any change to a test email or label needs a new split ID, and old
   results are then reported against the old split.

Tests show the check works for both versions: a one-byte edit to a test email, or
a changed test label, makes `verify-freeze` fail.

## 9. Export

`python -m src.dataset export --version v2 --out outputs/dataset` writes two files
(the version is in the file names).

- `dataset_v2.json`: full records with IOCs, plus `split`, `split_id`,
  `dataset_version`, `attack_version` and a note that the data is synthetic.
- `dataset_v2.csv`: flat fields only. List values are joined with `;`. Columns:
  `sample_id`, `schema_version`, `synthetic`, `file`, `sha256`, `split`, `verdict`,
  `scenario`, `group_id`, `attack_techniques`, `expected_findings`, `auth_spf`,
  `auth_dkim`, `auth_dmarc`, `rationale`.

Other commands: `python -m src.dataset validate` and `python -m src.dataset verify-freeze`
check both versions; add `--version v1` or `--version v2` for one. A separate later
project may reuse the export; it should take v2.

## 10. Authoring rules

- Reserved names only: `.example` for every organisation (including the invented
  bulk-mail provider), so the top-level domain cannot leak the label, plus
  `example.com`, `example.net`, `example.org`.
- Documentation IP ranges only (RFC 5737).
- Fictional organisations and people. Attachments hold a one-line marker text.
- All samples carry the same core headers (From, To, Subject, Date, Message-ID,
  Received, Return-Path, MIME-Version, Content-Type). Other headers vary; see the
  audit in section 6.
- Line endings are CRLF and protected by `.gitattributes` (`-text`) for both
  email folders, so hashes hold on Windows. In a test with `core.autocrlf=true`,
  without the attribute Git stored the `.eml` with LF; with it, the stored bytes
  matched the working file. `.gitignore` allows `.eml` files only in the two
  synthetic folders.

## 11. Limits

- 16 test samples per version is a regression guard, not an accuracy estimate.
  One sample is 6.25 percentage points.
- Results on this data are not real-world accuracy.
- One author wrote the generator and will write the rules. That is the circular
  evaluation risk. Mitigations: the test set is frozen before rules exist,
  baselines are reported, and the structural audit in section 6.
- The audit covers structure only (section 6.4). Sender-domain shape separates the
  classes at 0.857 in both versions.
- Authentication headers are authored claims, not the result of a real check.
  Even in v2 the authentication values still carry some signal (best rule 0.714).
- Six of the 13 finding codes are judgement calls by the author and are not
  machine-checked.
- Reserved top-level domains are not in the public suffix list. Whether the
  parser handles `.example` correctly is not yet verified; it is tested in Phase 3.
- Some scenarios differ in more than one way. A rule that separates two
  scenarios may be using a side effect, not the intended signal.
