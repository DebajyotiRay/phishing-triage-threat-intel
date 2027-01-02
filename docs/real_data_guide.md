# Real-data guide (Phase 2c, Tier B)

**Project:** Phishing Email Triage & Threat Intelligence Platform
**Status:** built and tested on invented stand-in archives on 2027-01-01. Not yet run on real archives.
**Goal:** a held-out test set of real phishing and real legitimate mail, frozen before any detection rule exists, so that a later result can be described as measured on real mail.
**Rules behind it:** `docs/sample_handling.md` (section 1), SEC-01, SEC-02, SEC-07, DATA-04, DATA-06, ML-02, EVAL-04.

## 1. What is used

| Source | Label | What is downloaded | Where it goes |
|---|---|---|---|
| Phishing Pot (`github.com/rf-peixoto/phishing_pot`) | malicious (by source) | the repository as one `.zip` | `data/raw/phishing_pot/` |
| SpamAssassin public corpus (`spamassassin.apache.org/old/publiccorpus/`) | benign (by source) | exactly three files: `20030228_easy_ham.tar.bz2`, `20030228_easy_ham_2.tar.bz2`, `20030228_hard_ham.tar.bz2` | `data/raw/spamassassin_ham/` |

Both folders are git-ignored, along with `*.zip` and `*.tar.bz2`. Nothing from them is ever committed, pasted, shown in a screenshot or sent to any service.

Why the `20030228` files: the listing also holds `20021010_easy_ham` and `20021010_hard_ham`. The corpus readme gives one size per group (easy_ham 2,500, easy_ham_2 1,400, hard_ham 250) and does not say how the two dated versions relate. Using only the `20030228` set avoids counting a group twice. The inventory prints the counts found, next to the readme figures, and they must be read before anything is frozen.

## 2. How the archives are handled

`scripts/real_corpus.py` reads each archive as a stream of bytes. It does **not** extract anything to disk.

- No message, attachment or archive member is opened, rendered or run. Each is read into memory, hashed, and its header parsed.
- Standard library only. No network, no other program started. A test scans the source for the tools that would allow it.
- Output is counts, sizes, archive hashes and message years. Never text, subjects, senders, recipients, URLs, attachment names or member names. A test plants marker strings and checks they never appear.
- It refuses, and reads nothing further, when an archive has: more than 100,000 entries, more than 1 GiB of content (3 GiB for the Phishing Pot zip, which is itself limited to 2 GiB; limits chosen from `size-report` on the real download), a member over 25 MiB, a zip member compressed more than 1,000 to 1, or any unexpected file beside it. Names that are absolute, contain `..`, or carry a drive letter are counted and skipped. Links, devices and directories are never followed.
- It writes exactly one file, `data/raw/manifest_real_v1.json`, and only with `freeze --confirm`. It will not overwrite that file.
- It stops if `.gitignore` does not ignore `data/raw/`.

Each safety property above was broken on purpose in a copy of the script, and a test failed every time (14 of 14 after three gaps were closed). Hostile stand-in archives cover bad names, links and devices, oversize members, compression bombs, an encrypted zip member, a corrupt archive and a spam archive placed in the ham folder.

## 3. Labels, duplicates and the split

- **Label by source.** Every Phishing Pot message counts as malicious and every SpamAssassin ham message as benign. Nobody has checked each one. Phishing Pot may contain ordinary spam.
- **Exact duplicates** (same SHA-256 of the raw bytes) are removed. Bytes that appear under both labels are removed from both.
- **Split by sender domain.** All messages from one sender domain go to the same half, and each source is balanced about 50/50 by size. The split is deterministic. It does not stop the same campaign arriving from different domains, and it does not separate threads.
- **Source and era are confounded.** The phishing comes from one collection and the legitimate mail from archives assembled in 2003. A classifier can score well by recognising the era. The later probe on this data, and the per-source results, exist to expose that. It cannot be removed, only measured and stated.

## 4. What is published and what stays local

| Local only | May be published |
|---|---|
| The archives. The manifest with one hash per message. Anything per message. | Counts per source and split, archive sizes and hashes, the message-year histogram, the test digest (one hash over all test hashes), and results as counts, rates and matrices. |

## 5. Freeze procedure

1. `size-report` (reads only the zip's directory, opens no message, writes nothing). Run it first when `inventory` refuses an archive for its size: it shows what makes the archive large and which limit would stop the run. Then `inventory` (dry run, writes nothing). Read the counts and compare with the readme figures.
2. `freeze --confirm` writes the local manifest and prints the test digest.
3. `verify` re-reads the archives and checks them against the manifest.
4. The test digest and counts go into this file and the project tracker, and the commit is tagged `real-test-v1-frozen`.
5. After that the real test half is never used for tuning. A changed test half needs a new manifest id.
6. `python -I scripts\real_probe.py dev-probe` (see section 8). It is run once after the freeze, on the dev half only.

**Frozen 2027-01-02** (`freeze --confirm` then `verify`, both on the author's machine; the commit carrying this record is tagged `real-test-v1-frozen`).

| Source | Archive (bytes) | SHA-256 of the archive | Entries | Accepted | Exact duplicates | Unique | Dev / test | Groups |
|---|---|---|---|---|---|---|---|---|
| Phishing Pot (malicious by source) | `phishing_pot-main.zip` (1,356,662,193) | `bbd8a8c1456c5a0bc0ae42f9cf3f2c77c8cedf395944323fde3f57452aba531d` | 14,195 | 14,178 | 7 | 14,171 | 7,086 / 7,085 | 7,996 |
| SpamAssassin easy_ham (benign by source) | `20030228_easy_ham.tar.bz2` (1,612,216) | `2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438` | 2,502 | 2,500 | 0 | | | |
| SpamAssassin easy_ham_2 | `20030228_easy_ham_2.tar.bz2` (1,077,892) | `b4bd3dc5ae5b40f38e99a0e41ad7d16b428b56e818e3a6ffa07330d62004dd38` | 1,402 | 1,400 | 0 | | | |
| SpamAssassin hard_ham | `20030228_hard_ham.tar.bz2` (1,029,898) | `ce2ce67880643dbde65ea7f85bffbfe4417349c4bd80b6b0de56262ae6b0a9c9` | 252 | 250 | 0 | | | |
| SpamAssassin, all three | | | | 4,150 | 0 | 4,150 | 2,075 / 2,075 | 632 |

- Unique messages in all: 18,321 (14,171 malicious, 4,150 benign). Test half: 9,160 messages (7,085 malicious, 2,075 benign). Label conflicts: 0.
- **Test digest:** `ef72d372cd1f31bfdc30091d4d6259061448c3dd0120d121b4c48201352fc6f9`. `verify` printed `ok: 18321 messages` with the same digest. The local manifest is 3,123,169 bytes and is never committed.
- Skipped in the Phishing Pot zip: 5 directories, 8 non-email files, 1 empty, 2 over 25 MiB (the largest is 30,438,847 bytes), 1 that did not look like an email. The SpamAssassin filename checksum matched the content for 2,500 of 2,500, 1,400 of 1,400 and 249 of 250 messages; the cause of the one mismatch is not known.
- Message year (from the Date header) for Phishing Pot: 2019: 1, 2020: 1, 2021: 5, 2022: 199, 2023: 2,177, 2024: 2,141, 2025: 2,012, 2026: 7,542, 2031: 1, 2033: 1, unknown: 91. For SpamAssassin ham: 2002: 4,149, 2028: 1. Dates in 2028, 2031 and 2033 cannot be real.
- Tier B limits for tuning: see section 7.

## 6. Stop rules

- A file is missing from the download, is renamed, or the inventory refuses: stop and report. Do not edit the folder to make it pass.
- Antivirus removes or quarantines a file: leave it. Do not add an exclusion and do not switch protection off. Report which file.
- An archive opens, renders or extracts by accident: do not open anything inside it, and report.
- Any sign that something was executed: disconnect from the network and report before doing anything else.

## 7. Limits

- The archives are fetched over HTTPS from the official hosts, and the SpamAssassin listing shows no checksums and a GitHub zip download has none. The SHA-256 the script prints is a record of what was downloaded, not a proof it is unaltered.
- Labels are by source. The SpamAssassin set is spam versus ham from 2002 and 2003, not phishing versus legitimate from today.
- The split is by sender domain only.
- Results on this data are measured on these archives. They are not a claim about all real mail.
- **Era and source are confounded.** About 99.3 percent of the phishing messages are from 2022 or later, and 4,149 of 4,150 ham messages are from 2002. The year alone separates the classes almost completely, so a high score on this data can come from era, not from anything about phishing. Structure features (for example which headers exist) may do the same. The probe that checks this uses the dev halves only.
- **The classes are unbalanced.** 77.3 percent of the test half is malicious (7,085 of 9,160). Always answering "malicious" would score 77.3 percent accuracy. Results must be reported with that baseline and per class: recall on the real phishing, and the false-positive rate on ham (which is from 2002 and says little about modern legitimate mail).
- Only exact duplicates are removed. The same campaign under different sender domains can sit in both halves, so a score may be optimistic for anything that learns templates.
- Two Phishing Pot messages over 25 MiB were skipped, a small bias against mail with huge attachments.
- Phishing Pot is labelled malicious by source and may contain ordinary spam; how much is not known.

## 8. Dev-half probe (era and source)

Labels here come from the source, and the two sources are from different eras, so a feature of the era can look like a feature of phishing. `scripts/real_probe.py` measures this before any detection rule exists.

- **What it does.** It reads the same archives as `real_corpus.py` (bytes in memory, nothing extracted or written) and rebuilds the manifest, stopping unless the archives, counts, test digest and every entry match the frozen manifest. It then parses the headers of **dev-half messages only**; test-half messages are hashed and never parsed. For each of 38 fixed yes/no features it prints how often the feature is true in each class and the best one-line rule (chosen by balanced accuracy), with the always-malicious baseline beside it.
- **What it prints.** Counts, rates and feature names from a fixed list. No message text, subjects, senders, addresses, URLs or member names.
- **Features.** Which headers exist (for example `DKIM-Signature`, `X-Mailer`, `X-Spam-*`), the top-level content type and encoding, the charset, simple From/Reply-To/Message-ID relations, two count thresholds (3 or more `Received`, 20 or more headers) and the Date year (2010 or later). The thresholds were fixed before any number was seen. Missing data is never counted as evidence: a feature that cannot be computed for a message leaves that message out of that feature's score.
- **How to read it.** A feature with balanced accuracy near 1.0 separates the two sources, not necessarily phishing from legitimate mail. It is a warning about the data, not a detector and not a claim about real mail.
- **Results (run on the author's machine on 2027-01-02, dev half only).** 7,086 malicious (Phishing Pot) and 2,075 benign (SpamAssassin ham) messages. Always answering "malicious" scores accuracy 0.7735; any constant answer scores balanced accuracy 0.5000. 38 features, 0 feature errors. **8 of the 38 single yes/no features reach a balanced accuracy of 0.90 or more:**

  | Feature | True in malicious | True in benign | Best rule: malicious when the feature is | Balanced accuracy |
  |---|---|---|---|---|
  | `date_year_2010_or_later` | 7,045 of 7,045 | 1 of 2,075 | true | 0.9998 |
  | `has_authentication_results` | 7,062 of 7,086 | 0 of 2,075 | true | 0.9983 |
  | `has_received_spf` | 7,032 of 7,086 | 0 of 2,075 | true | 0.9962 |
  | `has_x_ms_headers` | 7,010 of 7,086 | 22 of 2,075 | true | 0.9893 |
  | `top_level_text_plain` | 133 of 7,086 | 2,011 of 2,075 | false | 0.9752 |
  | `has_delivered_to` | 190 of 7,086 | 2,005 of 2,075 | false | 0.9697 |
  | `charset_utf8` | 2,610 of 2,845 | 15 of 1,049 | true | 0.9515 |
  | `charset_ascii_or_latin1` | 197 of 2,845 | 981 of 1,049 | false | 0.9330 |

- **Reading the results.**
  - The Date year alone nearly separates the classes. Among messages with a readable Date, every phishing message is from 2010 or later and 1 of 2,075 ham messages is (consistent with the single 2028-dated ham message seen at inventory; the probe does not say which message it is). 41 phishing messages have no readable Date and are left out of that feature.
  - `Authentication-Results`, `Received-SPF` and `DKIM-Signature` are present in 7,062, 7,032 and 4,198 of the 7,086 phishing messages and in none of the 2,075 ham messages. Phase 4 reads these headers, so on this data their presence says more about the age or source of a message than about phishing. The likely reason is era (the ham was collected in 2002), but the probe cannot prove it, because era and source are the same thing here.
  - The other strong features (plain text against HTML or multipart, `Delivered-To`, charset) reflect how each collection was gathered. `List-Id` is present in 1,244 of 2,075 ham messages, consistent with ham that includes mailing-list mail.
- **What follows (decision D49).**
  1. No accuracy, precision, F1 or AUC is reported from the real test half, because a good number there could come from era or source rather than from phishing.
  2. The real test half gives two numbers only, each labelled "a screen, not accuracy on real mail": the share of the 7,085 real phishing messages the analyzer flags, and the share of the 2,075 old ham messages it flags by mistake.
  3. No model is trained on the real data. A classifier is trained on the synthetic set only. A one-feature rule learned on the real dev half would learn the date, and may be shown only as an example of the shortcut.
  4. Missing data stays non-evidence: a missing `Authentication-Results` or `Received-SPF` header is never counted as suspicious, because the old ham lacks them.
- **Not measured.** The test half was not examined, by design, so all of this comes from the dev half. The rules were chosen and scored on the same dev messages. They diagnose the data; they are not detectors.

