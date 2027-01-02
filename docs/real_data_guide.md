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
