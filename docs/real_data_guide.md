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

Digest and counts: recorded here after the freeze. Not frozen yet.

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
