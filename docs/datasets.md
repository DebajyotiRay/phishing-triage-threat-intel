# Dataset inventory

**Project:** Phishing Email Triage & Threat Intelligence Platform
**Status:** DRAFT v0.1 for review (Phase 2, part A), 2027-01-01
**Satisfies:** DATA-06 (record source, terms, collection date, format and label quality before use).

**Nothing had been downloaded when sections 1 to 7 were written.** Section 8 records the Tier B decision of 2027-01-01 and what was re-checked. Every fact in sections 1 to 7 comes from a web page or paper read between
2026-12-30 and 2027-01-01. None of it has been checked against the data itself. Where a page did not show
something, this file says "not seen" instead of guessing.

How sure each fact is:
- **Seen on source**: read on the dataset's own page.
- **Seen in third-party page**: a paper or another repository says so. Treat as a lead, not proof.
- **Not seen**: I could not find it.

## 1. Summary

| # | Source | Format | Terms | Role in this project |
|---|---|---|---|---|
| 1 | Our synthetic fixtures | Raw `.eml`, labels kept in a separate file | Ours | Committed. Used for every test, the demo, Splunk, Sigma and the investigations |
| 2 | Phishing Pot (`github.com/rf-peixoto/phishing_pot`) | Raw `.eml` | CC BY-NC 4.0 (seen on source) | Tier B. Local only. Phishing side |
| 3 | SpamAssassin public corpus (`spamassassin.apache.org/old/publiccorpus/`) | Raw messages in `.tar.bz2` archives | No licence. Copyright stays with the senders (seen on source) | Tier B. Local only. Legitimate side (ham groups only) |
| 4 | Nazario phishing corpus (`monkey.org/~jose/phishing/`) | One mbox file per year | Not seen | Blocked until the terms are read |
| 5 | Enron email dataset (CMU) | Mail files, attachments removed | No licence stated. Asks users to respect privacy (seen on source) | Not used |
| 6 | Phishing Email Curated Datasets (Zenodo record 8339691) | 11 CSV files | CC BY 4.0 (seen on source) | Not used for header work. Possible text-only check |
| 7 | TREC spam corpora, Cambridge Cybercrime Centre phishing emails, TExtPhish | Various | Need an agreement or access request | Not used |
| 8 | OpenPhish, PhishTank, Phishing.Database | URL or domain lists, not email | See section 4 | Phase 5 candidates |

## 2. Details per source

### 2.1 Phishing Pot
- What it is: "a collection of real phishing samples collected via honey pots" (seen on source, page copy dated 2026-10-28).
- Format: `.eml` files in an `email` folder. The README says `.msg`, `.pst` and similar files are rejected (seen on source).
- Terms: CC BY-NC 4.0 (seen on source, LICENSE page copy dated 2026-11-03). Sharing and adapting are allowed for non-commercial purposes only,
  with attribution, and without adding extra terms. This project is a non-commercial portfolio piece, and the samples stay local, so the licence
  permits the planned use. It does not permit committing them to a public repository that others may reuse commercially.
- Anonymisation: the README asks contributors to replace anything that identifies the honeypot address with `phishing@pot`, to check the body and URL arguments, and to re-encode base64 content after editing (seen on source). See problem P4.
- Size: about 115 MB (seen in third-party page, an index site; date of that figure not seen).
- Number of samples: not seen. One fork's README copy says the public repository stopped updating and gives a total including private samples, but I did not see that text on the main repository page, so I do not quote the number.
- Label quality: every sample is called phishing. A third-party repository reports that some of it is ordinary spam (casino, dating and health adverts). Not checked by me.
- Dates of the samples: not seen.

### 2.2 SpamAssassin public corpus
- What it is: a public mail corpus assembled by the SpamAssassin project (seen on source, readme copy dated 2026-12-31).
- Groups and sizes (seen on source): spam 500, easy_ham 2,500, hard_ham 250, easy_ham_2 1,400, spam_2 1,397. Total 6,047 (checked by addition), about 31% spam (1,897 of 6,047 = 31.4%).
  The three ham groups hold 4,150 messages.
- Format: bzip2-compressed archives, files named by message number and MD5 checksum (seen on source). The directory listing shows about 12 MB in total for the archives (seen in third-party search result; not checked).
- It is spam versus ham, not phishing versus legitimate. A paper's comparison table also labels it "spam".
- Dates: archive names carry assembly dates from 2002 to 2005. The message dates themselves are not stated.
- Label method: not stated on the page. The page says a misclassified message was later removed, which suggests some checking, but I cannot say how the labels were made.
- Terms: no licence. "Copyright for the text in the messages remains with the original senders." The page also says: do not send these emails into a live email system (seen on source).
- Headers are partly altered: some hostnames were replaced and `example.com` was substituted in headers (seen on source). See P4.

### 2.3 Nazario phishing corpus
- What it is: phishing messages collected from one person's inbox and hand-screened, published as mbox files (two papers say this: seen in third-party page).
- Files: the directory index lists `phishing0.mbox`, `phishing1.mbox`, `phishing2.mbox`, `20051114.mbox` (2005 and 2006 file dates) and one file per year from `phishing-2015` to `phishing-2025` (seen in a search result of the index page; the listing may be cut short). The 2015 to 2025 files add up to 98.0 MB by the sizes shown, which are rounded.
- Sample counts disagree between papers: 4,558; 4,555; 11,527; 1,688 processed messages (2015 to 2021); and 503 in an earlier version of one paper. I do not know which is right. Count after any download, and never quote a paper's figure as this project's dataset size.
- Terms: not seen. The index page shows only files. A 2011 paper cites it as "PhishingCorpus, 2011, Jose Nazario".
- The samples contain the collector's own address as the recipient and real sending infrastructure in the `Received` lines (visible in search snippets). Neither may be copied into this repository.
- Decision: blocked until someone reads the terms on the source site or asks the author.

### 2.4 Enron email dataset (CMU copy)
- About 0.5 million messages from about 150 users, May 7, 2015 version, about 1.7 GB compressed (seen on source, page copy dated 2026-12-31).
- No licence on the page. It says the data was first published by the US energy regulator and asks users to be sensitive to the privacy of the people involved.
- Attachments are not included, some messages were removed on request, and invalid addresses were rewritten (seen on source). A page note dated April 2026 reports a flaw that allowed forged mailboxes; it says this probably does not affect language work.
- It has no phishing and no labels. It is real corporate mail with personal data, and 1.7 GB is a lot for this laptop. Not used.

### 2.5 Phishing Email Curated Datasets (Zenodo 8339691)
- Eleven CSV files, about 449.3 MB as listed (seen on source, page copy dated 2026-12-30): CEAS_08, Enron, Ling, Nazario, Nazario_5, Nigerian_5, Nigerian_Fraud, SpamAssasin, TREC_05, TREC_06, TREC_07. Licence CC BY 4.0. Version 1, published 2023-09-13. The page says the datasets span 1995 to 2022.
- The page does not describe the columns. I do not know whether raw headers are kept, and I expect they are not, because CSV versions of mail usually hold text and a label. Not verified.
- A paper says the `_5` files mix Nazario with legitimate mail from SpamAssassin, TREC and CEAS (seen in third-party page), so they combine several sources in one label.
- The CC BY 4.0 licence covers the compilation. It does not change the terms of the messages inside it, which come from the corpora above. This is my reading, not legal advice.

### 2.6 Excluded for access reasons
- TREC spam corpora: a download page asks the user to accept an agreement first (seen in third-party page, a course copy).
- Cambridge Cybercrime Centre phishing emails: described as 50,000 or more messages over ten years in a 2020 talk. Access terms not seen.
- TExtPhish on Hugging Face: gated behind an agreement that requires destroying copies if it is violated (seen on source).

## 3. Problems that affect any evaluation

- **P1. Spam is not phishing.** SpamAssassin, TREC and CEAS are labelled spam versus ham. Treating spam as phishing mixes two problems. Phishing Pot may also contain spam (see 2.1).
- **P2. Each class comes from a different place and time.** Phishing from one source and legitimate mail from another lets a classifier learn the source, not the attack. A 2025 paper that merges these corpora lists outdated samples and inconsistent preprocessing among the known limits (seen in third-party page).
- **P3. Counts and labels are unreliable.** See 2.3 for the Nazario counts.
- **P4. Headers are altered, so authentication cannot be re-checked.** SpamAssassin replaced hostnames. Enron rewrote addresses. Phishing Pot asks contributors to replace the honeypot address and re-encode content. A DKIM signature covers headers and body, so any edit breaks it. That is my inference from how DKIM works, and I have not tested it on these files. SPF also needs today's DNS and the original sending IP.
  **Consequence:** SPF, DKIM and DMARC logic is tested on synthetic samples only. Public-corpus runs use content, URL and structure features only, and the report says so (SEC-06, AUTH-02).
- **P5. Campaigns repeat.** Phishing arrives in waves of near-identical messages. A random split puts near-copies on both sides and inflates results (ML-02). Rules: remove exact duplicates by SHA-256 of the raw message before any split, and split by source group or by time, never at random.
- **P6. Real samples carry live infrastructure.** URLs, IP addresses in `Received` lines, attachments and recipient addresses. See `docs/sample_handling.md`.
- **P7. Licences differ.** Non-commercial, "copyright stays with senders" and "not seen". Consequence: no real sample, excerpt or per-message feature file enters this repository. Only aggregate numbers are published.

## 4. URL and domain feeds (not email)

These hold links, not emails. They may serve Phase 5 as an offline blocklist, which would avoid sending a link to any third party (SEC-07). Nothing is decided here.
- **OpenPhish**: a free feed, updated every 6 hours (seen in third-party page, SpamAssassin plugin documentation). A separate academic programme gives 60 days of access with attribution for non-commercial research (seen on source). The terms of the free feed: not seen.
- **PhishTank**: a free CSV, updated hourly, with registration needed to avoid download limits (seen in third-party page). Terms: not seen.
- **Phishing.Database**: domain and link lists under the MIT licence (seen on source, GitHub page snippet).
- Rule: the same feed must not both label a sample and score it, or the evaluation becomes circular.

## 5. Decisions and proposed Tier B design

Recorded in the tracker as D23 to D27:
- **D23. Three layers of data.** (1) Synthetic samples, committed. (2) A frozen synthetic test set, committed, labelled as not real-world accuracy (EVAL-04). (3) An optional local-only check on public corpora (Tier B, not yet confirmed).
- **D24.** Real samples stay in `data/raw/` on this machine. Only aggregate numbers leave it. Real-sample runs use offline mode, with no lookups.
- **D25.** Authentication is evaluated on synthetic samples only (see P4).
- **D26.** If the Tier B check happens, the candidate pair is Phishing Pot (phishing) and the three SpamAssassin ham groups (legitimate, 4,150 messages). Nazario waits for its terms. Enron, the Zenodo CSVs, TREC and Cambridge are not used.

Proposed Tier B design, to be confirmed in Phase 7 or 12 and not binding yet:
- Report results per source, with a "confound probe": a model that sees only trivial features (date year, whether the message has an HTML part, number of `Received` lines). If that probe separates the classes well, the comparison is confounded and the report says so.
- Phishing Pot sample dates are not known. Count them on download before making any "same era" claim.
- Nothing is downloaded until the user says go. **The user said go on 2027-01-01** (section 8).

## 6. Not verified (do before any download)

- Nazario terms of use.
- Phishing Pot: real sample count, sample dates, and how much of it is spam.
- SpamAssassin: how the labels were made.
- Whether any of these corpora keeps its original authentication headers.
- Every size above, which I read from pages and did not measure.
- The LICENSE text for Phishing Pot was read through a page copy dated 2026-11-03. Check the live file before downloading.

## 7. What was read

Source pages, with the date of the page copy where the tool showed one: Phishing Pot README (2026-10-28) and LICENSE (2026-11-03); Zenodo record 8339691 (2026-12-30); SpamAssassin public corpus readme (2026-12-31); CMU Enron page (2026-12-31).
Search results and papers: the Nazario directory index; arXiv 2408.08967, 2507.17978, 1506.00037 and 2602.22250; the SpamAssassin phishing-plugin manual; the OpenPhish academic-use page; a University of Washington page with the TREC agreement; a Cambridge Cybercrime Centre talk; the Phishing.Database repository page; the TExtPhish dataset page.

## 8. Tier B decision and re-checks (Phase 2c, 2027-01-01)

**Decision (D41).** The user's goal is to show that the finished project works on real phishing emails. Synthetic samples cannot support that claim, so Tier B is now in scope: a local-only, held-out set of real mail, split and frozen by hash before any detection rule is written. Method and safety design: `docs/real_data_guide.md`.

**What will be downloaded (D44).**
- Phishing Pot: the repository as one `.zip`. Label by source: malicious.
- SpamAssassin ham: `20030228_easy_ham.tar.bz2`, `20030228_easy_ham_2.tar.bz2`, `20030228_hard_ham.tar.bz2`. Label by source: benign.
- Not downloaded: any spam archive; the `20021010` archives; Nazario (terms still not seen); everything else in section 1.

**Re-checked on 2027-01-01 (the tool showed page copies; dates given where shown).**
- SpamAssassin directory listing (copy dated 2026-12-29): 11 files, no checksums or signatures. Ham archives listed: `20021010_easy_ham` (1.6M), `20030228_easy_ham` (1.5M), `20030228_easy_ham_2` (1.0M), `20021010_hard_ham` (1.0M), `20030228_hard_ham` (1.0M). Sizes are rounded by the listing.
- SpamAssassin readme: easy_ham 2,500, hard_ham 250, easy_ham_2 1,400 messages; "Copyright for the text in the messages remains with the original senders."; "do NOT send these emails into a live email system"; messages are named by a message number and their MD5 checksum; the page mentions no extra file. It does not say how the `20021010` and `20030228` versions relate, which is why only the `20030228` ones are used.
- Phishing Pot: the README page shows no licence name and links to a LICENSE file. The LICENSE page (copy dated 2026-11-03) shows CC BY-NC 4.0. GitHub's own label for it is "other" in a third-party index, which fits a licence GitHub does not classify. The live file was not re-read. Size about 115 MB in that index (date not seen). The README asks for `.eml` files and shows an `email` folder. It has no malware-handling warning, so every sample is treated as live.

**Still not verified.** Whether the `20021010` and `20030228` easy_ham files overlap; how many Phishing Pot messages are ordinary spam; the dates of the Phishing Pot samples; the live Phishing Pot LICENSE text; whether a downloaded archive is unaltered (no checksums are published). The inventory on your machine answers the counts and the years; the rest stays open and is stated in the report.

**Answered by the download and freeze (2027-01-02).**
- The Phishing Pot zip is 1,356,662,193 bytes. The third-party index figure of about 115 MB was wrong as a download size.
- It holds 14,182 files in its email folder; 14,178 were accepted as email by the script (14,171 unique). The SpamAssassin ham archives gave 2,500, 1,400 and 250 messages, equal to the corpus readme.
- The Date headers answer the question about Phishing Pot dates: from 2019 to 2026, with 7,542 in 2026. The SpamAssassin ham is from 2002. Details and the frozen test digest are in `docs/real_data_guide.md` section 5.
- Still not verified: whether the `20021010` and `20030228` files overlap (the older ones were not downloaded); how many Phishing Pot messages are ordinary spam; the live Phishing Pot LICENSE text; whether the archives are unaltered.
