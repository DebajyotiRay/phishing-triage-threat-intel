# Sample handling policy

**Project:** Phishing Email Triage & Threat Intelligence Platform
**Status:** DRAFT v0.1 for review (Phase 2, part A), 2027-01-01
**Applies to:** every email file used by this project, real or synthetic.
**Requirements behind it:** SEC-01, SEC-02, SEC-07, SEC-09, SEC-10, SEC-13, DATA-04, DATA-06, ML-02.

There are two kinds of sample. They are handled very differently.

| | Synthetic | Real (public corpus) |
|---|---|---|
| Who wrote it | This project | Someone else, in the wild |
| Where it lives | `data/samples/synthetic/` (committed) | `data/raw/` (git-ignored, on this machine only) |
| Can it be committed | Yes | Never |
| Can it appear in screenshots, docs, posts | Yes | Never |
| Can the tool look up its indicators online | Yes, for tests with mocks; live only if a phase says so | No. Offline mode only |

## 1. Real samples

1. **Download only after the terms are recorded** in `docs/datasets.md` and the user has said go.
2. **Store only under `data/raw/<source-name>/`, as downloaded archives.** That folder is git-ignored. **Do not unpack or open them.** `scripts/real_corpus.py` reads an archive as plain bytes in memory and never extracts it (`docs/real_data_guide.md`). Keep the source, download date, archive SHA-256 (the script prints it) and the terms as read on that day in the local notes.
3. **Never open a real sample in a mail client, browser or Office program, and never double-click one.** Open files in a plain text editor, or let the analyzer read them. Do not put them in any mail folder. The SpamAssassin page itself warns against sending its messages into a live email system.
4. **Never forward, upload or paste** a real sample, or any part of it, into a mail system, an online scanner, a chat or an issue tracker (SEC-07).
5. **Never execute or extract attachments** (SEC-02). The analyzer reports name, type, size and SHA-256 only. Antivirus software may quarantine some files. That is expected; do not switch antivirus off or add exclusions.
6. **Real-sample runs use offline mode.** No threat-intelligence lookups, because they would send real indicators to third parties and use up free-tier quotas.
7. **What may be published from a real-sample run:** counts, class sizes, rates, confusion matrices and per-source summaries. Each number comes from a run that can be repeated with a documented command (EVAL-03).
   **What may not be published:** message text, subjects, senders, recipients, URLs, IP addresses, attachment names, hashes of individual messages (the local manifest holds them and never leaves the machine), message identifiers, screenshots of a message, or a per-message feature file. Quoting even one line is not allowed.
8. **Deduplicate before splitting.** Remove exact duplicates by SHA-256 of the raw message, then split by source group or time (ML-02).
9. **Stop using a corpus and delete its folder** if its terms change, or if you find the terms do not allow this use.
10. **Licence notes travel with the numbers.** A report that uses Phishing Pot cites it and states the CC BY-NC 4.0 licence.

## 2. Synthetic samples

A synthetic sample must be impossible to mistake for a real one, and unusable as an attack (SEC-13).

1. **Reserved names only.**
   - Domains: `example.com`, `example.net`, `example.org`, or names under the reserved top-level domains `.example`, `.test` and `.invalid` (RFC 2606).
   - IP addresses: the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737) and `2001:db8::/32` for IPv6.
   - Known gap, not yet verified: reserved top-level domains are not in the public suffix list, so the Phase 3 parser must be told about them explicitly, or registered-domain extraction will be wrong for them. Phase 3 must test this.
2. **Fictional organisations and people only.** No real brand, bank, company, person, phone number or street address. Look-alike-domain cases imitate a fictional brand's reserved domain, never a real brand.
3. **Not a template.** Lure text is short and generic. No copied brand layout, logo, or page kit, and no working payload.
4. **Harmless attachments.** If a scenario needs an attachment (for example a double file extension), the file content is a short marker text such as `SYNTHETIC FIXTURE - NOT A REAL FILE`. Never a macro, script, archive or executable.
5. **Authored authentication results.** `Authentication-Results` headers in fixtures are written by us. They are claims, not measurements (SEC-05). Real DKIM checks on synthetic mail need a test key and a local DNS stub; that is Phase 4 work.
6. **File names reveal nothing.** Use `syn-NNNN.eml`. No label words, no scenario names, so an analyzer that saw the name could not learn the answer.
7. **Labels live outside the `.eml`** in a separate labels file, with `sample_id`, `synthetic: true` and `schema_version` (DATA-01, DATA-02). The analyzer never reads it, and a test proves that (DATA-04). The exact layout is decided in part B.
8. **Indicators are defanged** wherever they appear in documentation, screenshots or posts (SEC-10).
9. **Only synthetic samples** may be shown in screenshots, documentation, the public demo and LinkedIn posts.

## 3. If something goes wrong

- **A real sample, key or personal address is staged or committed but not pushed:** stop and tell me. Unstage it (`git restore --staged <file>`) or reset the commit before any push. Run `git status` before every commit (this already happened once; see the Phase 1 notes).
- **It was pushed:** the public history is exposed. Tell me at once. Removing it from history is a separate decision, and the content must be treated as published.
- **A secret was exposed anywhere:** revoke or rotate it first, then clean up.

## 4. Review triggers

Update this policy when a new corpus is added, when the public demo is built (Phase 13), or when a corpus changes its terms.
