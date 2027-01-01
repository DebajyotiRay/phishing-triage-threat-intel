# Requirements

**Project:** Phishing Email Triage & Threat Intelligence Platform
**Status:** DRAFT v0.1 for review (Phase 0), 2026-12-29
**Applies to:** the whole project. Later phases implement and verify these requirements.

This is a defensive analyst-assistance tool. It is a triage aid, not an email gateway, and it does
not replace a production security operations team.

## 1. Users and purpose

- **Primary user:** a SOC analyst (or student) triaging one suspicious email at a time who needs
  evidence, not just a verdict.
- **Secondary user:** a reviewer assessing the project (code, tests, documentation, measured results).
- **Purpose:** parse a suspicious email safely, extract indicators, report authentication evidence
  honestly, enrich indicators with free threat-intelligence APIs, score risk with transparent rules,
  compare against a simple ML baseline, export events to Splunk, express detections as Sigma rules
  converted to SPL and KQL and mapped to MITRE ATT&CK, and document worked investigations.

## 2. How to read this document

- **shall** = mandatory (Tier A). **may** = optional (Tier B).
- Every requirement has an ID. Tests, documents and reports refer to these IDs.
- **Verified by:** `T` automated test, `R` recorded run (output kept), `D` document review,
  `M` manual check by the author. A requirement is "met" only when its verification has actually
  happened and the result is recorded. Until then it is "not yet verified".
- Estimates, limits and numeric thresholds are set in the phase that implements them and recorded
  there. They are not promised here.

## 3. Scope tiers

| Tier | Contents |
|---|---|
| A (must ship) | Safe parsing, IOC extraction, authentication analysis, enrichment, rule-based scoring, minimal ML comparison, JSON/CSV export, labelled dataset, live Splunk integration, Sigma rules converted to SPL and KQL with ATT&CK mapping, five investigation reports, Streamlit app, tests, evaluation, documentation |
| B (stretch) | Small local embedding model for the ML comparison; optional local-only check on a public corpus that is never committed; hosted safe-mode demo (only if the Phase 13 checks pass) |

## 4. Safety and security requirements (SEC)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| SEC-01 | The tool shall never open, browse to, fetch or click any URL extracted from an email. | all | T (network blocked during parsing and scoring tests), D |
| SEC-02 | The tool shall never execute, open or render attachments, macros, scripts or active HTML. HTML is handled as inert text only. | 3, 10 | T, D |
| SEC-03 | All email-derived strings (headers, bodies, filenames, URLs, extracted values) shall be treated as untrusted. They shall be escaped on display and never passed to a shell, `eval`, or an unsanitised file path. | 3, 10 | T, D |
| SEC-04 | The sender display name shall not be trusted as evidence of identity. | 3, 6 | T |
| SEC-05 | An `Authentication-Results` header shall be treated as a claim, not proof, unless its provenance is trusted. | 4 | T, D |
| SEC-06 | The tool shall never invent an authentication result when DNS, message or trusted-header evidence is missing. | 4 | T |
| SEC-07 | Email bodies, attachment contents, credentials and personal data shall never be sent to an external service. Enrichment shall send only the minimum indicator needed, and the tool shall show which indicators go to which service. | 5, 10 | T, D |
| SEC-08 | Only documented, supported API endpoints shall be used, within each provider's rate limits and terms. | 5 | D, T (mocked) |
| SEC-09 | No secret (API key, token, password) shall appear in the repository, README, screenshots, fixtures, logs or UI. | all | T, R (secret scan in Phase 11) |
| SEC-10 | Potentially malicious indicators shall be defanged in the UI, documentation, logs and screenshots (for example `hxxps://example[.]com/path`). This is a display transformation only; the canonical value is kept internally. | 3, 10 | T |
| SEC-11 | A failed lookup, missing key, rate limit or absent result shall never be treated as evidence that an indicator is malicious or safe. | 5, 6 | T |
| SEC-12 | The tool shall fail safely on malformed files, unavailable APIs, rate limits and unparsable indicators. | all | T |
| SEC-13 | Test fixtures shall be harmless and synthetic. No real private email shall enter the repository. | 2 | D, M |
| SEC-14 | The tool shall enforce resource limits on input size, MIME nesting depth, number of parts and analysis time. The values are set and recorded in Phase 3. | 3 | T |

## 5. Functional requirements

### 5.1 Input and parsing (IN)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| IN-01 | The tool shall accept a raw `.eml` file and pasted email text. | 3, 10 | T |
| IN-02 | The tool shall reject empty, oversized or invalid uploads with a clear message. | 3, 10 | T |
| IN-03 | The tool shall extract, where present: From, To, Cc, Reply-To, Return-Path, Subject, Date, Message-ID, Received headers, Authentication-Results, MIME content types, plain-text body, and the HTML body as inert text. | 3 | T |
| IN-04 | The tool shall handle missing headers, malformed messages, multipart and nested MIME, encoded subjects and unusual character encodings without crashing. | 3 | T |
| IN-05 | The tool shall report attachment filename, MIME type and size, and the SHA-256 hash when attachment bytes are available. Attachment content is never opened. | 3 | T |
| IN-06 | Parsing shall be separate from scoring. | 3 | D |

### 5.2 Indicator extraction (IOC)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| IOC-01 | The tool shall extract URLs, domains and subdomains (public-suffix aware), IPv4 and IPv6 addresses, and email addresses. | 3 | T |
| IOC-02 | Each indicator shall record its source and context (which header or body part). | 3 | T |
| IOC-03 | The same indicator shall be de-duplicated and shall not be counted twice without justification. | 3, 6 | T |
| IOC-04 | The tool shall flag sender and Reply-To mismatches and suspicious URL patterns. | 3, 6 | T |

### 5.3 Authentication analysis (AUTH)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| AUTH-01 | The tool shall interpret SPF, DKIM and DMARC results present in headers, including pass, fail, softfail, neutral, none, temperror and permerror where applicable. | 4 | T |
| AUTH-02 | Every authentication finding shall carry an evidence class: trusted-reported, unverified claim, independently verified, or missing/indeterminate. | 4 | T |
| AUTH-03 | The tool shall document what it can and cannot verify offline from a saved `.eml`. | 4 | D |
| AUTH-04 | A single authentication failure shall not by itself make an email "malicious". | 4, 6 | T |
| AUTH-05 | The tool may perform optional independent checks (DNS, signature) where the necessary evidence exists. | 4 | T, R |

### 5.4 Threat-intelligence enrichment (TI)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| TI-01 | The tool shall integrate VirusTotal, AbuseIPDB and urlscan.io behind one provider interface that reads credentials from environment variables. | 5 | T (mocked) |
| TI-02 | urlscan.io shall be used read-only (existing results). Submission of URLs shall be disabled by default and shall need explicit configuration and a privacy review before it is ever implemented. | 5 | T, D |
| TI-03 | Every lookup result shall use one normalised schema recording provider, indicator type, lookup time and status. | 5 | T |
| TI-04 | Statuses shall distinguish at least: no report found, zero detections, detections found, API error, rate limited, missing key. A zero-detection report shall never be described as proof of safety. | 5 | T |
| TI-05 | The tool shall cache responses, avoid duplicate queries and handle timeouts, HTTP errors and rate limits. | 5 | T (mocked) |
| TI-06 | A mock provider shall exist so tests need no real keys and use no quota. It shall be used for sample mode and never be hardcoded into the real providers. | 5, 10 | T |
| TI-07 | The tool shall work with no API keys configured. | 5, 10 | T |

### 5.5 Risk scoring (RISK)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| RISK-01 | The tool shall compute an explainable rule-based score with configurable weights and thresholds and an explicit formula. | 6 | T, D |
| RISK-02 | Each rule shall be documented: what it detects, why it adds risk, weight, evidence required, limitations, likely false positives. | 6 | D |
| RISK-03 | Output categories shall be low, medium, high and inconclusive / insufficient evidence. | 6 | T |
| RISK-04 | Missing information or a failed lookup shall never raise the score. | 6 | T |
| RISK-05 | The report shall contain: score, category, reasons, supporting indicators, missing evidence, threat-intelligence status, recommended analyst action. | 6 | T |
| RISK-06 | The report shall state that the score is a triage aid and not a calibrated probability of maliciousness. | 6, 10 | D |
| RISK-07 | The tool shall include a look-alike domain check (edit distance and homoglyphs against a brand list). | 6 | T |

### 5.6 Minimal machine-learning comparison (ML)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| ML-01 | The tool shall provide a small, reproducible scikit-learn comparison: simple baselines first, then logistic regression on engineered features and TF-IDF. Seeds and versions shall be fixed and recorded. | 7 | T, R |
| ML-02 | No learned preprocessing (for example TF-IDF) shall be fitted before the train/test split. The split shall prevent near-duplicate or same-campaign messages leaking across it. | 2, 7 | T, D |
| ML-03 | Results shall be reported per class and compared with the rule baseline. A weak result shall be stated plainly. | 7, 12 | R, D |
| ML-04 | If the data is too small or unsuitable, the classifier shall be labelled experimental. No training data shall be invented. | 7 | D |
| ML-05 | No large language model (local or cloud) shall be part of this project. | all | D |
| ML-06 | A small local embedding model may be added, run once and cached. | 7 (Tier B) | R |

### 5.7 Reporting and export (OUT)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| OUT-01 | The tool shall export a structured JSON report per email and a CSV indicator report. | 3b, 10 | T |
| OUT-02 | Reports shall carry a `schema_version`. | 3b | T |
| OUT-03 | JSON export shall work with no Splunk and no API keys. | 3b | T |

### 5.8 Splunk integration (SIEM)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| SIEM-01 | The tool shall define and document a stable event schema (event time, email id, sender and Reply-To domains, sanitised subject or its hash, authentication summary, extracted domains and IPs, threat-intelligence summary, risk score and category, reason codes, model version, analysis status). | 8 | D, T |
| SIEM-02 | Events shall not contain full email bodies, attachment contents, secrets or unnecessary personal data. | 8 | T |
| SIEM-03 | The tool shall send events to Splunk over HTTP Event Collector, with timeout, authentication-failure and error handling and TLS verification on by default. A documented file-monitor method shall be the fallback. | 8 | T (mocked), R (live) |
| SIEM-04 | The HEC token shall come from the environment and shall never be committed. | 8 | T, R (secret scan) |
| SIEM-05 | The project shall provide at least four saved searches, alerts, and one triage dashboard, all based on fields the tool actually emits. | 8 | R (live) |
| SIEM-06 | The project shall be tested live in a local Splunk instance, and the result recorded. Anything not run live shall be labelled "not yet verified". | 8 | R |
| SIEM-07 | Whether HEC works on the Splunk Free licence shall be tested and the result documented. | 8 | R |

### 5.9 Detection engineering (DET)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| DET-01 | The project shall define a custom Sigma log source for the normalised events and provide 3 to 5 valid Sigma rules on it. | 9 | T (validation) |
| DET-02 | Each Sigma rule shall share its rule ID with the matching Python scoring rule. | 9 | T, D |
| DET-03 | Each Sigma rule shall be converted to SPL and to KQL with pySigma, using a processing pipeline written for the custom log source. Unsupported conversions shall be documented with a clearly labelled manual alternative. | 9 | R |
| DET-04 | Each rule shall carry an ATT&CK technique tag only when the detection behaviour justifies it, with a written rationale. Names and IDs shall be checked against official MITRE documentation. | 9 | D |
| DET-05 | The KQL output shall be tested on a free Azure Data Explorer cluster loaded with synthetic events only. A published table shall list which rules were executed there and which were only converted. No claim shall be made about Microsoft Sentinel or Defender behaviour. | 9 | R, D |
| DET-06 | A test shall check that the SPL, run in live Splunk on the labelled events, flags the same samples as the Python rules. Any disagreement shall be reported as a finding. | 9 | R |
| DET-07 | The documentation shall not claim that a rule detects every instance of the technique it is tagged with. | 9 | D |

### 5.10 Investigation write-ups (INV)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| INV-01 | The project shall include five synthetic investigation reports in `docs/investigations/`: a credential-link phish; a spoofed sender with failed authentication; a look-alike-domain business email compromise; a benign email that looks suspicious (a false positive); and one genuinely ambiguous case. | 9b | D |
| INV-02 | Each report shall contain a timeline, evidence, verdict, recommended action and a customer-style notification message. | 9b | D |
| INV-03 | Evidence in each report shall come from real runs of the pipeline and Splunk. Indicators shall be defanged and all data shall be synthetic. | 9b | D, R |

### 5.11 Dataset and labels (DATA)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| DATA-01 | Every synthetic sample shall have a ground-truth label: `verdict` (malicious, suspicious or benign), a scenario tag, an ATT&CK technique, and the expected indicators. "Suspicious" is a small set that is ambiguous on purpose. | 2 | D, T |
| DATA-02 | Every sample shall have a stable `sample_id`, a `synthetic: true` flag and a `schema_version`. | 2 | T |
| DATA-03 | The labelled dataset shall export to JSON and CSV. Triage outputs (verdict and evidence) shall export too, linked by `sample_id`. | 2, 3b | T |
| DATA-04 | The analyzer shall never read label fields. A test shall prove it. | 2, 3 | T |
| DATA-05 | The held-out test set shall be written and frozen before any scoring rule is written, and shall never be used for tuning. | 2 | D |
| DATA-06 | Every public dataset used shall have its source, terms, collection date, format (raw `.eml` or features only) and label quality recorded before use. Raw real samples shall never be committed. | 2 | D |

### 5.12 User interface (UI)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| UI-01 | The Streamlit app shall support upload and paste, and shall display parsed headers, authentication evidence, defanged indicators, threat-intelligence results, score, reasons and limitations. | 10 | M, T |
| UI-02 | The app shall offer JSON and CSV downloads and may send a sanitised event to Splunk when configured. | 10 | T, M |
| UI-03 | The app shall use no green or red status based on missing data alone, and shall distinguish verified, unverified, unavailable and unknown results. | 10 | M |
| UI-04 | The app shall work with no API keys and shall offer a sample mode using synthetic fixtures and mock results, clearly labelled as simulated. | 10 | T, M |
| UI-05 | The app shall show the data-handling policy and the limitations. | 10 | M |
| UI-06 | Email content shall be displayed as escaped text only, and the app shall not enable raw HTML rendering of email-derived content. | 10 | T |

### 5.13 Evaluation (EVAL)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| EVAL-01 | The evaluation shall report dataset size, class distribution, source, label provenance and split. | 12 | R |
| EVAL-02 | The evaluation shall report precision, recall, F1, false-positive rate and a confusion matrix, per class, alongside baselines. | 12 | R |
| EVAL-03 | Every number in a report shall come from a real run that can be reproduced with a documented command. No metric shall be invented. | 12 | R |
| EVAL-04 | Results on synthetic data shall be labelled as not representing real-world accuracy. | 12 | D |
| EVAL-05 | The system shall not be tuned on the test set. | 6, 12 | D |
| EVAL-06 | Where a result is weak, the report shall say so plainly. | 12 | D |

### 5.14 Documentation (DOC)

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| DOC-01 | The README shall cover: overview, problem statement, objectives, architecture diagram, technology stack, Windows 11 installation, Conda setup, optional API keys, safe sample handling, launching the app, running tests, running the evaluation, Splunk setup, validating Sigma rules, sample output, limitations, security and privacy, future improvements, and authorship notes. Methodology shall be documented separately. | 13 | D |
| DOC-02 | `.env.example` shall contain placeholders only, and `.env` shall be git-ignored. | 1, 13 | T, D |
| DOC-03 | Screenshots and sample outputs shall be genuinely produced, defanged and free of secrets, real emails and personal paths. | all | M |
| DOC-04 | The project shall not claim a feature, dashboard or deployment works unless it was tested and the result is recorded. | all | D |

## 6. Non-functional requirements (NFR)

| ID | Requirement | Verified by |
|---|---|---|
| NFR-01 | The project shall run on a Windows 11 laptop with Python 3.12, 16 GB RAM and no GPU. No Docker, WSL2, Flask or Wazuh shall be a core dependency. | R, D |
| NFR-02 | Everything outside the optional services shall work without API keys, without Splunk and without internet access. | T |
| NFR-03 | Automated tests shall need no network and no real keys, and shall run with one documented command (`python -m pytest -q`). | T |
| NFR-04 | Results shall be reproducible: fixed seeds, recorded dependency versions, documented commands. | R, D |
| NFR-05 | Each module shall have a defined purpose, meaningful code and tests. No placeholder shall be presented as a working feature. | D |
| NFR-06 | Performance figures (time per email, memory) shall be measured and recorded, never assumed. | R |
| NFR-07 | The repository shall stay small and clean: no secrets, private emails, raw datasets, models or virtual environments. | M, R |
| NFR-08 | A licence for the repository shall be chosen before release (Phase 13). | D |

## 7. Safe-mode public demo (DEMO)

A hosted demo is optional (Tier B) and shall be deployed only if the Phase 13 checks pass. If they do
not, the project ships with a local demonstration workflow only.

| ID | Requirement | Verified by |
|---|---|---|
| DEMO-01 | One explicit switch (`DEMO_MODE`) shall turn on all safe-mode behaviour below. The hosted deployment checklist shall confirm it is on. | T, M |
| DEMO-02 | One-click synthetic samples shall show simulated threat-intelligence results, clearly labelled as simulated. | T, M |
| DEMO-03 | Paste and upload may be allowed with a redaction warning and a smaller size limit than local use. | T, M |
| DEMO-04 | Analysis shall be in-session only. Nothing shall be written to disk or logs, and no email content shall be logged. | T |
| DEMO-05 | No external lookups shall run on visitor input. No API keys, HEC token or Splunk connection shall exist on the server. | T, D |
| DEMO-06 | A visible banner shall state that this is a demo, what it does not store, and its limits. | M |
| DEMO-07 | Before deploying, the host's terms, secret handling, upload limits, data retention and sleep behaviour shall be reviewed and recorded. | D |
| DEMO-08 | The project shall not claim a public deployment exists unless it does. | D |

The full version, with real enrichment using the user's own keys, runs locally from the repository.

## 8. Out of scope

- Blocking, quarantining or deleting mail, or any automated remediation.
- Acting as an email gateway or connecting to a live mailbox (IMAP, Microsoft Graph, Gmail API).
- Detonating attachments, sandboxing, browsing to URLs, or any dynamic analysis.
- Analysing attachment contents beyond metadata and a hash.
- Any large language model, local or cloud.
- Multi-user accounts, authentication or role management.
- A production Splunk deployment, Splunk Enterprise Security content, or any Sentinel or Defender deployment.
- Claims about real-world detection accuracy.
- Non-English language support beyond what the encoding handling gives for free; this is unverified.

## 9. Change control

- Changes to this document are made on purpose, dated and listed below.
- A requirement that cannot be met shall be changed here, not quietly dropped.

| Date | Change |
|---|---|
| 2026-12-29 | Draft v0.1 written for review |
