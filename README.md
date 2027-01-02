# Phishing Email Triage & Threat Intelligence Platform

A defensive email-analysis project: parse suspicious emails, extract indicators,
check authentication evidence, enrich with threat intelligence, score risk with an
explainable rule engine, and export events to Splunk with Sigma detections.

**Status: Phases 0 to 5 done (Phase 4 is offline only) and Phase 6 built (requirements, environment, labelled test data, a frozen local test set of real mail, a safe email parser, an offline indicator extractor, a first command that writes a provisional triage report with three mechanical rules, an offline reader of the SPF, DKIM and DMARC claims in a message's headers, read-only threat-intelligence lookups that preview by default, and an explainable rule-based risk score that is a triage aid and not a probability; all tested on synthetic mail and invented provider answers only, none on real mail and none against a live account yet).** Splunk and Sigma are not implemented yet. The current
Streamlit page is an environment health check. The three provisional rules are a thin slice, not a detector: no accuracy is claimed, and the counts in `docs/triage.md` are on 16 invented emails.

> This is an analyst-assistance and triage prototype, not an email gateway.
> Every email is treated as untrusted data. The app never opens URLs or runs
> attachments from a message.

## Setup on Windows 11 (Anaconda Prompt)

Everything (Conda environment, package caches, temp files) is kept on drive E: so C: stays free.
Paths contain no spaces on purpose, to avoid Conda/pip problems.

```
cd /d "E:\DCE FILES\EmailPhisingDetection"
scripts\dev_env.bat
conda create --prefix E:\envs\phishing-triage python=3.12 -y
scripts\dev_env.bat
pip install -r requirements.txt
```

Run `scripts\dev_env.bat` at the start of every Anaconda Prompt session: it points the caches
and temp folder at E: and activates the environment. (The first call only sets things up, because
the environment does not exist yet; the second call activates it.)

## Run

```
streamlit run app.py
```

Open the URL Streamlit prints (usually http://localhost:8501).

## Triage one email (provisional)

```
python -m src.triage data\samples\synthetic_v2\syn-1002.eml
python -m src.triage a.eml b.eml --out reports --csv indicators.csv
```

The command reads each file as bytes only, never opens links or attachments, and refuses
anything under `data/raw`. See `docs/triage.md`.

## Risk score

```
python -m src.score data\samples\synthetic_v2\syn-1002.eml --synthetic-brands
python -m src.score a.eml --enrichment a.enrich.json --policy my_policy.json
```

The score adds hand-chosen rule weights and gives low, medium, high or inconclusive with the reasons, the
supporting indicators, the missing evidence and a recommended action. It is a triage aid: it is not a
probability and it is not calibrated. Missing data and failed lookups never raise it. See `docs/risk_scoring.md`.

## Threat-intelligence lookups (optional)

```
python -m src.enrich a.eml            preview: shows what would be sent; sends nothing
python -m src.enrich a.eml --mock     offline synthetic results
python -m src.enrich a.eml --send     real read-only lookups at providers that have a key
```

Only registered domains, global IP addresses and attachment hashes are ever sent, never message text
or links, and a missing report is "unknown", never "clean". Keys are optional. See `docs/threat_intel.md`.

## Test

```
python -m pytest -q
python -m src.dataset validate
python -m src.dataset verify-freeze
python scripts/make_fixtures.py --check
python scripts/shortcut_probe.py
```

`pytest` runs the health-check, dataset, real-archive ingest, probe, parser, indicator, triage, authentication, threat-intelligence and risk-scoring tests (1,291 in all; a few are skipped on Windows, where links to folders may not be allowed). The other four
commands check the labelled dataset: the labels match the raw files, the frozen test set is
unchanged, the generator reproduces every file byte for byte, and no single structural
feature separates malicious from benign mail too well.

## Configuration

Copy `.env.example` to `.env` and fill in only the keys you have. All are optional; setup steps are in `docs/threat_intel.md`.
`.env` is git-ignored. Never commit real keys.

## The test data

The project ships a small, fully synthetic, labelled set of emails (32 per version, 8
scenarios, verdicts malicious / suspicious / benign). They use reserved example names only.
Version 1 is kept but deprecated: a one-line rule on its authentication headers separated
malicious from benign mail perfectly on its test half, so it could not test a real detector.
Version 2 rebalances that, and the same one-line check scores 0.714 on it (always guessing
"malicious" scores 0.571). Both halves hold only 14 malicious-or-benign emails, and the
emails are invented, so scores on them are not real-world accuracy. Details are in
`docs/label_schema.md`.

## Layout (so far)

| Path | Purpose |
|---|---|
| `app.py` | Streamlit entry point (health check for now) |
| `src/config.py` | Reads settings from environment; secrets never displayed |
| `src/health.py` | Environment health check |
| `src/dataset.py` | Loads, validates, freeze-checks and exports the labelled dataset |
| `src/email_parser.py` | Safe parser: raw email bytes in, immutable record out; opens no file or network connection and renders nothing |
| `src/authentication.py` | Reads SPF, DKIM and DMARC claims from a saved message's headers and labels each with an evidence class; offline, so nothing is verified |
| `src/analyzer.py` | Provisional triage: parsed email to a JSON-ready report with three mechanical rules; never reads files or labels |
| `src/triage.py` | Command line: `python -m src.triage`; reads `.eml` bytes only, refuses `data/raw`, writes JSON and a CSV indicator report |
| `src/threat_intel.py` | VirusTotal, AbuseIPDB and urlscan.io lookups behind one schema, plus a mock provider; read-only, cached, rate-limited, keys hidden; the tests replace the network |
| `src/enrich.py` | Command line: `python -m src.enrich`; preview by default, `--mock` offline, `--send` for real lookups |
| `src/lookalike.py` | Look-alike domain and display-name checks (edit distance, look-alike characters, mixed alphabets) against a brand list; pure functions |
| `src/risk_scoring.py` | The explainable rule score: rules, weights, group caps, thresholds, categories and the report; a configurable policy; reads no file or label |
| `src/score.py` | Command line: `python -m src.score`; reads `.eml` bytes, an optional enrichment file and an optional policy file |
| `scripts/score_fixtures.py` | Scores the synthetic dev split and links each result to its label by hash; refuses the test split without a flag |
| `scripts/triage_fixtures.py` | Runs the synthetic dev split through the triage and links each report to its label by hash; refuses the test split without a flag |
| `scripts/make_fixtures.py` | Regenerates the synthetic emails, labels and split |
| `scripts/shortcut_probe.py` | Scores single structural features as one-line rules |
| `scripts/real_corpus.py` | Reads downloaded public mail archives as bytes, never extracting them (archives are never committed) |
| `scripts/real_probe.py` | Scores one-line structural rules on the dev half of the real set, to show how far era and source alone separate the classes |
| `data/samples/synthetic_v2/` | Current synthetic emails (`syn-1001` to `syn-1032`) |
| `data/samples/synthetic/` | Version 1 emails, frozen and deprecated |
| `data/labels/`, `data/splits/` | Ground-truth labels and the dev/test split, per version |
| `docs/requirements.md`, `docs/threat_model.md` | Requirements and threat model |
| `docs/datasets.md`, `docs/sample_handling.md` | Public dataset terms and sample-handling rules |
| `docs/label_schema.md` | Label schema, split, freeze and shortcut audit |
| `docs/real_data_guide.md` | How the optional real-mail test set is handled safely |
| `src/ioc_extractor.py` | Indicator extraction: URLs, host names, IP addresses, email addresses and attachment names from a parsed email, with defanged display forms and five mechanical findings; opens no file or network connection |
| `docs/indicators.md` | What the extractor finds, its five findings, its limits and its known gaps |
| `docs/authentication.md` | What authentication evidence can and cannot be checked offline, the evidence classes, limits and gaps |
| `docs/threat_intel.md` | What is sent, key setup, statuses, limits and known gaps of the lookups |
| `docs/risk_scoring.md` | The scoring formula, thresholds, every rule with its limits and false positives, and what the development messages showed |
| `docs/examples/` | Four example risk reports made from development messages |
| `docs/triage.md` | The provisional report, its three rules, the command, and how "never reads labels" is shown |
| `docs/parsing.md` | What the parser guarantees, its limits and its known gaps |
| `tests/` | Health, dataset, real-archive ingest, probe, parser, indicator, triage, authentication, threat-intelligence and risk-scoring tests |
| `requirements.txt`, `environment.yml` | Dependencies / Conda environment |
| `.env.example` | Placeholder configuration |
| `.gitignore`, `.gitattributes` | Blocks secrets and real email samples; keeps test-email bytes unchanged |
| `pytest.ini` | Test configuration |
