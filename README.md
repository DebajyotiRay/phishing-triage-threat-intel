# Phishing Email Triage & Threat Intelligence Platform

A defensive email-analysis project: parse suspicious emails, extract indicators,
check authentication evidence, enrich with threat intelligence, score risk with an
explainable rule engine, and export events to Splunk with Sigma detections.

**Status: Phase 1 (environment and repository) only.** Email parsing, enrichment,
scoring, Splunk and Sigma are not implemented yet. The current Streamlit page is an
environment health check.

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

## Test

```
python -m pytest -q
```

## Configuration

Copy `.env.example` to `.env` and fill in only the keys you have. All are optional.
`.env` is git-ignored. Never commit real keys.

## Layout (Phase 1)

| Path | Purpose |
|---|---|
| `app.py` | Streamlit entry point (health check for now) |
| `src/config.py` | Reads settings from environment; secrets never displayed |
| `src/health.py` | Environment health check |
| `tests/test_health.py` | Tests for config and health check |
| `requirements.txt`, `environment.yml` | Dependencies / Conda environment |
| `.env.example` | Placeholder configuration |
| `.gitignore` | Blocks secrets, venvs, real email samples |
| `pytest.ini` | Test configuration |

## Roadmap

Phase 2 data and safe samples, 3 parsing and IOC extraction, 4 authentication,
5 threat intel, 6 risk scoring, 7 optional ML, 8 Splunk, 9 Sigma, 10 full UI,
11 QA, 12 evaluation, 13 documentation and deployment.
