# SentinelLite – Security Log Analyzer & Incident Dashboard

SentinelLite is a small defensive-security capstone that parses authentication, firewall, and endpoint logs, detects selected suspicious patterns, and presents evidence for analyst review.

## Features
- Bundled synthetic sample logs and sanitized log upload (`.log` / `.txt`, 1 MB per file).
- Normalized chronological event timeline.
- Rule-based alerts for repeated failed logins followed by success, process creation under `/tmp`, endpoint outbound alerts, and firewall-denied traffic to port 4444.
- Severity metrics, event distribution, alert details, and CSV downloads.
- Unit tests and documented architecture, testing, and incident response.

## Sample results
With the bundled sample dataset, expected results are **14 parsed events, 4 alerts, 1 High-priority alert, and 0 skipped lines**.

## Run locally
Use Python 3.14 (the same version selected for the hosted app):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -v
streamlit run app.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`).

## Deploy
This app is designed for Streamlit Community Cloud. Push this repository to GitHub, connect GitHub at https://share.streamlit.io, choose this repository, branch `main`, and entrypoint `app.py`. In Advanced settings, select Python 3.14 to match local development. Streamlit Community Cloud assigns a `*.streamlit.app` URL.

## Repository contents
- `app.py` – Streamlit dashboard.
- `analyzer.py` – parsers and detection rules.
- `data/sample_logs/` – synthetic training logs.
- `tests/` – unit tests.
- `SECURITY_ARCHITECTURE.md` – architecture and trust boundaries.
- `TESTING_REPORT.md` – test cases and expected results.
- `INCIDENT_RESPONSE_PLAN.md` – analyst response guidance.
- `LEARNING_NOTES.md` – capstone learning notes.
- `DEMO_SCRIPT.md` – short demo walkthrough.

## Safety and limitations
Use synthetic or sanitized logs only. Never upload passwords, tokens, personal data, or confidential production logs to the public demo. Uploaded contents are processed in the app session and are not intentionally written to disk by the application. The app is a rule-based educational prototype, not a production SIEM or EDR; alerts require human validation and do not prove compromise.

## Additional capstone documentation
- `PROJECT_SCOPE.md` – scope and deliverable checklist.
- `SECURITY_ARCHITECTURE.md` – component flow, trust boundaries, and data handling.
- `TESTING_REPORT.md` – test cases and verified expected results.
- `INCIDENT_RESPONSE_PLAN.md` – safe analyst response guidance.
- `DEMO_SCRIPT.md` – short demo walkthrough.
- `LEARNING_NOTES.md` – learning summary.
