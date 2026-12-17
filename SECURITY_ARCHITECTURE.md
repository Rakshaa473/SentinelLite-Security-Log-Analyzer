# SentinelLite – Security Architecture

## Purpose
SentinelLite is an educational security-log analyzer. It parses sanitized authentication, firewall, and endpoint text logs, normalizes supported events, applies transparent detection rules, and presents analyst-review alerts.

## Architecture
1. **Input layer:** Bundled synthetic sample logs or user-selected `.log`/`.txt` files (maximum 1 MB each).
2. **Parsing layer (`analyzer.py`):** Regular expressions parse known log shapes into normalized event dictionaries with timestamps, source, event type, account, network fields, and raw evidence.
3. **Detection layer (`analyzer.py`):** Deterministic rules detect (a) at least three failed logins followed by success for the same user and source IP within ten minutes, (b) process creation under `/tmp`, (c) endpoint unusual-outbound alerts, and (d) firewall-denied traffic to port 4444.
4. **Presentation layer (`app.py`):** Streamlit displays event counts, alert severity, event timeline, evidence, recommendations, and CSV exports.
5. **Human review:** Analysts validate alerts against account ownership, endpoint telemetry, asset identity, and network context before response.

## Trust boundaries and data handling
- The browser sends uploaded text to the Streamlit app process for analysis.
- Application code does not write uploaded file contents to disk or execute them.
- Only synthetic or sanitized logs should be uploaded. Do not upload passwords, tokens, personal data, or confidential production logs to the public demo.
- The app uses no credentials, API keys, or external threat-intelligence services.
- The sample IP addresses are RFC 5737 documentation ranges and are not real threat infrastructure.

## Security controls
- File extension allow-list: `.log` and `.txt`.
- Per-file size limit: 1 MB.
- UTF-8 decoding with invalid-file rejection.
- Uploaded content is parsed as text; it is never executed or interpreted as code.
- Rule output includes evidence and a recommended review, not an automated blocking action.
- No uploaded logs are persisted by the application.

## Limitations
- Supported log formats are intentionally narrow and documented in `analyzer.py`.
- Detection is rule-based; it can produce false positives and false negatives.
- Timestamps, host labels, and log integrity are not independently verified.
- Time proximity does not prove events share a source host. For example, the sample firewall source `10.0.0.15` is different from the authentication source `192.0.2.25` and is not attributed to it.
- SentinelLite is a capstone prototype, not a replacement for a production SIEM, EDR, or incident-response team.
