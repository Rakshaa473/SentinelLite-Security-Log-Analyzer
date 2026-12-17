# SentinelLite – Testing Report

## Test environment
- Python 3.14.x
- Streamlit 1.68.0
- Synthetic sample logs in `data/sample_logs/`
- Unit tests in `tests/test_analyzer.py`

## Test cases
| ID | Test | Expected result |
|---|---|---|
| T01 | Parse bundled authentication, firewall, and endpoint logs | 14 events parsed; 0 skipped |
| T02 | Three failed admin logins followed by success from the same IP within 10 minutes | One High authentication alert |
| T03 | Apply all sample detection rules | Four alerts total |
| T04 | Check firewall alert attribution | Firewall source remains `10.0.0.15`; it is not misattributed to `192.0.2.25` |
| T05 | Parse a malformed line | No event produced; line counted as skipped |
| T06 | Upload a file larger than 1 MB | File is skipped with a warning |
| T07 | Upload text that is not valid UTF-8 | File is skipped with a warning |

## Execution
Run:
```bash
python -m unittest discover -s tests -v
streamlit run app.py
```

## Verified sample results
The bundled sample dataset was checked with the parser and detection tests:
- Events parsed: 14
- Alerts: 4
- High-priority alerts: 1
- Skipped lines: 0
- Unit tests: 5 passed

## Notes
The sample dataset is synthetic and includes documentation-only IP addresses. These tests verify the prototype's parsing and configured rules; they do not establish detection effectiveness against real attacks or prove a real compromise.
