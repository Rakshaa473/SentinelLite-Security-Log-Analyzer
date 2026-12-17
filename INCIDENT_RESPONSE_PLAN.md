# SentinelLite – Incident Response Guidance

This prototype provides investigation leads only. Do not trigger automated containment based solely on a SentinelLite alert.

1. **Validate:** Confirm the time zone, source logs, account owner, host identity, and whether the activity was expected.
2. **Preserve evidence:** Retain original logs, hashes where available, timestamps, and chain-of-custody notes according to organizational policy.
3. **Scope:** Check related authentication sessions, endpoint process details, parent process, file hash, and network connection telemetry.
4. **Contain (only when justified and authorized):** Follow the organization's incident process to restrict a confirmed compromised account or isolate a confirmed affected endpoint.
5. **Eradicate:** Remove confirmed malicious artifacts, close the exploited weakness, and rotate credentials where necessary.
6. **Recover:** Restore from trusted sources, validate controls, and monitor for recurrence.
7. **Learn:** Record timeline, root cause, control gaps, false positives, and improvements.

Never block the sample documentation IP addresses as real malicious infrastructure. The dashboard's alert is not proof of compromise.
