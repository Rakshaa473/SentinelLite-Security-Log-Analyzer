# Cybersecurity Capstone – Learning Notes

## Project
SentinelLite – Security Log Analyzer & Incident Dashboard.

## Concepts applied
- Security log collection and normalization.
- Authentication, firewall, and endpoint event types.
- Rule-based detection and threshold logic.
- Event timeline construction.
- Indicators of Compromise as investigation leads.
- Severity triage and analyst validation.
- Evidence-based incident response recommendations.

## Detection scenario
The synthetic sample contains three failed administrator login attempts followed by a successful login from the same source IP within ten minutes. SentinelLite generates one High authentication alert. Other rules flag a process created under `/tmp`, an endpoint outbound-activity alert, and a firewall-denied connection to port 4444.

## Important analytical limitation
The firewall records use source `10.0.0.15`, while the suspicious authentication events use `192.0.2.25`. The prototype keeps these identities separate; temporal proximity alone does not prove they belong to the same host or attacker.

## Learning outcome
The capstone demonstrates how to parse known log formats, normalize events, create transparent detection rules, present an analyst dashboard, test detection logic, and document architecture, limitations, and response guidance.
