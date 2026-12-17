from __future__ import annotations

import csv
import io
from pathlib import Path

import pandas as pd
import streamlit as st

from analyzer import detect_alerts, parse_log_files

ROOT = Path(__file__).resolve().parent
SAMPLE_DIR = ROOT / "data" / "sample_logs"
MAX_UPLOAD_BYTES = 1_000_000

st.set_page_config(page_title="SentinelLite | Security Log Analyzer", page_icon="🛡️", layout="wide")
st.title("🛡️ SentinelLite")
st.subheader("Security Log Analyzer & Incident Dashboard")
st.caption("Capstone project • Rule-based triage of authentication, firewall, and endpoint logs")
st.warning(
    "Use synthetic or sanitized logs only. Do not upload passwords, tokens, personal data, "
    "or confidential production logs. Uploaded files are processed in this app session and "
    "are not intentionally written to disk by this application."
)

with st.sidebar:
    st.header("Data source")
    use_sample = st.checkbox("Include built-in synthetic sample logs", value=True)
    uploads = st.file_uploader(
        "Add .log or .txt files", type=["log", "txt"], accept_multiple_files=True,
        help="Supported lines: SSH login, sudo command, firewall ALLOW/DENY, and endpoint events.",
    )
    st.caption("Maximum upload size: 1 MB per file.")
    st.divider()
    st.markdown("**Detection rules**")
    st.caption("• 3+ failed logins then success within 10 minutes\n\n• Process created under /tmp\n\n• Endpoint outbound alert\n\n• Firewall denial to port 4444")

log_files: list[tuple[str, str]] = []
source_names: list[str] = []
if use_sample:
    for path in sorted(SAMPLE_DIR.glob("*.log")):
        log_files.append((path.name, path.read_text(encoding="utf-8")))
        source_names.append(path.name)

upload_warnings: list[str] = []
for uploaded in uploads or []:
    data = uploaded.getvalue()
    if len(data) > MAX_UPLOAD_BYTES:
        upload_warnings.append(f"Skipped {uploaded.name}: larger than 1 MB.")
        continue
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        upload_warnings.append(f"Skipped {uploaded.name}: not valid UTF-8 text.")
        continue
    log_files.append((uploaded.name, text))
    source_names.append(uploaded.name)

for message in upload_warnings:
    st.warning(message)

if not log_files:
    st.info("Select the bundled sample logs or upload sanitized .log/.txt files to begin.")
    st.stop()

events, skipped_lines = parse_log_files(log_files)
alerts = detect_alerts(events)

if not events:
    st.error("No supported log entries were found. Check the log format and try again.")
    st.stop()

high_count = sum(alert["severity"] == "High" for alert in alerts)
medium_count = sum(alert["severity"] == "Medium" for alert in alerts)
col1, col2, col3, col4 = st.columns(4)
col1.metric("Events parsed", len(events))
col2.metric("Alerts generated", len(alerts))
col3.metric("High priority", high_count)
col4.metric("Skipped lines", skipped_lines)

st.caption("Sources loaded: " + ", ".join(source_names))
tabs = st.tabs(["Overview", "Alerts", "Event timeline", "About & limitations"])

with tabs[0]:
    st.markdown("### Event distribution")
    event_counts = pd.Series([event["event_type"] for event in events]).value_counts()
    st.bar_chart(event_counts)
    st.markdown("### Analyst summary")
    if high_count:
        st.error(f"{high_count} high-priority alert(s) need prompt analyst review.")
    elif alerts:
        st.warning("Alerts were generated. Review their evidence and context.")
    else:
        st.success("No configured detection rules matched the loaded events.")
    st.write(
        "The dashboard applies transparent rules to the loaded data. A generated alert is a "
        "triage lead, not proof of compromise. Validate it against account ownership, endpoint "
        "telemetry, and network records."
    )

with tabs[1]:
    st.markdown("### Detection alerts")
    if alerts:
        severity_options = ["High", "Medium"]
        selected = st.multiselect("Filter by severity", severity_options, default=severity_options)
        visible_alerts = [a for a in alerts if a["severity"] in selected]
        alert_rows = [{
            "Time": a["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            "Severity": a["severity"], "Category": a["category"],
            "Alert": a["title"], "Entity": a["entity"], "Source IP": a["source_ip"],
        } for a in visible_alerts]
        st.dataframe(pd.DataFrame(alert_rows), hide_index=True, width="stretch")
        for alert in visible_alerts:
            with st.expander(f"{alert['severity']} • {alert['title']} • {alert['timestamp']:%H:%M:%S}"):
                st.write("**Evidence:**", alert["evidence"])
                st.write("**Recommended review:**", alert["recommendation"])
        alert_csv = pd.DataFrame(alert_rows).to_csv(index=False).encode("utf-8")
        st.download_button("Download visible alerts (CSV)", alert_csv, "sentinellite_alerts.csv", "text/csv")
    else:
        st.success("No alerts generated for the selected data.")

with tabs[2]:
    st.markdown("### Normalized event timeline")
    event_rows = [{
        "Timestamp": e["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
        "Source": e["source"], "Event": e["event_type"],
        "User": e["user"], "Source IP": e["src_ip"],
        "Destination IP": e["dst_ip"], "Port": e["port"],
        "Details": e["detail"],
    } for e in events]
    event_df = pd.DataFrame(event_rows)
    st.dataframe(event_df, hide_index=True, width="stretch")
    st.download_button(
        "Download normalized events (CSV)", event_df.to_csv(index=False).encode("utf-8"),
        "sentinellite_events.csv", "text/csv",
    )

with tabs[3]:
    st.markdown("### How SentinelLite works")
    st.write("1. Reads supported text log formats. 2. Normalizes entries into timestamped events. 3. Applies documented detection rules. 4. Displays alerts and an event timeline.")
    st.markdown("### Important limitations")
    st.markdown(
        "- This is an educational, rule-based prototype, not a commercial SIEM or EDR.\n"
        "- It only detects the patterns covered by its rules and may miss other threats.\n"
        "- Log timestamps and identities are trusted as supplied; the app does not verify them.\n"
        "- Events close in time are not automatically assumed to share the same source host.\n"
        "- The included sample IP addresses are documentation-only addresses.\n"
        "- Analysts must validate every alert before taking action."
    )
    st.markdown("### Privacy")
    st.write("The application does not write uploaded files or their contents to disk. Use synthetic or sanitized data only, especially when using the public hosted version.")
