"""SentinelLite log parsing and deterministic rule-based alerting."""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable

TIMESTAMP = r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
AUTH_LOGIN_RE = re.compile(
    rf"^{TIMESTAMP}\s+\S+\s+sshd:\s+(?P<result>Failed|Successful) login for user (?P<user>\S+) from (?P<src_ip>\S+)$"
)
SUDO_RE = re.compile(
    rf"^{TIMESTAMP}\s+\S+\s+sudo:\s+(?P<user>\S+) executed command (?P<command>.+)$"
)
FIREWALL_RE = re.compile(
    rf"^{TIMESTAMP}\s+FIREWALL:\s+(?P<action>ALLOW|DENY) source=(?P<src_ip>\S+) destination=(?P<dst_ip>\S+) port=(?P<port>\d+) protocol=(?P<protocol>\S+)$"
)
ENDPOINT_RE = re.compile(rf"^{TIMESTAMP}\s+\S+:\s+(?P<message>.+)$")


def _event(timestamp: str, source: str, event_type: str, raw: str, **fields: str) -> dict:
    return {
        "timestamp": datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S"),
        "source": source,
        "event_type": event_type,
        "raw": raw,
        "user": fields.get("user", ""),
        "src_ip": fields.get("src_ip", ""),
        "dst_ip": fields.get("dst_ip", ""),
        "port": fields.get("port", ""),
        "detail": fields.get("detail", ""),
    }


def parse_line(line: str) -> dict | None:
    """Parse one supported synthetic auth, firewall, or endpoint log line."""
    raw = line.strip()
    if not raw:
        return None

    match = AUTH_LOGIN_RE.match(raw)
    if match:
        result = match.group("result")
        return _event(
            match.group("timestamp"), "Authentication",
            "Failed login" if result == "Failed" else "Successful login", raw,
            user=match.group("user"), src_ip=match.group("src_ip"),
        )

    match = SUDO_RE.match(raw)
    if match:
        return _event(
            match.group("timestamp"), "Authentication", "Privileged command", raw,
            user=match.group("user"), detail=match.group("command"),
        )

    match = FIREWALL_RE.match(raw)
    if match:
        action = match.group("action")
        return _event(
            match.group("timestamp"), "Firewall",
            "Firewall allowed connection" if action == "ALLOW" else "Firewall blocked connection",
            raw, src_ip=match.group("src_ip"), dst_ip=match.group("dst_ip"),
            port=match.group("port"), detail=match.group("protocol"),
        )

    match = ENDPOINT_RE.match(raw)
    if match:
        message = match.group("message")
        if message.startswith("New process created:"):
            event_type = "Process created"
            detail = message.split(":", 1)[1].strip()
        elif message.startswith("Privileged command executed by"):
            event_type = "Privileged activity"
            detail = message
        elif message == "Unusual outbound network connection detected":
            event_type = "Unusual outbound activity"
            detail = message
        elif message == "Security monitoring alert generated":
            event_type = "Monitoring alert"
            detail = message
        else:
            return None
        return _event(match.group("timestamp"), "Endpoint", event_type, raw, detail=detail)

    return None


def parse_log_files(log_files: Iterable[tuple[str, str]]) -> tuple[list[dict], int]:
    """Parse (filename, text) pairs; return chronological events and skipped lines."""
    events: list[dict] = []
    skipped = 0
    for _filename, text in log_files:
        for line in text.splitlines():
            if not line.strip():
                continue
            parsed = parse_line(line)
            if parsed is None:
                skipped += 1
            else:
                events.append(parsed)
    events.sort(key=lambda item: item["timestamp"])
    return events, skipped


def detect_alerts(events: list[dict]) -> list[dict]:
    """Apply transparent rules; alerts are leads for review, not proof of compromise."""
    alerts: list[dict] = []
    failures: dict[tuple[str, str], list[datetime]] = defaultdict(list)

    for event in events:
        if event["event_type"] == "Failed login":
            failures[(event["user"], event["src_ip"])].append(event["timestamp"])

    for event in events:
        if event["event_type"] == "Successful login":
            key = (event["user"], event["src_ip"])
            recent = [
                when for when in failures.get(key, [])
                if timedelta(0) <= event["timestamp"] - when <= timedelta(minutes=10)
            ]
            if len(recent) >= 3:
                alerts.append({
                    "timestamp": event["timestamp"], "severity": "High",
                    "category": "Authentication", "title": "Repeated failed logins followed by success",
                    "entity": event["user"], "source_ip": event["src_ip"],
                    "evidence": f"{len(recent)} failed attempts for this user and IP within 10 minutes, then a successful login.",
                    "recommendation": "Verify the login with the account owner; review MFA, session activity, and authentication records.",
                })

        if event["event_type"] == "Process created" and event["detail"].startswith("/tmp/"):
            alerts.append({
                "timestamp": event["timestamp"], "severity": "Medium",
                "category": "Endpoint", "title": "Process created in a temporary directory",
                "entity": event["detail"], "source_ip": "",
                "evidence": "The process path is under /tmp. Location alone does not prove maliciousness.",
                "recommendation": "Verify the file owner, hash, parent process, signature, and whether the process is expected.",
            })

        if event["event_type"] == "Unusual outbound activity":
            alerts.append({
                "timestamp": event["timestamp"], "severity": "Medium",
                "category": "Network", "title": "Endpoint reported unusual outbound activity",
                "entity": "SERVER01", "source_ip": "",
                "evidence": "The endpoint log contains an unusual outbound connection alert without destination details.",
                "recommendation": "Collect process-to-connection telemetry and verify the destination, owner, and business purpose.",
            })

        if event["event_type"] == "Firewall blocked connection" and event["port"] == "4444":
            alerts.append({
                "timestamp": event["timestamp"], "severity": "Medium",
                "category": "Firewall", "title": "Firewall blocked a connection to port 4444",
                "entity": event["dst_ip"], "source_ip": event["src_ip"],
                "evidence": f"A connection from {event['src_ip']} to {event['dst_ip']}:{event['port']} was denied.",
                "recommendation": "Review the firewall rule and surrounding host telemetry; a blocked attempt is not evidence of successful access.",
            })

    alerts.sort(key=lambda item: item["timestamp"], reverse=True)
    return alerts
