"""
Security Log Analysis Tool
===========================
A rule-based detection pipeline that ingests raw log data, applies threshold-based
rules using sliding windows, and outputs structured NDJSON incident reports with
severity scoring and MITRE ATT&CK technique mapping.

Author: Nathan Jethro Caspillo
Tech Stack: Python 3, Standard Library Only (no external dependencies)

Usage:
    python security_log_analyser.py                     # Analyse sample logs
    python security_log_analyser.py --input logs.json   # Analyse custom log file
    python security_log_analyser.py --help              # Show help
"""

import json
import sys
import os
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Any
import hashlib
import argparse


# =============================================================================
# SECTION 1: LOG GENERATOR
# =============================================================================
# WHY: We need realistic test data to validate every detection rule before
# deployment. Generating synthetic logs means we can test edge cases (e.g.
# exactly-at-threshold counts) without needing access to a live environment.
# =============================================================================

def generate_sample_logs() -> list[dict]:
    """
    Produces a list of synthetic log entries that simulate real-world attack
    patterns alongside normal activity.

    Each log entry contains:
        - timestamp  : ISO-8601 datetime string
        - source_ip  : Origin IP address
        - event_type : Category of event (login_failure, login_success, etc.)
        - user       : Account targeted or used
        - details    : Free-text description of what happened

    Returns:
        list[dict]: A mix of benign and malicious log entries sorted by time.

    Relevance to project:
        Without sample data, we cannot demonstrate or test the detection
        pipeline. These logs cover every attack pattern the tool detects:
        brute force, privilege escalation, port scanning, data exfiltration,
        and lateral movement.
    """
    base_time = datetime(2025, 3, 10, 8, 0, 0)
    logs = []

    # --- Normal activity baseline ---
    # Establishes what "normal" looks like so detection rules can contrast
    # against it. A tool that only sees attacks has no sense of false-positive rate.
    normal_events = [
        (0, "10.0.0.50", "login_success", "alice", "Successful SSH login"),
        (5, "10.0.0.51", "login_success", "bob", "Successful SSH login"),
        (10, "10.0.0.50", "file_access", "alice", "Read /var/log/syslog"),
        (15, "10.0.0.52", "login_success", "carol", "Successful web login"),
        (20, "10.0.0.50", "file_access", "alice", "Read /etc/hostname"),
        (60, "10.0.0.51", "login_success", "bob", "Successful SSH login"),
        (90, "10.0.0.53", "login_success", "dave", "Successful VPN login"),
        (120, "10.0.0.50", "file_access", "alice", "Read /home/alice/notes.txt"),
    ]

    for offset_min, ip, etype, user, detail in normal_events:
        logs.append({
            "timestamp": (base_time + timedelta(minutes=offset_min)).isoformat(),
            "source_ip": ip,
            "event_type": etype,
            "user": user,
            "details": detail
        })

    # --- Brute force pattern ---
    # 12 failed logins from one IP within 5 minutes against the same account.
    # Simulates a dictionary/credential-stuffing attack.
    brute_force_start = base_time + timedelta(minutes=30)
    for i in range(12):
        logs.append({
            "timestamp": (brute_force_start + timedelta(seconds=i * 20)).isoformat(),
            "source_ip": "192.168.1.100",
            "event_type": "login_failure",
            "user": "admin",
            "details": f"Failed password attempt #{i+1} via SSH"
        })

    # Attacker succeeds after the brute force
    logs.append({
        "timestamp": (brute_force_start + timedelta(seconds=260)).isoformat(),
        "source_ip": "192.168.1.100",
        "event_type": "login_success",
        "user": "admin",
        "details": "Successful SSH login after multiple failures"
    })

    # --- Privilege escalation pattern ---
    # Normal user suddenly performs admin-level actions. Indicates either
    # compromised credentials or insider threat.
    priv_esc_start = base_time + timedelta(minutes=40)
    priv_events = [
        (0, "privilege_change", "bob", "User bob added to sudoers group"),
        (1, "privilege_change", "bob", "User bob changed to root shell"),
        (2, "config_change", "bob", "Modified /etc/ssh/sshd_config"),
        (3, "config_change", "bob", "Modified /etc/passwd"),
        (4, "service_restart", "bob", "Restarted sshd service"),
    ]
    for offset, etype, user, detail in priv_events:
        logs.append({
            "timestamp": (priv_esc_start + timedelta(minutes=offset)).isoformat(),
            "source_ip": "10.0.0.51",
            "event_type": etype,
            "user": user,
            "details": detail
        })

    # --- Port scanning pattern ---
    # One IP probing many ports rapidly. Classic reconnaissance behaviour
    # that typically precedes an exploitation attempt.
    scan_start = base_time + timedelta(minutes=50)
    target_ports = [22, 80, 443, 3306, 5432, 8080, 8443, 3389, 21, 25,
                    110, 143, 993, 995, 1433, 27017, 6379, 9200, 5900, 8888]
    for i, port in enumerate(target_ports):
        logs.append({
            "timestamp": (scan_start + timedelta(seconds=i * 2)).isoformat(),
            "source_ip": "172.16.0.99",
            "event_type": "connection_attempt",
            "user": "unknown",
            "details": f"SYN packet to 10.0.0.10:{port}"
        })

    # --- Data exfiltration pattern ---
    # Large outbound transfers to an external IP. Could indicate stolen
    # data being moved off-network.
    exfil_start = base_time + timedelta(minutes=70)
    for i in range(6):
        logs.append({
            "timestamp": (exfil_start + timedelta(minutes=i * 2)).isoformat(),
            "source_ip": "10.0.0.50",
            "event_type": "data_transfer",
            "user": "alice",
            "details": f"Outbound transfer {(i+1) * 500}MB to 203.0.113.50"
        })

    # --- Lateral movement pattern ---
    # One compromised machine connecting to multiple internal hosts in
    # quick succession. Indicates an attacker pivoting through the network.
    lateral_start = base_time + timedelta(minutes=80)
    internal_targets = [
        "10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13",
        "10.0.0.14", "10.0.0.15", "10.0.0.16", "10.0.0.17"
    ]
    for i, target in enumerate(internal_targets):
        logs.append({
            "timestamp": (lateral_start + timedelta(seconds=i * 30)).isoformat(),
            "source_ip": "10.0.0.51",
            "event_type": "connection_attempt",
            "user": "bob",
            "details": f"SSH connection to {target}:22"
        })

    # Sort chronologically so the sliding window logic processes them in order
    logs.sort(key=lambda x: x["timestamp"])
    return logs


# =============================================================================
# SECTION 2: MITRE ATT&CK MAPPING
# =============================================================================
# WHY: MITRE ATT&CK is the industry-standard framework for categorising
# adversary behaviour. Mapping detections to ATT&CK techniques means the
# output speaks the same language as SOC teams, threat intelligence platforms,
# and compliance auditors. Without this, findings are just custom labels that
# require manual interpretation.
# =============================================================================

MITRE_ATTACK_MAP: dict[str, dict[str, str]] = {
    "brute_force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversary attempts to gain access by systematically "
                       "trying many passwords or credentials.",
        "url": "https://attack.mitre.org/techniques/T1110/"
    },
    "privilege_escalation": {
        "technique_id": "T1548",
        "technique_name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "description": "Adversary bypasses or abuses mechanisms designed to "
                       "control elevated privileges on a system.",
        "url": "https://attack.mitre.org/techniques/T1548/"
    },
    "port_scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic": "Discovery",
        "description": "Adversary scans for services running on remote hosts "
                       "to identify exploitable targets.",
        "url": "https://attack.mitre.org/techniques/T1046/"
    },
    "data_exfiltration": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "description": "Adversary transfers stolen data out of the network "
                       "using non-standard channels or volumes.",
        "url": "https://attack.mitre.org/techniques/T1048/"
    },
    "lateral_movement": {
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": "Adversary uses valid credentials to pivot between "
                       "internal systems via remote services like SSH or RDP.",
        "url": "https://attack.mitre.org/techniques/T1021/"
    }
}


def get_mitre_mapping(detection_type: str) -> dict[str, str]:
    """
    Looks up the MITRE ATT&CK technique for a given detection type.

    Args:
        detection_type: Internal label (e.g. "brute_force", "port_scan")

    Returns:
        dict with technique_id, technique_name, tactic, description, and url.
        Falls back to "Unknown Technique" if no mapping exists.

    Relevance:
        Every incident report must include ATT&CK context so a SOC analyst
        can immediately understand what class of attack they are looking at
        and cross-reference with their threat intelligence feeds.
    """
    return MITRE_ATTACK_MAP.get(detection_type, {
        "technique_id": "N/A",
        "technique_name": "Unknown Technique",
        "tactic": "Unknown",
        "description": "No MITRE ATT&CK mapping available.",
        "url": ""
    })


# =============================================================================
# SECTION 3: SEVERITY SCORING
# =============================================================================
# WHY: Not all incidents are equal. A port scan from an internal IP is less
# urgent than active data exfiltration. Severity scoring lets downstream
# consumers (SIEM dashboards, alerting pipelines, human analysts) prioritise
# their response queue without reading every report in full.
# =============================================================================

def calculate_severity(detection_type: str, event_count: int,
                       time_window_minutes: float) -> dict[str, Any]:
    """
    Computes a severity score (0-100) and label based on detection type,
    event volume, and time compression.

    Scoring logic:
        1. Start with a base score per detection type (reflects inherent risk).
        2. Add a volume multiplier (more events = higher score, capped).
        3. Add a time compression bonus (same events in less time = more urgent).
        4. Clamp the final score to 0-100.

    Args:
        detection_type:       Which rule triggered (e.g. "brute_force")
        event_count:          How many events matched the rule
        time_window_minutes:  Duration over which the events occurred

    Returns:
        dict with "score" (int 0-100), "level" (str), and "priority" (int 1-4).

    Relevance:
        Without severity scoring, every alert looks the same. This function
        ensures that a 12-attempt brute force is scored higher than a 6-attempt
        one, and that attacks compressed into 60 seconds score higher than the
        same volume spread over 10 minutes.
    """
    # Base scores reflect the inherent danger of each attack category
    base_scores = {
        "brute_force": 40,
        "privilege_escalation": 60,
        "port_scan": 25,
        "data_exfiltration": 70,
        "lateral_movement": 55,
    }

    score = base_scores.get(detection_type, 30)

    # Volume multiplier: each event above threshold adds 2 points, max +20
    volume_bonus = min(event_count * 2, 20)
    score += volume_bonus

    # Time compression: faster attacks are more urgent
    if time_window_minutes > 0:
        compression = max(0, 15 - time_window_minutes)
        score += int(compression)

    # Clamp to 0-100
    score = max(0, min(100, score))

    # Map score to human-readable level and triage priority
    if score >= 80:
        level, priority = "CRITICAL", 1
    elif score >= 60:
        level, priority = "HIGH", 2
    elif score >= 40:
        level, priority = "MEDIUM", 3
    else:
        level, priority = "LOW", 4

    return {"score": score, "level": level, "priority": priority}


# =============================================================================
# SECTION 4: SLIDING WINDOW ENGINE
# =============================================================================
# WHY: Security events only become incidents when they cluster in time. A
# single failed login is noise; 10 in 60 seconds is an attack. The sliding
# window groups events by source and measures their density within a
# configurable time frame. This is the core mechanism that turns raw logs
# into actionable detections.
# =============================================================================

class SlidingWindow:
    """
    Groups events by a key (typically source IP) and tracks their timestamps
    within a configurable time window.

    The window "slides" forward: when a new event arrives, any events older
    than window_seconds are evicted before the count is checked against the
    threshold.

    Attributes:
        window_seconds: How far back to look (e.g. 300 = 5 minutes)
        threshold:      Minimum event count to trigger a detection
        events:         dict mapping keys to lists of timestamps

    Relevance:
        This is the engine beneath every detection rule. Without it, we
        would need to write bespoke time-grouping logic per rule, which
        is error-prone and hard to test. Centralising the window logic
        means every rule benefits from the same well-tested mechanism.
    """

    def __init__(self, window_seconds: int, threshold: int):
        self.window_seconds = window_seconds
        self.threshold = threshold
        self.events: dict[str, list[datetime]] = defaultdict(list)

    def add_event(self, key: str, timestamp: datetime) -> bool:
        """
        Records an event and checks whether the threshold is breached.

        Steps:
            1. Compute the cutoff time (now - window_seconds).
            2. Evict any timestamps older than the cutoff.
            3. Append the new timestamp.
            4. Return True if the count meets or exceeds the threshold.

        Args:
            key:       Grouping identifier (e.g. source IP)
            timestamp: When the event occurred

        Returns:
            True if the threshold is met, False otherwise.
        """
        cutoff = timestamp - timedelta(seconds=self.window_seconds)

        # Evict stale events
        self.events[key] = [t for t in self.events[key] if t > cutoff]

        # Record the new event
        self.events[key].append(timestamp)

        return len(self.events[key]) >= self.threshold

    def get_window_events(self, key: str) -> list[datetime]:
        """Returns all current timestamps for a given key."""
        return self.events.get(key, [])

    def get_count(self, key: str) -> int:
        """Returns the current event count for a given key."""
        return len(self.events.get(key, []))


# =============================================================================
# SECTION 5: DETECTION RULES
# =============================================================================
# WHY: Each function below encodes one specific attack pattern as a set of
# conditions. Writing these by hand (rather than importing a library) means
# we understand exactly what triggers each rule, can tune thresholds to
# our environment, and can explain every detection to an auditor or employer.
# =============================================================================

def detect_brute_force(logs: list[dict]) -> list[dict]:
    """
    Detects brute-force login attempts.

    Rule logic:
        If a single source IP generates >= 5 login_failure events within a
        300-second (5-minute) sliding window, flag it as a brute-force attempt.

    Why 5 in 5 minutes:
        This threshold balances sensitivity (catching real attacks) against
        specificity (not flagging a user who mistyped their password twice).
        Most credential-stuffing tools generate far more than 5 attempts per
        minute, so this catches them early without excessive false positives.

    MITRE ATT&CK: T1110 - Brute Force (Credential Access)

    Args:
        logs: Chronologically sorted list of log entries.

    Returns:
        List of incident dicts, one per offending source IP.
    """
    window = SlidingWindow(window_seconds=300, threshold=5)
    triggered_ips: set[str] = set()
    incidents = []

    for log in logs:
        if log["event_type"] != "login_failure":
            continue

        ip = log["source_ip"]
        ts = datetime.fromisoformat(log["timestamp"])

        if window.add_event(ip, ts) and ip not in triggered_ips:
            triggered_ips.add(ip)
            events = window.get_window_events(ip)
            time_span = (events[-1] - events[0]).total_seconds() / 60

            incidents.append({
                "detection_type": "brute_force",
                "source_ip": ip,
                "target_user": log["user"],
                "event_count": len(events),
                "first_seen": events[0].isoformat(),
                "last_seen": events[-1].isoformat(),
                "time_window_minutes": round(time_span, 2),
                "matched_events": [
                    {"timestamp": e.isoformat()} for e in events
                ]
            })

    return incidents


def detect_privilege_escalation(logs: list[dict]) -> list[dict]:
    """
    Detects privilege escalation attempts.

    Rule logic:
        If a single user generates >= 2 privilege_change or config_change
        events within a 600-second (10-minute) window, flag it.

    Why this matters:
        Legitimate privilege changes are rare and usually performed via
        change management. Multiple changes in quick succession strongly
        suggest a compromised account being used to establish persistence
        or elevate access.

    MITRE ATT&CK: T1548 - Abuse Elevation Control Mechanism (Privilege Escalation)

    Args:
        logs: Chronologically sorted list of log entries.

    Returns:
        List of incident dicts, one per offending user.
    """
    window = SlidingWindow(window_seconds=600, threshold=2)
    triggered_users: set[str] = set()
    incidents = []
    suspicious_types = {"privilege_change", "config_change"}

    for log in logs:
        if log["event_type"] not in suspicious_types:
            continue

        user = log["user"]
        ts = datetime.fromisoformat(log["timestamp"])

        if window.add_event(user, ts) and user not in triggered_users:
            triggered_users.add(user)
            events = window.get_window_events(user)
            time_span = (events[-1] - events[0]).total_seconds() / 60

            incidents.append({
                "detection_type": "privilege_escalation",
                "source_ip": log["source_ip"],
                "target_user": user,
                "event_count": len(events),
                "first_seen": events[0].isoformat(),
                "last_seen": events[-1].isoformat(),
                "time_window_minutes": round(time_span, 2),
                "actions_observed": [
                    l["details"] for l in logs
                    if l["user"] == user and l["event_type"] in suspicious_types
                ]
            })

    return incidents


def detect_port_scanning(logs: list[dict]) -> list[dict]:
    """
    Detects network port scanning activity.

    Rule logic:
        If a single source IP generates >= 10 connection_attempt events
        within a 60-second window, flag it as a port scan.

    Why 10 in 60 seconds:
        Normal applications open 1-3 connections. Scanning tools like nmap
        hit dozens of ports per second. A threshold of 10 in 60 seconds
        catches even cautious scans while ignoring normal multi-connection
        applications.

    MITRE ATT&CK: T1046 - Network Service Scanning (Discovery)

    Args:
        logs: Chronologically sorted list of log entries.

    Returns:
        List of incident dicts, one per scanning source IP.
    """
    window = SlidingWindow(window_seconds=60, threshold=10)
    triggered_ips: set[str] = set()
    incidents = []
    ports_per_ip: dict[str, set[int]] = defaultdict(set)

    for log in logs:
        if log["event_type"] != "connection_attempt":
            continue

        ip = log["source_ip"]
        ts = datetime.fromisoformat(log["timestamp"])

        # Extract port number from details string
        detail = log["details"]
        if ":" in detail:
            try:
                port = int(detail.split(":")[-1])
                ports_per_ip[ip].add(port)
            except ValueError:
                pass

        if window.add_event(ip, ts) and ip not in triggered_ips:
            triggered_ips.add(ip)
            events = window.get_window_events(ip)
            time_span = (events[-1] - events[0]).total_seconds() / 60

            incidents.append({
                "detection_type": "port_scan",
                "source_ip": ip,
                "target_user": "N/A",
                "event_count": len(events),
                "first_seen": events[0].isoformat(),
                "last_seen": events[-1].isoformat(),
                "time_window_minutes": round(time_span, 2),
                "unique_ports_scanned": len(ports_per_ip[ip]),
                "ports": sorted(ports_per_ip[ip])
            })

    return incidents


def detect_data_exfiltration(logs: list[dict]) -> list[dict]:
    """
    Detects potential data exfiltration based on outbound transfer volume.

    Rule logic:
        If a single user generates >= 3 data_transfer events within a
        900-second (15-minute) window, flag it.

    Why this matters:
        Normal file transfers are infrequent and small. Multiple large
        outbound transfers in a short window suggest stolen data being
        moved off-network, especially when directed at external IPs.

    MITRE ATT&CK: T1048 - Exfiltration Over Alternative Protocol

    Args:
        logs: Chronologically sorted list of log entries.

    Returns:
        List of incident dicts, one per offending user.
    """
    window = SlidingWindow(window_seconds=900, threshold=3)
    triggered_users: set[str] = set()
    incidents = []

    for log in logs:
        if log["event_type"] != "data_transfer":
            continue

        user = log["user"]
        ts = datetime.fromisoformat(log["timestamp"])

        if window.add_event(user, ts) and user not in triggered_users:
            triggered_users.add(user)
            events = window.get_window_events(user)
            time_span = (events[-1] - events[0]).total_seconds() / 60

            # Extract total data volume from details
            total_mb = 0
            for l in logs:
                if l["user"] == user and l["event_type"] == "data_transfer":
                    for word in l["details"].split():
                        if word.endswith("MB"):
                            try:
                                total_mb += int(word.replace("MB", ""))
                            except ValueError:
                                pass

            incidents.append({
                "detection_type": "data_exfiltration",
                "source_ip": log["source_ip"],
                "target_user": user,
                "event_count": len(events),
                "first_seen": events[0].isoformat(),
                "last_seen": events[-1].isoformat(),
                "time_window_minutes": round(time_span, 2),
                "estimated_data_volume_mb": total_mb
            })

    return incidents


def detect_lateral_movement(logs: list[dict]) -> list[dict]:
    """
    Detects lateral movement across internal hosts.

    Rule logic:
        If a single source IP initiates connection_attempt events to >= 5
        unique internal hosts within a 300-second (5-minute) window, flag it.

    Why this matters:
        Once an attacker compromises one machine, they pivot to others
        using stolen credentials or exploits. Rapid connections from one
        internal IP to many others is a strong indicator of this behaviour.

    MITRE ATT&CK: T1021 - Remote Services (Lateral Movement)

    Args:
        logs: Chronologically sorted list of log entries.

    Returns:
        List of incident dicts, one per offending source IP.
    """
    window = SlidingWindow(window_seconds=300, threshold=5)
    triggered_ips: set[str] = set()
    incidents = []
    targets_per_ip: dict[str, set[str]] = defaultdict(set)

    for log in logs:
        if log["event_type"] != "connection_attempt":
            continue

        ip = log["source_ip"]
        ts = datetime.fromisoformat(log["timestamp"])

        # Only flag internal-to-internal movement
        if not ip.startswith(("10.", "172.16.", "192.168.")):
            continue

        # Extract target IP from details
        detail = log["details"]
        for word in detail.split():
            if "." in word and ":" in word:
                target_ip = word.split(":")[0]
                if target_ip.startswith(("10.", "172.16.", "192.168.")):
                    targets_per_ip[ip].add(target_ip)

        if window.add_event(ip, ts) and ip not in triggered_ips:
            if len(targets_per_ip[ip]) >= 5:
                triggered_ips.add(ip)
                events = window.get_window_events(ip)
                time_span = (events[-1] - events[0]).total_seconds() / 60

                incidents.append({
                    "detection_type": "lateral_movement",
                    "source_ip": ip,
                    "target_user": log.get("user", "unknown"),
                    "event_count": len(events),
                    "first_seen": events[0].isoformat(),
                    "last_seen": events[-1].isoformat(),
                    "time_window_minutes": round(time_span, 2),
                    "unique_targets": len(targets_per_ip[ip]),
                    "target_hosts": sorted(targets_per_ip[ip])
                })

    return incidents


# =============================================================================
# SECTION 6: INCIDENT REPORT BUILDER
# =============================================================================
# WHY: Raw detection output is just data. To be actionable, each incident
# needs a unique ID, severity context, MITRE mapping, a confidence score,
# and recommended response actions. This function transforms a bare detection
# into a complete, self-contained incident report that a SOC analyst or
# automated playbook can act on immediately.
# =============================================================================

def build_incident_report(detection: dict) -> dict:
    """
    Enriches a raw detection with severity, MITRE mapping, confidence,
    and recommended actions to produce a complete incident report.

    Args:
        detection: Raw output from one of the detect_* functions.

    Returns:
        dict: A fully enriched incident report ready for NDJSON output.

    Report structure:
        - incident_id:     SHA-256 hash for deduplication
        - generated_at:    When the report was created
        - detection:       The original detection data
        - severity:        Score, level, and triage priority
        - mitre_attack:    ATT&CK technique mapping
        - confidence:      0.0-1.0 score based on event density
        - recommendations: Suggested response actions

    Relevance:
        This is what downstream systems consume. The structured format means
        it can be ingested by a SIEM, rendered on a dashboard, or fed into
        an automated incident response playbook without transformation.
    """
    detection_type = detection["detection_type"]
    event_count = detection["event_count"]
    time_window = detection.get("time_window_minutes", 0)

    # Severity scoring
    severity = calculate_severity(detection_type, event_count, time_window)

    # MITRE ATT&CK mapping
    mitre = get_mitre_mapping(detection_type)

    # Confidence scoring: higher event counts in shorter windows = more confident
    confidence = min(1.0, round(event_count / 20 + (1 / max(time_window, 0.1)) * 0.3, 2))

    # Recommended actions per detection type
    action_map = {
        "brute_force": [
            "Block source IP at firewall immediately",
            "Force password reset for targeted account",
            "Review authentication logs for successful logins from this IP",
            "Enable account lockout policy if not already active"
        ],
        "privilege_escalation": [
            "Disable the affected user account pending investigation",
            "Audit all recent changes made by this user",
            "Review sudo and group membership changes",
            "Check for unauthorised SSH keys or cron jobs"
        ],
        "port_scan": [
            "Block source IP at perimeter firewall",
            "Review IDS/IPS alerts for related exploit attempts",
            "Verify no services were compromised on scanned ports",
            "Update firewall rules to restrict unnecessary open ports"
        ],
        "data_exfiltration": [
            "Isolate the source host from the network immediately",
            "Identify what data was transferred and to where",
            "Preserve forensic evidence on the source machine",
            "Notify data protection officer if personal data involved"
        ],
        "lateral_movement": [
            "Isolate the compromised source host",
            "Reset credentials for the associated user account",
            "Scan all target hosts for signs of compromise",
            "Review network segmentation controls"
        ]
    }

    # Generate a deterministic incident ID from key fields
    id_seed = f"{detection_type}:{detection.get('source_ip')}:{detection.get('first_seen')}"
    incident_id = hashlib.sha256(id_seed.encode()).hexdigest()[:16]

    return {
        "incident_id": f"INC-{incident_id.upper()}",
        "generated_at": datetime.now().isoformat(),
        "detection": detection,
        "severity": severity,
        "mitre_attack": mitre,
        "confidence": confidence,
        "recommendations": action_map.get(detection_type, ["Investigate manually"])
    }


# =============================================================================
# SECTION 7: ANALYSIS PIPELINE
# =============================================================================
# WHY: This is the orchestration layer that ties everything together. It runs
# all detection rules against the log data, builds enriched reports for each
# finding, and sorts by severity so the most urgent incidents surface first.
# =============================================================================

def analyse_logs(logs: list[dict]) -> list[dict]:
    """
    Runs all detection rules against the provided logs and returns enriched
    incident reports sorted by severity (most critical first).

    Pipeline steps:
        1. Run each detection rule independently against the full log set.
        2. Collect all raw detections into a single list.
        3. Enrich each detection into a full incident report.
        4. Sort by severity score (descending) so critical items come first.

    Args:
        logs: Chronologically sorted list of log entries.

    Returns:
        list[dict]: Enriched incident reports, highest severity first.

    Relevance:
        This is the single function a consumer calls. Pass in logs, get back
        a prioritised list of incidents ready for output or integration.
    """
    all_detections = []

    # Run every detection rule
    detection_rules = [
        detect_brute_force,
        detect_privilege_escalation,
        detect_port_scanning,
        detect_data_exfiltration,
        detect_lateral_movement,
    ]

    for rule in detection_rules:
        detections = rule(logs)
        all_detections.extend(detections)

    # Enrich each detection into a full incident report
    reports = [build_incident_report(d) for d in all_detections]

    # Sort by severity: critical first
    reports.sort(key=lambda r: r["severity"]["score"], reverse=True)

    return reports


# =============================================================================
# SECTION 8: OUTPUT FORMATTER
# =============================================================================
# WHY: NDJSON (newline-delimited JSON) is the standard format for log
# pipelines. Each line is a self-contained JSON object, which means the
# output can be streamed into tools like jq, Elasticsearch, Splunk, or
# any SIEM without a custom parser. This design choice was made with
# downstream consumption in mind from the start.
# =============================================================================

def output_ndjson(reports: list[dict], filepath: str | None = None) -> str:
    """
    Formats incident reports as NDJSON (one JSON object per line).

    Args:
        reports:  List of enriched incident report dicts.
        filepath: Optional path to write the output file.

    Returns:
        The NDJSON string (also written to file if filepath is given).

    Relevance:
        NDJSON is chosen over a single JSON array because:
        1. It can be streamed line-by-line (memory efficient for large outputs).
        2. Each line is independently parseable (no need to load the full file).
        3. It is natively supported by Elasticsearch, jq, Splunk, and most
           log aggregation tools.
    """
    lines = [json.dumps(report, indent=None) for report in reports]
    output = "\n".join(lines) + "\n" if lines else ""

    if filepath:
        with open(filepath, "w") as f:
            f.write(output)

    return output


def print_summary(reports: list[dict]) -> None:
    """
    Prints a human-readable summary of all incidents to the console.

    Relevance:
        While NDJSON is the machine-consumable output, analysts also need a
        quick visual overview. This function provides that without requiring
        external tooling.
    """
    print("\n" + "=" * 70)
    print("  SECURITY LOG ANALYSIS REPORT")
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)

    if not reports:
        print("\n  No incidents detected.\n")
        return

    # Summary statistics
    severity_counts = defaultdict(int)
    for r in reports:
        severity_counts[r["severity"]["level"]] += 1

    print(f"\n  Total Incidents: {len(reports)}")
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = severity_counts.get(level, 0)
        if count > 0:
            print(f"  {level:>10}: {count}")

    print("\n" + "-" * 70)

    # Individual incident details
    for i, report in enumerate(reports, 1):
        det = report["detection"]
        sev = report["severity"]
        mitre = report["mitre_attack"]

        print(f"\n  [{i}] {report['incident_id']}")
        print(f"      Type:       {det['detection_type'].replace('_', ' ').title()}")
        print(f"      Severity:   {sev['level']} (Score: {sev['score']}/100, "
              f"Priority: P{sev['priority']})")
        print(f"      Source IP:  {det['source_ip']}")
        print(f"      User:       {det.get('target_user', 'N/A')}")
        print(f"      Events:     {det['event_count']} in "
              f"{det.get('time_window_minutes', 'N/A')} minutes")
        print(f"      ATT&CK:     {mitre['technique_id']} - "
              f"{mitre['technique_name']} ({mitre['tactic']})")
        print(f"      Confidence: {report['confidence']}")
        print(f"      Window:     {det.get('first_seen', '')} → "
              f"{det.get('last_seen', '')}")

        # Type-specific details
        if det["detection_type"] == "port_scan" and "ports" in det:
            print(f"      Ports:      {det['unique_ports_scanned']} unique "
                  f"({', '.join(map(str, det['ports'][:10]))}...)")
        elif det["detection_type"] == "data_exfiltration":
            print(f"      Volume:     ~{det.get('estimated_data_volume_mb', '?')} MB")
        elif det["detection_type"] == "lateral_movement" and "target_hosts" in det:
            print(f"      Targets:    {', '.join(det['target_hosts'][:5])}")

        print(f"\n      Recommended Actions:")
        for action in report["recommendations"]:
            print(f"        - {action}")

    print("\n" + "=" * 70)


# =============================================================================
# SECTION 9: MAIN ENTRY POINT
# =============================================================================

def main():
    """
    Entry point. Parses CLI arguments, loads or generates logs, runs the
    analysis pipeline, and outputs results as both console summary and NDJSON.
    """
    parser = argparse.ArgumentParser(
        description="Security Log Analysis Tool - Rule-based threat detection "
                    "with MITRE ATT&CK mapping"
    )
    parser.add_argument(
        "--input", "-i",
        help="Path to a JSON file containing log entries. "
             "If omitted, synthetic sample logs are generated."
    )
    parser.add_argument(
        "--output", "-o",
        default="incident_reports.ndjson",
        help="Output path for NDJSON incident reports (default: incident_reports.ndjson)"
    )

    args = parser.parse_args()

    # Load or generate logs
    if args.input:
        if not os.path.exists(args.input):
            print(f"Error: Input file not found: {args.input}", file=sys.stderr)
            sys.exit(1)
        with open(args.input, "r") as f:
            logs = json.load(f)
        print(f"  Loaded {len(logs)} log entries from {args.input}")
    else:
        logs = generate_sample_logs()
        print(f"  Generated {len(logs)} synthetic log entries")

    # Run analysis
    reports = analyse_logs(logs)

    # Output results
    print_summary(reports)
    output_ndjson(reports, args.output)
    print(f"\n  NDJSON report written to: {args.output}")
    print(f"  Use 'cat {args.output} | python -m json.tool' to inspect.\n")


if __name__ == "__main__":
    main()
