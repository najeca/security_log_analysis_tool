# Security Log Analysis Tool

A rule-based detection pipeline built from scratch in Python that ingests raw log data, applies threshold-based rules using sliding windows, and outputs structured NDJSON incident reports with severity scoring and MITRE ATT&CK technique mapping.

## What It Does

- **Ingests** raw security logs (JSON format)
- **Detects** five attack patterns using hand-written rules and sliding time windows
- **Scores** each incident by severity (0–100) with priority levels (P1–P4)
- **Maps** every detection to MITRE ATT&CK techniques
- **Outputs** structured NDJSON reports ready for SIEM ingestion, plus a human-readable console summary

## Detection Rules

| Rule | ATT&CK ID | Trigger |
|------|-----------|---------|
| Brute Force | T1110 | ≥5 login failures from one IP in 5 minutes |
| Privilege Escalation | T1548 | ≥2 privilege/config changes by one user in 10 minutes |
| Port Scanning | T1046 | ≥10 connection attempts from one IP in 60 seconds |
| Data Exfiltration | T1048 | ≥3 data transfers by one user in 15 minutes |
| Lateral Movement | T1021 | ≥5 connections to ≥5 unique internal hosts in 5 minutes |

## Quick Start

```bash
# Run with built-in sample data (no setup needed)
python security_log_analyser.py

# Run with your own logs
python security_log_analyser.py --input your_logs.json

# Specify output path
python security_log_analyser.py --input logs.json --output results.ndjson
```

**Requirements:** Python 3.10+ (standard library only — zero external dependencies)

## Log Format

Input must be a JSON array of objects with these fields:

```json
[
  {
    "timestamp": "2025-03-10T08:30:00",
    "source_ip": "192.168.1.100",
    "event_type": "login_failure",
    "user": "admin",
    "details": "Failed SSH password attempt"
  }
]
```

**Supported event types:** `login_failure`, `login_success`, `privilege_change`, `config_change`, `connection_attempt`, `data_transfer`, `service_restart`, `file_access`

## Output

The tool produces two outputs:

1. **Console summary** — human-readable incident cards sorted by severity
2. **NDJSON file** — one JSON object per line, each a complete incident report with severity score, MITRE ATT&CK mapping, confidence score, and recommended response actions

Filter critical incidents with jq:
```bash
cat incident_reports.ndjson | jq 'select(.severity.level == "CRITICAL")'
```

## Project Structure

```
security-log-analysis-tool/
├── security_log_analyser.py      # Complete tool (single file)
├── sample_output/
│   └── incident_reports.ndjson   # Example output from sample data
├── docs/
│   └── project_documentation.pdf # Full writeup with constraints analysis
└── README.md
```

## Architecture

The pipeline flows through five stages:

1. **Ingest** — Load logs from file or generate synthetic test data
2. **Detect** — Run all five rules independently using sliding windows
3. **Enrich** — Add severity scores, MITRE ATT&CK mapping, confidence, and recommended actions
4. **Prioritise** — Sort by severity score (critical first)
5. **Output** — Write NDJSON file and print console summary

## Design Decisions

- **Zero dependencies** — Runs anywhere Python runs. No install friction, no supply-chain risk.
- **Hand-written rules** — Every detection rule was written manually to understand the logic behind each pattern, not imported from a library.
- **NDJSON output** — Each line is independently parseable and natively supported by Elasticsearch, Splunk, jq, and most log tools.
- **Deterministic incident IDs** — SHA-256 hashed from detection type + source IP + timestamp, enabling deduplication across runs.
- **Structured for downstream consumption** — Reports include everything needed to act on an incident without further processing.

## Tech Stack

Python 3 · Standard Library · MITRE ATT&CK v14 · NDJSON

## Author

Nathan Jethro Caspillo
