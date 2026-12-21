# Logwatch — Mini SOC Workbench

A lightweight, local Security Operations Center (SOC) web application for analyzing server and authentication logs, surfacing suspicious patterns, visualizing threat statistics, and walking through an interactive attack timeline.

Built with **Python, Flask, Pandas, Scikit-learn, and Chart.js** using a simple, readable light-mode analyst workbench theme.

## Live Demo

**[View Logwatch Live on GitHub Pages](https://yousafaamir205-ship-it.github.io/logwatch-mini-soc/)**

> **Note on hosting:** GitHub Pages serves static files only, so the live demo (`docs/`) loads pre-computed results exported directly from the real Python/Pandas/Scikit-learn `IsolationForest` engine (including the real Loghub `OpenSSH_2k.log` capture) and runs a lightweight client-side JS analyzer for custom uploaded/pasted logs. For the full Python + Flask + Scikit-learn backend, run `python app.py` locally using the Quick Start steps below.

## Features

- **Multi-format log upload & paste** — Supports Linux SSH/syslog `auth.log`, Apache/Nginx Combined Log Format, CSV, JSON, and JSONL (plus a generic fallback parser). Includes 3 built-in sample log datasets to explore right away.
- **Repeated failed login detection** — Rolling 5-minute window analysis detects per-IP brute force, multi-account password spraying, and brute-force bursts followed by successful logins (flagged as potential compromise).
- **Unusual IP activity (Scikit-learn)** — Builds a per-IP behavioral feature matrix in Pandas and scores each source IP with `IsolationForest` + `StandardScaler` (with a clean heuristic fallback for datasets with fewer than 4 unique IPs). Each score includes plain-English reasons explaining what drove the anomaly.
- **Suspicious access pattern detection** — Flags SQL injection probes, path traversal / LFI attempts, command injection, XSS payloads, sensitive endpoint probing (`.env`, `.git`, `wp-admin`, `/actuator`), known scanner user-agents (`nikto`, `sqlmap`, `gobuster`, etc.), HTTP 403/404 enumeration bursts, off-hours privileged logins, and sensitive `sudo` commands.
- **Security alerts & triage workflow** — Deduplicated, severity-ranked alerts with raw log evidence, confidence scores, remediation guidance, editable triage status (`Open`, `Investigating`, `Resolved`, `False positive`), and analyst notes.
- **Threat statistics** — Chart.js views for event volume over time, alert severity breakdown, alert categories, and top source IPs by risk score.
- **Incident summaries** — Generates plain-English executive summaries, key findings, and recommended next steps locally offline with zero API keys required. Optionally set `GEMINI_API_KEY` in the environment to enhance summaries with Gemini.
- **Interactive attack timeline** — Plot suspicious events chronologically across attack phase lanes (`Reconnaissance`, `Anomaly`, `Credential Access`, `Exploitation`, `Initial Access`, `Privilege Escalation`). Filter by severity, category, or IP; click any marker or rail entry; or press **Play** to step through the attack chain.
- **Markdown report export** — Download a structured incident report summarizing the current analysis and analyst notes.

## Quick Start

```bash
cd mini-soc
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Optional: Gemini-Enhanced Summaries

By default, incident summaries run through the built-in local synthesis engine (offline, deterministic). To enable optional Gemini phrasing when uploading logs or clicking **Regenerate summary**:

```powershell
$env:GEMINI_API_KEY="your-api-key"
python app.py
```

## Project Structure

```text
mini-soc/
├── app.py                  # Flask server and REST API endpoints
├── requirements.txt        # Python dependencies
├── soc_engine/
│   ├── __init__.py
│   ├── parser.py           # Multi-format log parser -> normalized Pandas DataFrame
│   ├── detector.py         # Rule-based detections + IsolationForest IP anomaly scoring
│   └── summarizer.py       # Incident summary engine (+ optional Gemini API hook)
├── sample_logs/
│   ├── auth_incident.log   # Sample Linux SSH auth.log incident
│   ├── web_access.log      # Sample Nginx web attack log
│   └── mixed_events.csv    # Sample multi-stage CSV telemetry
├── templates/
│   └── index.html          # Single-page SOC workbench
└── static/
    ├── styles.css          # Calm light-mode stylesheet
    └── app.js              # Charts, interactive timeline, upload, filtering, drawer
```

## Supported API Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/analysis` | Return the current analysis payload |
| `POST` | `/api/samples/<sample_id>` | Load and analyze a built-in sample log |
| `POST` | `/api/analyze` | Upload a log file (`multipart/form-data`) or paste raw log text (`JSON`) |
| `POST` | `/api/summary/regenerate` | Refresh the incident summary |
| `PATCH` | `/api/alerts/<alert_id>` | Update an alert's triage status and notes |
| `GET` | `/api/export/report?format=md\|json` | Download the incident report |

## Notes

- Synthetic samples (`auth_incident.log`, `web_access.log`, `mixed_events.csv`) use RFC 5737 documentation IP ranges for demonstration.
- `sample_logs/OpenSSH_2k.log` is sourced from the public [LogPAI Loghub](https://github.com/logpai/loghub) OpenSSH benchmark dataset (real captured `sshd` logs).
- Alert triage state is stored in memory for the active Flask session (suitable for local demo and triage workflows).
