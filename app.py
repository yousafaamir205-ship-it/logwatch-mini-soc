"""Flask web server for the Mini SOC log analysis platform."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request, Response

from soc_engine import analyze_events, generate_incident_summary, parse_log_content

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_DIR = BASE_DIR / "sample_logs"
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB

SAMPLE_CATALOG = [
    {
        "id": "auth_incident.log",
        "label": "SSH Auth Incident",
        "description": "Linux auth.log with password spray, brute force, compromise, and sudo escalation",
        "format": "Syslog / auth.log",
    },
    {
        "id": "web_access.log",
        "label": "Web Access Attack",
        "description": "Nginx log with Nikto scan, SQLi, path traversal, XSS, and login burst",
        "format": "Combined Log Format",
    },
    {
        "id": "mixed_events.csv",
        "label": "Mixed Telemetry CSV",
        "description": "Structured CSV combining web recon, SSH brute force, and post-login sudo",
        "format": "CSV",
    },
    {
        "id": "OpenSSH_2k.log",
        "label": "OpenSSH Real Capture (Loghub)",
        "description": "2,000 real sshd log lines from Loghub with multi-IP brute force & spraying",
        "format": "Syslog / auth.log",
    },
]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

# Simple in-memory session state for the latest analyzed dataset
CURRENT_STATE: dict[str, Any] = {
    "dataset_name": None,
    "meta": None,
    "analysis": None,
    "summary": None,
}


def _run_pipeline(raw_text: str, dataset_name: str, use_external_llm: bool = False) -> dict[str, Any]:
    df, meta = parse_log_content(raw_text, filename=dataset_name)
    analysis = analyze_events(df)
    summary = generate_incident_summary(
        analysis,
        meta,
        dataset_name=dataset_name,
        use_external_llm=use_external_llm,
    )
    CURRENT_STATE["dataset_name"] = dataset_name
    CURRENT_STATE["meta"] = meta
    CURRENT_STATE["analysis"] = analysis
    CURRENT_STATE["summary"] = summary
    return _payload()


def _payload() -> dict[str, Any]:
    return {
        "dataset_name": CURRENT_STATE["dataset_name"],
        "meta": CURRENT_STATE["meta"],
        "summary": CURRENT_STATE["summary"],
        "samples": SAMPLE_CATALOG,
        **CURRENT_STATE["analysis"],
    }


def _ensure_loaded() -> None:
    if CURRENT_STATE["analysis"] is None:
        default_file = SAMPLE_DIR / "auth_incident.log"
        if default_file.exists():
            _run_pipeline(default_file.read_text(encoding="utf-8", errors="replace"), default_file.name)


@app.route("/")
def index() -> str:
    return render_template("index.html")


@app.route("/api/analysis", methods=["GET"])
def get_analysis() -> Response:
    _ensure_loaded()
    return jsonify(_payload())


@app.route("/api/samples/<sample_id>", methods=["POST"])
def load_sample(sample_id: str) -> tuple[Response, int] | Response:
    valid_ids = {s["id"] for s in SAMPLE_CATALOG}
    if sample_id not in valid_ids:
        return jsonify({"error": "Unknown sample dataset."}), 404
    sample_path = SAMPLE_DIR / sample_id
    if not sample_path.exists():
        return jsonify({"error": "Sample file is missing on disk."}), 404
    content = sample_path.read_text(encoding="utf-8", errors="replace")
    return jsonify(_run_pipeline(content, sample_id, use_external_llm=False))


@app.route("/api/analyze", methods=["POST"])
def upload_and_analyze() -> tuple[Response, int] | Response:
    raw_text = ""
    dataset_name = "pasted_logs.log"

    if "file" in request.files and request.files["file"].filename:
        uploaded = request.files["file"]
        dataset_name = Path(uploaded.filename).name
        try:
            raw_bytes = uploaded.read()
            if not raw_bytes:
                return jsonify({"error": "Uploaded file is empty."}), 400
            raw_text = raw_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            return jsonify({"error": f"Could not read file: {exc}"}), 400
    else:
        body = request.get_json(silent=True) or {}
        raw_text = str(body.get("raw_text", "")).strip()
        if body.get("dataset_name"):
            dataset_name = Path(str(body["dataset_name"])).name

    if not raw_text.strip():
        return jsonify({"error": "Please upload a log file or paste log lines."}), 400

    use_llm = bool(os.environ.get("GEMINI_API_KEY", "").strip())
    result = _run_pipeline(raw_text, dataset_name, use_external_llm=use_llm)
    if result["meta"]["parsed_events"] == 0:
        return jsonify({"error": "No log entries could be parsed from that input."}), 422
    return jsonify(result)


@app.route("/api/summary/regenerate", methods=["POST"])
def regenerate_summary() -> tuple[Response, int] | Response:
    _ensure_loaded()
    body = request.get_json(silent=True) or {}
    use_llm = bool(body.get("use_llm", True))
    summary = generate_incident_summary(
        CURRENT_STATE["analysis"],
        CURRENT_STATE["meta"],
        dataset_name=CURRENT_STATE["dataset_name"],
        use_external_llm=use_llm,
    )
    CURRENT_STATE["summary"] = summary
    return jsonify({"summary": summary})


@app.route("/api/alerts/<alert_id>", methods=["PATCH"])
def update_alert(alert_id: str) -> tuple[Response, int] | Response:
    _ensure_loaded()
    body = request.get_json(silent=True) or {}
    allowed_statuses = {"open", "investigating", "resolved", "false_positive"}

    for alert in CURRENT_STATE["analysis"]["alerts"]:
        if alert["id"] == alert_id:
            if "status" in body:
                new_status = str(body["status"]).lower().strip()
                if new_status not in allowed_statuses:
                    return jsonify({"error": "Invalid status."}), 400
                alert["status"] = new_status
            if "notes" in body:
                alert["notes"] = str(body["notes"])[:1000]
            return jsonify({"alert": alert})
    return jsonify({"error": "Alert not found."}), 404


@app.route("/api/export/report", methods=["GET"])
def export_report() -> Response:
    _ensure_loaded()
    fmt = request.args.get("format", "md").lower()
    if fmt == "json":
        return jsonify(_payload())

    summary = CURRENT_STATE["summary"]
    meta = CURRENT_STATE["meta"]
    stats = CURRENT_STATE["analysis"]["stats"]
    alerts = CURRENT_STATE["analysis"]["alerts"]

    lines = [
        f"# Incident Report — {CURRENT_STATE['dataset_name']}",
        "",
        f"- **Risk Level:** {summary['overall_risk']}",
        f"- **Summary Engine:** {summary['engine']}",
        f"- **Log Format:** {meta['format']}",
        f"- **Events Analyzed:** {stats['total_events']} ({stats['unique_ips']} unique IPs)",
        f"- **Alerts:** {stats['total_alerts']} ({stats['critical_alerts']} critical, {stats['high_alerts']} high, {stats['medium_alerts']} medium)",
        f"- **Timeframe:** {meta['time_start']} to {meta['time_end']}",
        "",
        "## Executive Summary",
        "",
        summary["executive_summary"],
        "",
        "## Recommended Actions",
        "",
    ]
    for action in summary["recommended_actions"]:
        lines.append(f"- {action}")
    lines.extend(["", "## Security Alerts", ""])
    for a in alerts:
        lines.append(f"### {a['id']} [{a['severity'].upper()}] {a['title']}")
        lines.append(f"- **Category:** {a['category']} | **Status:** {a['status']} | **Source:** {a['source_engine']}")
        lines.append(f"- **Affected IPs:** {', '.join(a['affected_ips']) or 'n/a'}")
        lines.append(f"- **Details:** {a['description']}")
        lines.append(f"- **Guidance:** {a['advice']}")
        if a.get("notes"):
            lines.append(f"- **Analyst Note:** {a['notes']}")
        lines.append("")

    md_text = "\n".join(lines)
    safe_name = (CURRENT_STATE["dataset_name"] or "soc-report").replace(" ", "_")
    return Response(
        md_text,
        mimetype="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}_report.md"'},
    )


if __name__ == "__main__":
    _ensure_loaded()
    app.run(host="127.0.0.1", port=5000, debug=True)
