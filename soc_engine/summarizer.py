"""Incident summary generator producing readable analyst narratives.

Uses a deterministic local synthesis engine by default so the platform runs cleanly
offline with zero API keys. If GEMINI_API_KEY or OPENAI_API_KEY is configured in the
environment, it can optionally refine the narrative via HTTP without extra libraries.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any


def _fmt_ts(iso_str: str | None) -> str:
    if not iso_str:
        return "unknown time"
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %H:%M:%S")
    except ValueError:
        return iso_str


def _build_local_summary(
    analysis: dict[str, Any],
    meta: dict[str, Any],
    dataset_name: str,
) -> dict[str, Any]:
    stats = analysis["stats"]
    alerts = analysis["alerts"]
    ip_profiles = analysis["ip_profiles"]
    timeline = analysis["timeline_events"]

    total_events = stats["total_events"]
    total_alerts = stats["total_alerts"]
    crit = stats["critical_alerts"]
    high = stats["high_alerts"]
    failed_logins = stats["failed_logins"]
    susp_ips = [p for p in ip_profiles if p["risk_level"] in ("critical", "high") or p["ml_is_anomaly"]]

    if crit > 0:
        overall_risk = "Critical"
        risk_headline = "Immediate triage recommended — signs of potential compromise or severe exploitation."
    elif high > 0:
        overall_risk = "High"
        risk_headline = "Active suspicious behavior detected — containment and validation advised."
    elif total_alerts > 0:
        overall_risk = "Moderate"
        risk_headline = "Low-to-medium anomalies spotted — verify whether activity is authorized."
    else:
        overall_risk = "Low"
        risk_headline = "No high-confidence threats detected in the uploaded log window."

    window_str = (
        f"{_fmt_ts(meta.get('time_start'))} to {_fmt_ts(meta.get('time_end'))}"
        if meta.get("time_start")
        else "the uploaded timeframe"
    )

    # Executive narrative paragraph
    top_ip_text = ""
    if susp_ips:
        primary = susp_ips[0]
        top_ip_text = (
            f" The highest-risk source is {primary['ip']} ({primary['ip_type']}), "
            f"scoring {primary['anomaly_score']}/100 with {primary['total_events']} total events"
            + (f" and {primary['failed_logins']} failed logins." if primary["failed_logins"] else ".")
        )

    compromise_alerts = [a for a in alerts if "possible compromise" in a["title"].lower() or a["severity"] == "critical"]
    if total_alerts == 0:
        executive = (
            f"Analyzed {total_events} {meta.get('format', 'system')} log events from {dataset_name} "
            f"covering {window_str}. Neither the rule engine nor the Isolation Forest model flagged "
            "repeated authentication failures, exploit payloads, or statistically unusual IP profiles."
        )
    else:
        executive = (
            f"Analyzed {total_events} events from {dataset_name} ({window_str}) across {stats['unique_ips']} "
            f"source IPs. Detection surfaced {total_alerts} security alerts ({crit} critical, {high} high, "
            f"{stats['medium_alerts']} medium), including {failed_logins} failed login events."
            f"{top_ip_text}"
        )
        if compromise_alerts:
            executive += (
                f" Critically, {compromise_alerts[0]['title']} — analysts should prioritize verifying "
                "whether an attacker gained authenticated access."
            )

    # Chronological attack chain steps
    chain_steps: list[dict[str, str]] = []
    seen_phases: set[str] = set()
    for ev in timeline:
        phase = ev.get("phase", "Event")
        key = f"{phase}:{ev.get('source_ip', '')}"
        if key in seen_phases and len(chain_steps) >= 4:
            continue
        seen_phases.add(key)
        chain_steps.append(
            {
                "time": _fmt_ts(ev.get("timestamp")),
                "phase": phase,
                "severity": ev.get("severity", "low"),
                "summary": f"{ev.get('title', 'Suspicious event')} — {ev.get('detail', '')}".strip(" —"),
            }
        )
        if len(chain_steps) >= 6:
            break

    # Key findings list
    findings: list[str] = []
    for a in alerts[:5]:
        findings.append(f"[{a['severity'].upper()}] {a['title']}: {a['description']}")

    if not findings:
        findings.append("Traffic distribution across source IPs remained within normal baseline thresholds.")

    # Actionable recommendations
    actions: list[str] = []
    categories = {a["category"] for a in alerts}
    if any(a["severity"] == "critical" for a in alerts):
        actions.append("Isolate or restrict affected accounts/hosts, revoke active sessions, and rotate credentials immediately.")
    if "Brute Force" in categories:
        actions.append("Rate-limit or block offending IPs at the firewall/fail2ban, enforce SSH key-only auth, and enable MFA.")
    if any("SQL injection" in a["title"] or "Path traversal" in a["title"] or "Command injection" in a["title"] for a in alerts):
        actions.append("Audit targeted web endpoints for input validation flaws and check application error logs for successful payload execution.")
    if any("scanner" in a["title"].lower() or "enumeration" in a["title"].lower() for a in alerts):
        actions.append("Ensure sensitive dotfiles (.env, .git) and admin routes are blocked from public access and rate-limit 404 bursts.")
    if any("sudo" in a["title"].lower() or "off-hours" in a["title"].lower() for a in alerts):
        actions.append("Confirm off-hours privileged access and sudo commands against change tickets and inspect authorized_keys.")
    if "Unusual IP" in categories and not actions:
        actions.append("Verify whether ML-flagged IP addresses belong to known internal tooling, VPN exits, or external scanners.")
    if not actions:
        actions.append("Continue routine monitoring and retain logs for baseline comparison.")

    return {
        "engine": "Local Analysis Engine",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall_risk": overall_risk,
        "risk_headline": risk_headline,
        "executive_summary": executive,
        "attack_chain": chain_steps,
        "key_findings": findings,
        "recommended_actions": actions,
    }


def _try_gemini_enhancement(local: dict[str, Any], analysis: dict[str, Any], dataset_name: str) -> dict[str, Any] | None:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    alerts_brief = [
        {"id": a["id"], "severity": a["severity"], "title": a["title"], "events": a["event_count"], "ips": a["affected_ips"]}
        for a in analysis["alerts"][:8]
    ]
    prompt = (
        "You are a pragmatic SOC analyst writing a concise, plain-English incident summary "
        "with no hype or buzzwords. Return ONLY valid JSON with keys: "
        '"executive_summary" (string, 2-4 sentences), '
        '"risk_headline" (string, 1 concise sentence), '
        '"recommended_actions" (array of 3-5 short strings). '
        f"Dataset: {dataset_name}. Stats: {json.dumps(analysis['stats']['severity_breakdown'])}, "
        f"total_events={analysis['stats']['total_events']}, failed_logins={analysis['stats']['failed_logins']}. "
        f"Top alerts: {json.dumps(alerts_brief)}."
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        if text.startswith("```"):
            text = text.strip("`").replace("json\n", "", 1).strip()
        parsed = json.loads(text)
        updated = dict(local)
        updated["engine"] = "Gemini API + Local Engine"
        updated["executive_summary"] = str(parsed.get("executive_summary", local["executive_summary"]))
        updated["risk_headline"] = str(parsed.get("risk_headline", local["risk_headline"]))
        if isinstance(parsed.get("recommended_actions"), list) and parsed["recommended_actions"]:
            updated["recommended_actions"] = [str(x) for x in parsed["recommended_actions"][:6]]
        return updated
    except (urllib.error.URLError, KeyError, json.JSONDecodeError, TimeoutError):
        return None


def generate_incident_summary(
    analysis: dict[str, Any],
    meta: dict[str, Any],
    dataset_name: str = "uploaded.log",
    use_external_llm: bool = True,
) -> dict[str, Any]:
    """Generate a structured, readable incident summary from analysis results."""
    local = _build_local_summary(analysis, meta, dataset_name)
    if use_external_llm:
        enhanced = _try_gemini_enhancement(local, analysis, dataset_name)
        if enhanced:
            return enhanced
    return local
