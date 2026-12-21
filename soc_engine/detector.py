"""Threat detection engine combining rule-based signatures with Scikit-learn IsolationForest."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_SCORE = {"critical": 95, "high": 75, "medium": 50, "low": 25}

FAILED_LOGIN_ACTIONS = {
    "login_failed",
    "login_failed_invalid_user",
    "invalid_user",
    "auth_failure",
    "sudo_failure",
}
SUCCESS_LOGIN_ACTIONS = {"login_success", "auth_success"}

SUSPICIOUS_PATTERNS: list[dict[str, Any]] = [
    {
        "key": "sql_injection",
        "title": "SQL injection probe",
        "category": "Access Pattern",
        "phase": "Exploitation",
        "severity": "high",
        "regex": re.compile(
            r"(?:union\s+(?:all\s+)?select|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d+\)|benchmark\(|information_schema|waitfor\s+delay|drop\s+table|or\s+1=1|%27%20or%20)",
            re.IGNORECASE,
        ),
        "advice": "Inspect database query logs for errors or unexpected reads. Verify parameterized queries on the targeted endpoint and consider blocking the source IP.",
    },
    {
        "key": "path_traversal",
        "title": "Path traversal / LFI attempt",
        "category": "Access Pattern",
        "phase": "Exploitation",
        "severity": "high",
        "regex": re.compile(
            r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|proc/self/environ)",
            re.IGNORECASE,
        ),
        "advice": "Confirm whether the web server returned HTTP 200 with file contents. Enforce canonical path validation and deny directory traversal at the reverse proxy.",
    },
    {
        "key": "command_injection",
        "title": "Command injection attempt",
        "category": "Access Pattern",
        "phase": "Exploitation",
        "severity": "critical",
        "regex": re.compile(
            r"(?:;\s*(?:wget|curl|cat|id|whoami|uname|nc|bash|sh)\b|\|\s*(?:sh|bash|nc)\b|\$\([^)]+\)|base64\s+-d|/bin/(?:sh|bash))",
            re.IGNORECASE,
        ),
        "advice": "Verify host processes and outbound connections immediately. Check whether the vulnerable endpoint executed a shell command.",
    },
    {
        "key": "xss_probe",
        "title": "Cross-site scripting (XSS) probe",
        "category": "Access Pattern",
        "phase": "Exploitation",
        "severity": "medium",
        "regex": re.compile(
            r"(?:<script|%3cscript|javascript:|onerror\s*=|onload\s*=|alert\s*\()",
            re.IGNORECASE,
        ),
        "advice": "Confirm the application properly encodes reflected output and check that Content-Security-Policy headers are active.",
    },
    {
        "key": "sensitive_probe",
        "title": "Sensitive file or admin endpoint probing",
        "category": "Access Pattern",
        "phase": "Reconnaissance",
        "severity": "medium",
        "regex": re.compile(
            r"(?:/\.env|/\.git|/\.htaccess|/wp-admin|/wp-login\.php|/phpmyadmin|/pma|/actuator|/server-status|/config\.php|/backup|/\.aws|/xmlrpc\.php|/console|/api/v\d+/debug)",
            re.IGNORECASE,
        ),
        "advice": "Ensure sensitive files and admin routes are never exposed publicly. Restrict management panels behind VPN or IP allowlists.",
    },
]

SCANNER_UA_RE = re.compile(
    r"(?:sqlmap|nikto|nmap|hydra|gobuster|dirbuster|masscan|nuclei|wfuzz|acunetix|nessus|zgrab|ffuf)",
    re.IGNORECASE,
)

SENSITIVE_SUDO_RE = re.compile(
    r"(?:/etc/shadow|/etc/sudoers|useradd|usermod|visudo|chmod\s+777|chmod\s+\+s|nc\s+-|wget\s+http|curl\s+http|/bin/bash|/bin/sh|crontab|authorized_keys|systemctl\s+stop\s+(?:ufw|firewalld|fail2ban|auditd))",
    re.IGNORECASE,
)


def classify_ip(ip_str: str) -> str:
    if not ip_str or ip_str == "unknown":
        return "unknown"
    if ip_str == "local":
        return "local"
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback:
            return "loopback"
        if ip_obj.is_private:
            return "private"
        if ip_obj.is_global:
            return "public"
        return "reserved"
    except ValueError:
        return "unknown"


def _row_to_brief(row: pd.Series) -> dict[str, Any]:
    ts = row["timestamp"]
    return {
        "event_id": int(row["event_id"]),
        "timestamp": ts.isoformat() if pd.notna(ts) else "",
        "source_ip": str(row["source_ip"]),
        "username": str(row["username"]),
        "service": str(row["service"]),
        "action": str(row["action"]),
        "outcome": str(row["outcome"]),
        "method": str(row["method"]),
        "endpoint": str(row["endpoint"]),
        "status_code": int(row["status_code"]) if pd.notna(row["status_code"]) else None,
        "message": str(row["message"])[:220],
        "raw_line": str(row["raw_line"])[:320],
    }


def _compute_ip_profiles(
    df: pd.DataFrame,
    pattern_hit_counts: dict[str, int],
) -> tuple[list[dict[str, Any]], str]:
    """Build per-IP behavioral feature matrix and run IsolationForest anomaly detection."""
    real_df = df[~df["source_ip"].isin(["unknown"])].copy()
    if real_df.empty:
        return [], "insufficient_data"

    real_df["hour"] = real_df["timestamp"].dt.hour
    real_df["is_off_hours"] = real_df["hour"].isin([0, 1, 2, 3, 4, 5])
    real_df["is_failed_login"] = real_df["action"].isin(FAILED_LOGIN_ACTIONS)
    real_df["is_success_login"] = real_df["action"].isin(SUCCESS_LOGIN_ACTIONS)
    real_df["is_http_error"] = real_df["status_code"].fillna(0) >= 400
    real_df["minute_bucket"] = real_df["timestamp"].dt.floor("min")

    rows: list[dict[str, Any]] = []
    for ip, grp in real_df.groupby("source_ip"):
        total = len(grp)
        failed_logins = int(grp["is_failed_login"].sum())
        success_logins = int(grp["is_success_login"].sum())
        failures_all = int((grp["outcome"] == "failure").sum())
        failure_ratio = failures_all / total if total else 0.0
        unique_users = int(grp.loc[grp["username"] != "", "username"].nunique())
        unique_endpoints = int(grp.loc[grp["endpoint"] != "", "endpoint"].nunique())
        http_error_ratio = float(grp["is_http_error"].mean()) if total else 0.0
        off_hours_ratio = float(grp["is_off_hours"].mean()) if total else 0.0

        t_min = grp["timestamp"].min()
        t_max = grp["timestamp"].max()
        span_minutes = max((t_max - t_min).total_seconds() / 60.0, 1.0)
        events_per_min = total / span_minutes
        burst_peak = int(grp.groupby("minute_bucket").size().max())
        pattern_hits = int(pattern_hit_counts.get(str(ip), 0))
        avg_bytes = float(grp["bytes_sent"].mean()) if total else 0.0

        users_sample = sorted(grp.loc[grp["username"] != "", "username"].unique().tolist())[:6]
        services_sample = sorted(grp["service"].dropna().unique().tolist())[:4]

        rows.append(
            {
                "ip": str(ip),
                "ip_type": classify_ip(str(ip)),
                "total_events": int(total),
                "failed_logins": failed_logins,
                "success_logins": success_logins,
                "failures_total": failures_all,
                "failure_ratio": round(failure_ratio, 3),
                "unique_users": unique_users,
                "unique_endpoints": unique_endpoints,
                "http_error_ratio": round(http_error_ratio, 3),
                "events_per_minute": round(events_per_min, 2),
                "burst_peak_1m": burst_peak,
                "off_hours_ratio": round(off_hours_ratio, 3),
                "pattern_hits": pattern_hits,
                "avg_bytes": round(avg_bytes, 1),
                "first_seen": t_min.isoformat(),
                "last_seen": t_max.isoformat(),
                "users": users_sample,
                "services": services_sample,
            }
        )

    feat_df = pd.DataFrame(rows)
    feature_cols = [
        "total_events",
        "failed_logins",
        "failure_ratio",
        "unique_users",
        "unique_endpoints",
        "http_error_ratio",
        "events_per_minute",
        "burst_peak_1m",
        "off_hours_ratio",
        "pattern_hits",
    ]

    model_mode = "isolation_forest"
    if len(feat_df) >= 4:
        X = feat_df[feature_cols].fillna(0.0).to_numpy(dtype=float)
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

        contamination = min(0.35, max(0.12, 2.0 / len(feat_df)))
        iso = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=42,
        )
        preds = iso.fit_predict(X_scaled)
        raw_scores = -iso.decision_function(X_scaled)  # higher = more anomalous

        s_min, s_max = float(raw_scores.min()), float(raw_scores.max())
        if s_max > s_min:
            norm_scores = ((raw_scores - s_min) / (s_max - s_min)) * 100.0
        else:
            norm_scores = np.zeros_like(raw_scores)

        # Blend lightly with domain risk signals so obvious attackers rank reliably at the top
        risk_boost = (
            np.clip(feat_df["pattern_hits"].to_numpy(dtype=float) * 8.0, 0, 35)
            + np.clip(feat_df["failed_logins"].to_numpy(dtype=float) * 2.5, 0, 30)
            + np.clip(feat_df["burst_peak_1m"].to_numpy(dtype=float) * 1.2, 0, 15)
        )
        final_scores = np.clip(norm_scores * 0.65 + risk_boost, 0, 100)
        feat_df["ml_is_anomaly"] = (preds == -1) | (final_scores >= 68)
        feat_df["ml_raw_score"] = np.round(raw_scores, 4)
        feat_df["anomaly_score"] = np.round(final_scores, 1)
    else:
        model_mode = "heuristic_fallback"
        scores = []
        flags = []
        for _, r in feat_df.iterrows():
            sc = min(
                100.0,
                r["failed_logins"] * 5.0
                + r["pattern_hits"] * 12.0
                + r["failure_ratio"] * 25.0
                + (15.0 if r["burst_peak_1m"] >= 10 else 0.0)
                + r["off_hours_ratio"] * 10.0,
            )
            scores.append(round(sc, 1))
            flags.append(sc >= 55.0)
        feat_df["ml_is_anomaly"] = flags
        feat_df["ml_raw_score"] = np.round(np.array(scores) / 100.0, 4)
        feat_df["anomaly_score"] = scores

    # Compute plain-English explanations relative to medians
    medians = feat_df[feature_cols].median()
    profiles: list[dict[str, Any]] = []
    for _, r in feat_df.iterrows():
        reasons: list[str] = []
        if r["total_events"] >= max(8, medians["total_events"] * 2.2):
            mult = r["total_events"] / max(medians["total_events"], 1)
            reasons.append(f"{mult:.1f}x median event volume ({int(r['total_events'])} events)")
        if r["failed_logins"] >= 5:
            reasons.append(f"{int(r['failed_logins'])} failed login attempts")
        if r["failure_ratio"] >= 0.6 and r["failures_total"] >= 4:
            reasons.append(f"{int(r['failure_ratio'] * 100)}% failure/error ratio")
        if r["burst_peak_1m"] >= 6:
            reasons.append(f"peak burst of {int(r['burst_peak_1m'])} events/min")
        if r["unique_users"] >= 4:
            reasons.append(f"targeted {int(r['unique_users'])} distinct accounts")
        if r["unique_endpoints"] >= max(8, medians["unique_endpoints"] * 2.5):
            reasons.append(f"probed {int(r['unique_endpoints'])} distinct endpoints")
        if r["pattern_hits"] >= 1:
            reasons.append(f"{int(r['pattern_hits'])} suspicious payload/path matches")
        if r["off_hours_ratio"] >= 0.7 and r["total_events"] >= 3:
            reasons.append(f"{int(r['off_hours_ratio'] * 100)}% activity during off-hours (00:00-05:59)")

        score = float(r["anomaly_score"])
        if score >= 80 or (r["pattern_hits"] >= 3 and r["failed_logins"] >= 3):
            risk_level = "critical"
        elif score >= 60 or r["ml_is_anomaly"]:
            risk_level = "high"
        elif score >= 35 or r["failed_logins"] >= 3:
            risk_level = "medium"
        else:
            risk_level = "low"

        profiles.append(
            {
                "ip": r["ip"],
                "ip_type": r["ip_type"],
                "total_events": int(r["total_events"]),
                "failed_logins": int(r["failed_logins"]),
                "success_logins": int(r["success_logins"]),
                "failures_total": int(r["failures_total"]),
                "failure_ratio": float(r["failure_ratio"]),
                "unique_users": int(r["unique_users"]),
                "unique_endpoints": int(r["unique_endpoints"]),
                "http_error_ratio": float(r["http_error_ratio"]),
                "events_per_minute": float(r["events_per_minute"]),
                "burst_peak_1m": int(r["burst_peak_1m"]),
                "off_hours_ratio": float(r["off_hours_ratio"]),
                "pattern_hits": int(r["pattern_hits"]),
                "anomaly_score": score,
                "ml_raw_score": float(r["ml_raw_score"]),
                "ml_is_anomaly": bool(r["ml_is_anomaly"]),
                "risk_level": risk_level,
                "reasons": reasons or ["Within baseline traffic behavior"],
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
                "users": r["users"],
                "services": r["services"],
            }
        )

    profiles.sort(key=lambda x: (x["anomaly_score"], x["failed_logins"], x["total_events"]), reverse=True)
    return profiles, model_mode


def analyze_events(df: pd.DataFrame) -> dict[str, Any]:
    """Run rule-based detections + Scikit-learn IsolationForest and return structured findings."""
    if df.empty:
        return {
            "alerts": [],
            "ip_profiles": [],
            "timeline_events": [],
            "stats": {
                "total_events": 0,
                "total_alerts": 0,
                "critical_alerts": 0,
                "high_alerts": 0,
                "medium_alerts": 0,
                "low_alerts": 0,
                "suspicious_ips": 0,
                "unique_ips": 0,
                "failed_logins": 0,
                "success_logins": 0,
                "peak_anomaly_score": 0,
                "attack_duration_minutes": 0,
                "model_mode": "insufficient_data",
                "time_series": {"labels": [], "normal": [], "failed": [], "suspicious": []},
                "category_breakdown": {},
                "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                "top_ips": [],
            },
            "events": [],
        }

    alerts: list[dict[str, Any]] = []
    timeline_events: list[dict[str, Any]] = []
    event_flags: dict[int, dict[str, Any]] = {}
    pattern_hit_counts: dict[str, int] = {}

    def flag_event(event_id: int, severity: str, category: str, phase: str, label: str, ip: str) -> None:
        existing = event_flags.get(event_id)
        if existing is None or SEVERITY_ORDER[severity] > SEVERITY_ORDER[existing["severity"]]:
            event_flags[event_id] = {
                "severity": severity,
                "category": category,
                "phase": phase,
                "label": label,
                "ip": ip,
            }

    def add_alert(
        title: str,
        severity: str,
        category: str,
        phase: str,
        source_engine: str,
        description: str,
        ips: list[str],
        users: list[str],
        event_rows: pd.DataFrame,
        advice: str,
        confidence: int = 85,
        extra: dict[str, Any] | None = None,
    ) -> str:
        alert_id = f"ALT-{len(alerts) + 1:03d}"
        t_start = event_rows["timestamp"].min().isoformat() if not event_rows.empty else ""
        t_end = event_rows["timestamp"].max().isoformat() if not event_rows.empty else ""
        evidence = [_row_to_brief(r) for _, r in event_rows.head(10).iterrows()]
        alert_obj = {
            "id": alert_id,
            "title": title,
            "severity": severity,
            "category": category,
            "phase": phase,
            "source_engine": source_engine,
            "description": description,
            "affected_ips": [ip for ip in dict.fromkeys(ips) if ip],
            "affected_users": [u for u in dict.fromkeys(users) if u],
            "event_count": int(len(event_rows)),
            "first_seen": t_start,
            "last_seen": t_end,
            "confidence": confidence,
            "evidence": evidence,
            "advice": advice,
            "status": "open",
            "notes": "",
            "extra": extra or {},
        }
        alerts.append(alert_obj)
        return alert_id

    # --- 1. Repeated failed login attempts (per IP brute force & spraying) ---
    failed_df = df[df["action"].isin(FAILED_LOGIN_ACTIONS)].copy()
    brute_force_ips: set[str] = set()

    if not failed_df.empty:
        for ip, grp in failed_df.groupby("source_ip"):
            if ip in ("unknown", ""):
                continue
            grp = grp.sort_values("timestamp")
            times = grp["timestamp"].tolist()
            max_5m = 0
            left = 0
            for right in range(len(times)):
                while (times[right] - times[left]).total_seconds() > 300:
                    left += 1
                max_5m = max(max_5m, right - left + 1)

            unique_users = sorted(u for u in grp["username"].unique().tolist() if u)
            if len(grp) >= 5 or max_5m >= 4:
                brute_force_ips.add(str(ip))
                is_spray = len(unique_users) >= 4
                sev = "high" if (len(grp) >= 8 or max_5m >= 6 or is_spray) else "medium"
                if is_spray:
                    title = f"Password spraying from {ip} ({len(unique_users)} accounts)"
                    desc = (
                        f"Source IP {ip} triggered {len(grp)} failed login attempts across "
                        f"{len(unique_users)} distinct usernames (peak {max_5m} failures within 5 minutes)."
                    )
                    label = f"Password spray ({len(unique_users)} users)"
                else:
                    target_str = ", ".join(unique_users[:3]) or "multiple accounts"
                    title = f"Repeated failed logins from {ip}"
                    desc = (
                        f"Source IP {ip} generated {len(grp)} failed authentication attempts targeting "
                        f"{target_str} (peak {max_5m} failures within 5 minutes)."
                    )
                    label = f"Brute force ({len(grp)} failures)"

                aid = add_alert(
                    title=title,
                    severity=sev,
                    category="Brute Force",
                    phase="Credential Access",
                    source_engine="Rule Engine",
                    description=desc,
                    ips=[str(ip)],
                    users=unique_users,
                    event_rows=grp,
                    advice=(
                        f"Review whether {ip} belongs to a known user or automated script. "
                        "Temporarily rate-limit or block the IP, verify account lockout thresholds, "
                        "and confirm MFA is enforced on exposed services."
                    ),
                    confidence=92 if max_5m >= 6 else 84,
                    extra={"peak_5m": max_5m, "is_spray": is_spray},
                )
                for _, r in grp.iterrows():
                    flag_event(int(r["event_id"]), sev, "Brute Force", "Credential Access", label, str(ip))
                # Timeline milestones: first, peak burst, and last failure
                sample_rows = grp.iloc[sorted(set([0, len(grp) // 2, len(grp) - 1]))]
                for _, r in sample_rows.iterrows():
                    timeline_events.append(
                        {
                            **_row_to_brief(r),
                            "severity": sev,
                            "category": "Brute Force",
                            "phase": "Credential Access",
                            "title": title,
                            "detail": f"Failed login for '{r['username'] or 'unknown'}' ({len(grp)} total from {ip})",
                            "alert_id": aid,
                        }
                    )

        # Brute-force followed by successful login -> CRITICAL compromise indicator
        success_df = df[df["action"].isin(SUCCESS_LOGIN_ACTIONS)]
        for ip in brute_force_ips:
            f_times = failed_df[failed_df["source_ip"] == ip]["timestamp"]
            if f_times.empty:
                continue
            first_fail = f_times.min()
            s_after = success_df[(success_df["source_ip"] == ip) & (success_df["timestamp"] >= first_fail)]
            if not s_after.empty:
                users_ok = sorted(u for u in s_after["username"].unique().tolist() if u)
                combined = pd.concat(
                    [failed_df[failed_df["source_ip"] == ip].tail(4), s_after]
                ).sort_values("timestamp")
                aid = add_alert(
                    title=f"Possible compromise: login succeeded after failures ({ip})",
                    severity="critical",
                    category="Brute Force",
                    phase="Initial Access",
                    source_engine="Rule Engine",
                    description=(
                        f"After repeated failed attempts from {ip}, a login succeeded for "
                        f"{', '.join(users_ok) or 'an account'} at {s_after['timestamp'].min().strftime('%Y-%m-%d %H:%M:%S')}."
                    ),
                    ips=[ip],
                    users=users_ok,
                    event_rows=combined,
                    advice=(
                        "Treat this as a potential account compromise until verified. "
                        "Revoke active sessions, reset affected credentials immediately, "
                        "inspect post-login activity/commands, and check for persistence."
                    ),
                    confidence=96,
                )
                for _, r in s_after.iterrows():
                    flag_event(int(r["event_id"]), "critical", "Brute Force", "Initial Access", "Login after brute force", ip)
                    timeline_events.append(
                        {
                            **_row_to_brief(r),
                            "severity": "critical",
                            "category": "Brute Force",
                            "phase": "Initial Access",
                            "title": f"Successful login after brute force ({r['username'] or 'unknown'})",
                            "detail": f"Account authenticated from {ip} after prior failed login burst.",
                            "alert_id": aid,
                        }
                    )

    # --- 2. Suspicious web/endpoint/command patterns ---
    # Decode URL encoding (e.g. %20, %27, %2e%2e%2f) so encoded payloads are detected reliably
    raw_blob = (df["endpoint"].fillna("") + " " + df["message"].fillna("")).astype(str)
    search_blob = raw_blob.map(lambda s: unquote(unquote(s)))
    is_sudo_cmd = df["action"] == "sudo_command"
    for pat in SUSPICIOUS_PATTERNS:
        mask = search_blob.str.contains(pat["regex"])
        # Avoid duplicate LFI/traversal alerts on local sudo commands already handled by privilege rule
        if pat["key"] in ("path_traversal", "sql_injection", "xss_probe", "sensitive_probe"):
            mask = mask & (~is_sudo_cmd)
        hits = df[mask]
        if hits.empty:
            continue
        for ip, grp in hits.groupby("source_ip"):
            pattern_hit_counts[str(ip)] = pattern_hit_counts.get(str(ip), 0) + int(len(grp))
            sev = pat["severity"]
            if len(grp) >= 5 and sev == "medium":
                sev = "high"
            endpoints_sample = sorted(e for e in grp["endpoint"].unique().tolist() if e)[:4]
            aid = add_alert(
                title=f"{pat['title']} from {ip}",
                severity=sev,
                category=pat["category"],
                phase=pat["phase"],
                source_engine="Rule Engine",
                description=(
                    f"Detected {len(grp)} event(s) matching {pat['title'].lower()} from {ip}"
                    + (f" targeting {', '.join(endpoints_sample)}" if endpoints_sample else "")
                    + "."
                ),
                ips=[str(ip)],
                users=sorted(u for u in grp["username"].unique().tolist() if u),
                event_rows=grp,
                advice=pat["advice"],
                confidence=90 if pat["key"] in ("sql_injection", "command_injection", "path_traversal") else 78,
            )
            for _, r in grp.iterrows():
                flag_event(int(r["event_id"]), sev, pat["category"], pat["phase"], pat["title"], str(ip))
            for _, r in grp.head(4).iterrows():
                timeline_events.append(
                    {
                        **_row_to_brief(r),
                        "severity": sev,
                        "category": pat["category"],
                        "phase": pat["phase"],
                        "title": pat["title"],
                        "detail": f"{r['method']} {r['endpoint']} (HTTP {r['status_code']})" if r["endpoint"] else str(r["message"])[:140],
                        "alert_id": aid,
                    }
                )

    # --- 3. Automated scanner User-Agents ---
    ua_hits = df[df["user_agent"].str.contains(SCANNER_UA_RE, na=False)]
    if not ua_hits.empty:
        for ip, grp in ua_hits.groupby("source_ip"):
            pattern_hit_counts[str(ip)] = pattern_hit_counts.get(str(ip), 0) + int(len(grp))
            matched_uas = sorted(u for u in grp["user_agent"].unique().tolist() if u)[:3]
            aid = add_alert(
                title=f"Automated scanner detected ({ip})",
                severity="high" if len(grp) >= 5 else "medium",
                category="Access Pattern",
                phase="Reconnaissance",
                source_engine="Rule Engine",
                description=(
                    f"{ip} sent {len(grp)} requests using known reconnaissance/scanning tool user-agent(s): "
                    f"{', '.join(matched_uas)}."
                ),
                ips=[str(ip)],
                users=[],
                event_rows=grp,
                advice="Block or rate-limit the scanning source if unauthorized, and review all endpoints requested during the scan window.",
                confidence=91,
            )
            sev = "high" if len(grp) >= 5 else "medium"
            for _, r in grp.iterrows():
                flag_event(int(r["event_id"]), sev, "Access Pattern", "Reconnaissance", "Scanner user-agent", str(ip))
            timeline_events.append(
                {
                    **_row_to_brief(grp.iloc[0]),
                    "severity": sev,
                    "category": "Access Pattern",
                    "phase": "Reconnaissance",
                    "title": f"Scanner activity started ({ip})",
                    "detail": f"User-Agent: {matched_uas[0]} ({len(grp)} requests)",
                    "alert_id": aid,
                }
            )

    # --- 4. HTTP 404/403 enumeration bursts ---
    http_enum = df[df["status_code"].isin([403, 404])]
    if not http_enum.empty:
        for ip, grp in http_enum.groupby("source_ip"):
            uniq_paths = grp["endpoint"].nunique()
            if uniq_paths >= 6:
                aid = add_alert(
                    title=f"Directory / endpoint enumeration from {ip}",
                    severity="medium",
                    category="Access Pattern",
                    phase="Reconnaissance",
                    source_engine="Rule Engine",
                    description=f"{ip} received HTTP 403/404 responses across {uniq_paths} distinct paths ({len(grp)} total error requests).",
                    ips=[str(ip)],
                    users=[],
                    event_rows=grp,
                    advice="Check for exposed backup files or misconfigured routes. Consider throttling high 404 rates at the edge proxy.",
                    confidence=76,
                )
                for _, r in grp.iterrows():
                    flag_event(int(r["event_id"]), "medium", "Access Pattern", "Reconnaissance", "Endpoint enumeration", str(ip))
                timeline_events.append(
                    {
                        **_row_to_brief(grp.iloc[0]),
                        "severity": "medium",
                        "category": "Access Pattern",
                        "phase": "Reconnaissance",
                        "title": f"Endpoint enumeration burst ({ip})",
                        "detail": f"{uniq_paths} distinct paths returned HTTP 403/404",
                        "alert_id": aid,
                    }
                )

    # --- 5. Off-hours privileged logins & sensitive sudo commands ---
    hours = df["timestamp"].dt.hour
    priv_login = df[
        (df["action"].isin(SUCCESS_LOGIN_ACTIONS))
        & (df["username"].str.lower().isin(["root", "admin", "administrator", "ubuntu"]))
        & (hours.isin([0, 1, 2, 3, 4, 5]))
    ]
    if not priv_login.empty:
        for ip, grp in priv_login.groupby("source_ip"):
            aid = add_alert(
                title=f"Off-hours privileged login from {ip}",
                severity="high" if any(u.lower() == "root" for u in grp["username"]) else "medium",
                category="Access Pattern",
                phase="Initial Access",
                source_engine="Rule Engine",
                description=(
                    f"Privileged account(s) {', '.join(sorted(grp['username'].unique()))} logged in during off-hours "
                    f"(00:00-05:59) from {ip}."
                ),
                ips=[str(ip)],
                users=sorted(grp["username"].unique().tolist()),
                event_rows=grp,
                advice="Verify with the account owner that this off-hours access was scheduled maintenance. Disable direct root SSH logins where possible.",
                confidence=80,
            )
            sev = "high" if any(u.lower() == "root" for u in grp["username"]) else "medium"
            for _, r in grp.iterrows():
                flag_event(int(r["event_id"]), sev, "Access Pattern", "Initial Access", "Off-hours privileged login", str(ip))
                timeline_events.append(
                    {
                        **_row_to_brief(r),
                        "severity": sev,
                        "category": "Access Pattern",
                        "phase": "Initial Access",
                        "title": f"Off-hours login as {r['username']}",
                        "detail": f"Successful privileged login from {ip} outside normal hours.",
                        "alert_id": aid,
                    }
                )

    sudo_sens = df[(df["action"] == "sudo_command") & (df["endpoint"].str.contains(SENSITIVE_SUDO_RE, na=False))]
    if not sudo_sens.empty:
        aid = add_alert(
            title="Sensitive privilege escalation / sudo commands",
            severity="high",
            category="Access Pattern",
            phase="Privilege Escalation",
            source_engine="Rule Engine",
            description=(
                f"Detected {len(sudo_sens)} sensitive sudo command(s) touching identity files, "
                "permissions, scheduled tasks, shells, or security services."
            ),
            ips=sorted(sudo_sens["source_ip"].unique().tolist()),
            users=sorted(u for u in sudo_sens["username"].unique().tolist() if u),
            event_rows=sudo_sens,
            advice="Confirm each privileged command maps to an approved change ticket. Inspect /etc/passwd, /etc/shadow permissions, and ~/.ssh/authorized_keys.",
            confidence=86,
        )
        for _, r in sudo_sens.iterrows():
            flag_event(int(r["event_id"]), "high", "Access Pattern", "Privilege Escalation", "Sensitive sudo command", str(r["source_ip"]))
            timeline_events.append(
                {
                    **_row_to_brief(r),
                    "severity": "high",
                    "category": "Access Pattern",
                    "phase": "Privilege Escalation",
                    "title": f"Sensitive sudo by {r['username'] or 'user'}",
                    "detail": f"Command: {r['endpoint'] or r['message'][:120]}",
                    "alert_id": aid,
                }
            )

    # --- 6. Scikit-learn IsolationForest Unusual IP Activity ---
    ip_profiles, model_mode = _compute_ip_profiles(df, pattern_hit_counts)
    suspicious_ips = [p for p in ip_profiles if p["risk_level"] in ("critical", "high") or p["ml_is_anomaly"]]

    for prof in suspicious_ips:
        ip = prof["ip"]
        if ip in ("local", "unknown") and prof["total_events"] < 5:
            continue
        ip_rows = df[df["source_ip"] == ip]
        sev = "high" if prof["anomaly_score"] >= 75 else "medium"
        engine_label = "Isolation Forest" if model_mode == "isolation_forest" else "Behavioral Heuristic"
        aid = add_alert(
            title=f"Unusual IP activity detected ({ip})",
            severity=sev,
            category="Unusual IP",
            phase="Anomaly",
            source_engine=engine_label,
            description=(
                f"{engine_label} scored {ip} ({prof['ip_type']}) at {prof['anomaly_score']}/100 anomaly risk. "
                f"Key drivers: {'; '.join(prof['reasons'][:3])}."
            ),
            ips=[ip],
            users=prof["users"],
            event_rows=ip_rows,
            advice=(
                f"Review full activity timeline for {ip}. Compare against known internal subnets, CI runners, "
                "or monitoring services before blocking."
            ),
            confidence=min(95, max(65, int(prof["anomaly_score"]))),
            extra={
                "anomaly_score": prof["anomaly_score"],
                "ml_raw_score": prof["ml_raw_score"],
                "reasons": prof["reasons"],
            },
        )
        # Flag representative peak event on timeline
        peak_row = ip_rows.sort_values("timestamp").iloc[-1]
        flag_event(int(peak_row["event_id"]), sev, "Unusual IP", "Anomaly", f"ML anomaly ({prof['anomaly_score']})", ip)
        timeline_events.append(
            {
                **_row_to_brief(peak_row),
                "severity": sev,
                "category": "Unusual IP",
                "phase": "Anomaly",
                "title": f"Unusual IP profile: {ip} (score {prof['anomaly_score']})",
                "detail": "; ".join(prof["reasons"][:2]),
                "alert_id": aid,
            }
        )

    # Sort alerts by severity then event count then time
    alerts.sort(
        key=lambda a: (SEVERITY_ORDER.get(a["severity"], 0), a["event_count"], a["confidence"]),
        reverse=True,
    )
    # Re-number cleanly in rank order
    id_map: dict[str, str] = {}
    for idx, a in enumerate(alerts, start=1):
        new_id = f"ALT-{idx:03d}"
        id_map[a["id"]] = new_id
        a["id"] = new_id

    for ev in timeline_events:
        if ev.get("alert_id") in id_map:
            ev["alert_id"] = id_map[ev["alert_id"]]

    # Deduplicate and sort timeline chronologically
    seen_tl: set[tuple[int, str, str]] = set()
    clean_tl: list[dict[str, Any]] = []
    for ev in sorted(timeline_events, key=lambda x: (x["timestamp"], -SEVERITY_ORDER.get(x["severity"], 0))):
        key = (ev["event_id"], ev["phase"], ev["title"])
        if key in seen_tl:
            continue
        seen_tl.add(key)
        clean_tl.append(ev)

    # Build time-series buckets for Chart.js
    t_min = df["timestamp"].min()
    t_max = df["timestamp"].max()
    total_span_sec = max((t_max - t_min).total_seconds(), 60.0)
    if total_span_sec <= 1800:
        freq = "1min"
        label_fmt = "%H:%M"
    elif total_span_sec <= 7200:
        freq = "5min"
        label_fmt = "%H:%M"
    elif total_span_sec <= 86400:
        freq = "30min"
        label_fmt = "%H:%M"
    elif total_span_sec <= 86400 * 3:
        freq = "2h"
        label_fmt = "%b %d %H:%M"
    else:
        freq = "6h"
        label_fmt = "%b %d %H:%M"

    df_ts = df.copy()
    df_ts["bucket"] = df_ts["timestamp"].dt.floor(freq)
    df_ts["is_flagged"] = df_ts["event_id"].isin(event_flags)
    df_ts["is_failed"] = (df_ts["outcome"] == "failure") & (~df_ts["is_flagged"])

    bucket_grp = df_ts.groupby("bucket").agg(
        total=("event_id", "count"),
        suspicious=("is_flagged", "sum"),
        failed=("is_failed", "sum"),
    ).reset_index()
    bucket_grp["normal"] = (bucket_grp["total"] - bucket_grp["suspicious"] - bucket_grp["failed"]).clip(lower=0)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    cat_counts: dict[str, int] = {}
    for a in alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1
        cat_counts[a["category"]] = cat_counts.get(a["category"], 0) + 1

    # Enriched event explorer rows (cap at 500 for snappy browser rendering)
    explorer_rows: list[dict[str, Any]] = []
    for _, r in df.head(500).iterrows():
        eid = int(r["event_id"])
        flag = event_flags.get(eid)
        brief = _row_to_brief(r)
        brief["flag"] = flag
        explorer_rows.append(brief)

    stats = {
        "total_events": int(len(df)),
        "total_alerts": int(len(alerts)),
        "critical_alerts": sev_counts["critical"],
        "high_alerts": sev_counts["high"],
        "medium_alerts": sev_counts["medium"],
        "low_alerts": sev_counts["low"],
        "suspicious_ips": int(len(suspicious_ips)),
        "unique_ips": int(df.loc[~df["source_ip"].isin(["unknown"]), "source_ip"].nunique()),
        "failed_logins": int(df["action"].isin(FAILED_LOGIN_ACTIONS).sum()),
        "success_logins": int(df["action"].isin(SUCCESS_LOGIN_ACTIONS).sum()),
        "peak_anomaly_score": float(max((p["anomaly_score"] for p in ip_profiles), default=0.0)),
        "attack_duration_minutes": round(total_span_sec / 60.0, 1),
        "model_mode": model_mode,
        "time_series": {
            "bucket_freq": freq,
            "labels": [b.strftime(label_fmt) for b in bucket_grp["bucket"]],
            "normal": [int(x) for x in bucket_grp["normal"]],
            "failed": [int(x) for x in bucket_grp["failed"]],
            "suspicious": [int(x) for x in bucket_grp["suspicious"]],
        },
        "category_breakdown": cat_counts,
        "severity_breakdown": sev_counts,
        "top_ips": [
            {
                "ip": p["ip"],
                "total_events": p["total_events"],
                "failed_logins": p["failed_logins"],
                "anomaly_score": p["anomaly_score"],
                "risk_level": p["risk_level"],
            }
            for p in ip_profiles[:7]
        ],
    }

    return {
        "alerts": alerts,
        "ip_profiles": ip_profiles,
        "timeline_events": clean_tl,
        "stats": stats,
        "events": explorer_rows,
    }
