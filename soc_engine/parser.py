"""Multi-format log parser for authentication, web server, JSON, and CSV logs."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

import pandas as pd

# Common syslog / sshd timestamp formats
SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w\-\.\/]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

# Apache / Nginx Combined & Common Log Format
CLF_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d\.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# Patterns inside sshd / auth.log messages
FAILED_PW_RE = re.compile(
    r"Failed\s+(?P<auth_method>\S+)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[\da-fA-F:\.]+)(?:\s+port\s+(?P<port>\d+))?"
)
INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>[\da-fA-F:\.]+)(?:\s+port\s+(?P<port>\d+))?"
)
ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<auth_method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[\da-fA-F:\.]+)(?:\s+port\s+(?P<port>\d+))?"
)
SUDO_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*.*?USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"
)
SUDO_FAIL_RE = re.compile(
    r"authentication failure.*?user=(?P<user>\S+).*?rhost=(?P<ip>[\da-fA-F:\.]*)"
)
DISCONNECT_RE = re.compile(
    r"(?:Disconnected from|Connection (?:closed|reset) by)\s+(?:authenticating user\s+(?P<user>\S+)\s+|invalid user\s+(?P<inv_user>\S+)\s+)?(?P<ip>[\da-fA-F:\.]+)"
)
GENERIC_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

COLUMNS = [
    "event_id",
    "timestamp",
    "source_type",
    "source_ip",
    "username",
    "service",
    "action",
    "outcome",
    "method",
    "endpoint",
    "status_code",
    "bytes_sent",
    "user_agent",
    "message",
    "raw_line",
]


def _parse_syslog_ts(ts_str: str, default_year: int | None = None) -> pd.Timestamp | None:
    ts_str = ts_str.strip()
    if default_year is None:
        default_year = datetime.now(timezone.utc).year

    # ISO-8601 format
    if re.match(r"^\d{4}-\d{2}-\d{2}", ts_str):
        try:
            dt = pd.to_datetime(ts_str, utc=True)
            return dt.tz_convert(None)
        except Exception:
            return None

    # Classic syslog "Dec 19 03:14:15"
    try:
        dt = datetime.strptime(f"{default_year} {ts_str}", "%Y %b %d %H:%M:%S")
        return pd.Timestamp(dt)
    except ValueError:
        return None


def _parse_clf_ts(ts_str: str) -> pd.Timestamp | None:
    try:
        dt = datetime.strptime(ts_str.strip(), "%d/%b/%Y:%H:%M:%S %z")
        return pd.Timestamp(dt.astimezone(timezone.utc).replace(tzinfo=None))
    except ValueError:
        try:
            dt = datetime.strptime(ts_str.strip().split()[0], "%d/%b/%Y:%H:%M:%S")
            return pd.Timestamp(dt)
        except ValueError:
            return None


def _parse_generic_ts(value: Any) -> pd.Timestamp | None:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    s = str(value).strip()
    if not s:
        return None
    try:
        dt = pd.to_datetime(s, utc=True)
        return dt.tz_convert(None)
    except Exception:
        return _parse_syslog_ts(s) or _parse_clf_ts(s)


def detect_format(content: str, filename: str = "") -> str:
    """Heuristically identify the uploaded log format."""
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    lines = [ln.strip() for ln in content.splitlines() if ln.strip()][:25]
    if not lines:
        return "empty"

    if ext == "csv":
        return "csv"
    if ext in ("json", "jsonl", "ndjson"):
        return "json"

    first = lines[0]
    if first.startswith("{") or first.startswith("["):
        return "json"

    # CSV sniff: header contains comma and recognizable column names
    if "," in first and any(
        tok in first.lower()
        for tok in ("timestamp", "source_ip", "ip", "status", "action", "event_time", "user")
    ):
        return "csv"

    clf_hits = sum(1 for ln in lines if CLF_RE.match(ln))
    syslog_hits = sum(1 for ln in lines if SYSLOG_RE.match(ln))

    if clf_hits >= max(1, len(lines) // 3) and clf_hits >= syslog_hits:
        return "web_access"
    if syslog_hits >= max(1, len(lines) // 3):
        return "auth_syslog"
    if clf_hits > 0:
        return "web_access"
    if syslog_hits > 0:
        return "auth_syslog"
    return "generic"


def _parse_syslog_lines(lines: list[str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    year = datetime.now(timezone.utc).year

    for idx, raw in enumerate(lines, start=1):
        m = SYSLOG_RE.match(raw)
        if not m:
            ip_match = GENERIC_IP_RE.search(raw)
            if not ip_match and not any(k in raw.lower() for k in ("fail", "error", "denied", "sudo", "login")):
                continue
            records.append(
                {
                    "event_id": idx,
                    "timestamp": pd.NaT,
                    "source_type": "auth",
                    "source_ip": ip_match.group(0) if ip_match else "unknown",
                    "username": "",
                    "service": "system",
                    "action": "log_entry",
                    "outcome": "failure" if any(k in raw.lower() for k in ("fail", "error", "denied", "invalid")) else "info",
                    "method": "",
                    "endpoint": "",
                    "status_code": None,
                    "bytes_sent": 0,
                    "user_agent": "",
                    "message": raw,
                    "raw_line": raw,
                }
            )
            continue

        ts = _parse_syslog_ts(m.group("ts"), default_year=year)
        service = m.group("service").lower()
        msg = m.group("msg").strip()

        ip = "unknown"
        user = ""
        action = "system_event"
        outcome = "info"
        endpoint = ""

        fm = FAILED_PW_RE.search(msg)
        im = INVALID_USER_RE.search(msg)
        am = ACCEPTED_RE.search(msg)
        sm = SUDO_RE.search(msg)
        sfm = SUDO_FAIL_RE.search(msg)
        dm = DISCONNECT_RE.search(msg)

        if fm:
            ip = fm.group("ip")
            user = fm.group("user")
            action = "login_failed_invalid_user" if fm.group("invalid") else "login_failed"
            outcome = "failure"
        elif im:
            ip = im.group("ip")
            user = im.group("user")
            action = "invalid_user"
            outcome = "failure"
        elif am:
            ip = am.group("ip")
            user = am.group("user")
            action = "login_success"
            outcome = "success"
        elif sfm:
            user = sfm.group("user")
            ip = sfm.group("ip") or "local"
            action = "sudo_failure"
            outcome = "failure"
        elif sm:
            user = sm.group("user")
            ip = "local"
            action = "sudo_command"
            endpoint = sm.group("cmd").strip()[:160]
            outcome = "success"
        elif dm:
            ip = dm.group("ip")
            user = dm.group("user") or dm.group("inv_user") or ""
            action = "connection_closed"
            outcome = "info"
        else:
            gm = GENERIC_IP_RE.search(msg)
            if gm:
                ip = gm.group(0)
            low = msg.lower()
            if "failed" in low or "authentication failure" in low or "denied" in low:
                outcome = "failure"
                action = "auth_failure"
            elif "session opened" in low:
                action = "session_opened"
                outcome = "success"
                um = re.search(r"for user (\S+)", msg)
                if um:
                    user = um.group(1).split("(")[0]
            elif "accepted" in low:
                outcome = "success"
                action = "auth_success"

        source_type = "auth" if any(s in service for s in ("ssh", "sudo", "pam", "login", "auth", "su")) else "system"

        records.append(
            {
                "event_id": idx,
                "timestamp": ts,
                "source_type": source_type,
                "source_ip": ip,
                "username": user,
                "service": service,
                "action": action,
                "outcome": outcome,
                "method": "",
                "endpoint": endpoint,
                "status_code": None,
                "bytes_sent": 0,
                "user_agent": "",
                "message": msg,
                "raw_line": raw,
            }
        )

    return records


def _parse_clf_lines(lines: list[str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, raw in enumerate(lines, start=1):
        m = CLF_RE.match(raw)
        if not m:
            continue
        status = int(m.group("status"))
        bytes_raw = m.group("bytes")
        bytes_sent = int(bytes_raw) if bytes_raw.isdigit() else 0
        user = m.group("user")
        if user == "-":
            user = ""
        method = m.group("method")
        path = m.group("path")
        ua = m.group("ua") or ""
        ts = _parse_clf_ts(m.group("ts"))

        if status in (401, 403) and any(k in path.lower() for k in ("login", "signin", "auth", "token", "admin")):
            action = "login_failed"
            outcome = "failure"
        elif status == 401:
            action = "http_unauthorized"
            outcome = "failure"
        elif status == 403:
            action = "http_forbidden"
            outcome = "failure"
        elif status >= 500:
            action = "http_server_error"
            outcome = "failure"
        elif status >= 400:
            action = "http_client_error"
            outcome = "failure"
        elif status in (200, 201, 204, 302) and any(k in path.lower() for k in ("login", "signin", "auth")):
            action = "http_auth_request"
            outcome = "success" if status < 300 else "info"
        else:
            action = "http_request"
            outcome = "success" if status < 400 else "info"

        records.append(
            {
                "event_id": idx,
                "timestamp": ts,
                "source_type": "web",
                "source_ip": m.group("ip"),
                "username": user,
                "service": "http",
                "action": action,
                "outcome": outcome,
                "method": method,
                "endpoint": path,
                "status_code": status,
                "bytes_sent": bytes_sent,
                "user_agent": ua,
                "message": f"{method} {path} -> {status}",
                "raw_line": raw,
            }
        )
    return records


def _pick(obj: dict[str, Any], *keys: str, default: Any = "") -> Any:
    lower_map = {str(k).lower(): v for k, v in obj.items()}
    for k in keys:
        if k.lower() in lower_map and lower_map[k.lower()] is not None:
            return lower_map[k.lower()]
    return default


def _normalize_structured_rows(rows: list[dict[str, Any]], source_hint: str = "structured") -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        ts = _parse_generic_ts(_pick(row, "timestamp", "time", "datetime", "event_time", "ts", "date", default=None))
        ip = str(_pick(row, "source_ip", "src_ip", "ip", "client_ip", "remote_addr", "host_ip", default="unknown")).strip() or "unknown"
        user = str(_pick(row, "username", "user", "account", "principal", default="")).strip()
        service = str(_pick(row, "service", "source", "app", "application", "process", default=source_hint)).strip()
        action = str(_pick(row, "action", "event", "event_type", "activity", default="")).strip().lower()
        outcome = str(_pick(row, "outcome", "result", "status_text", "level", default="")).strip().lower()
        method = str(_pick(row, "method", "http_method", default="")).strip().upper()
        endpoint = str(_pick(row, "endpoint", "path", "url", "uri", "resource", "command", default="")).strip()
        ua = str(_pick(row, "user_agent", "ua", "agent", default="")).strip()
        msg = str(_pick(row, "message", "msg", "details", "description", default="")).strip()

        status_raw = _pick(row, "status_code", "status", "http_status", "code", default=None)
        status_code = None
        if status_raw is not None and str(status_raw).strip() != "":
            try:
                status_code = int(float(status_raw))
            except ValueError:
                if not outcome:
                    outcome = str(status_raw).strip().lower()

        bytes_raw = _pick(row, "bytes_sent", "bytes", "size", default=0)
        try:
            bytes_sent = int(float(bytes_raw)) if bytes_raw not in ("", None, "-") else 0
        except ValueError:
            bytes_sent = 0

        if not outcome:
            if status_code is not None:
                outcome = "failure" if status_code >= 400 else "success"
            elif any(k in action or k in msg.lower() for k in ("fail", "denied", "invalid", "error", "blocked", "unauth")):
                outcome = "failure"
            elif any(k in action or k in msg.lower() for k in ("success", "accepted", "allowed", "ok", "opened")):
                outcome = "success"
            else:
                outcome = "info"
        elif outcome in ("fail", "failed", "denied", "error", "blocked", "rejected", "invalid"):
            outcome = "failure"
        elif outcome in ("ok", "pass", "passed", "accepted", "succeeded", "allowed"):
            outcome = "success"

        if not action:
            if status_code in (401, 403) and any(k in endpoint.lower() for k in ("login", "auth", "admin")):
                action = "login_failed"
            elif "fail" in msg.lower() and "login" in msg.lower():
                action = "login_failed"
            elif "sudo" in msg.lower() or "sudo" in service.lower():
                action = "sudo_command"
            elif method or endpoint:
                action = "http_request"
            else:
                action = "log_event"

        src_type = str(_pick(row, "source_type", "log_type", "category", default="")).strip().lower()
        if not src_type:
            if service.lower() in ("http", "nginx", "apache", "web", "api") or method or endpoint.startswith("/"):
                src_type = "web"
            elif service.lower() in ("sshd", "ssh", "sudo", "auth", "pam", "iam", "login") or "login" in action:
                src_type = "auth"
            else:
                src_type = "system"

        if not msg:
            parts = [p for p in (action, f"user={user}" if user else "", f"{method} {endpoint}".strip(), f"status={status_code}" if status_code else "") if p]
            msg = " ".join(parts)

        raw = json.dumps(row, default=str)
        records.append(
            {
                "event_id": idx,
                "timestamp": ts,
                "source_type": src_type,
                "source_ip": ip,
                "username": user,
                "service": service,
                "action": action,
                "outcome": outcome,
                "method": method,
                "endpoint": endpoint,
                "status_code": status_code,
                "bytes_sent": bytes_sent,
                "user_agent": ua,
                "message": msg,
                "raw_line": raw,
            }
        )
    return records


def _parse_json(content: str) -> list[dict[str, Any]]:
    text = content.strip()
    if text.startswith("["):
        data = json.loads(text)
        rows = [item for item in data if isinstance(item, dict)]
    else:
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
            except json.JSONDecodeError:
                continue
    return _normalize_structured_rows(rows, source_hint="json")


def _parse_csv(content: str) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(content))
    rows = [dict(r) for r in reader]
    return _normalize_structured_rows(rows, source_hint="csv")


def _parse_generic(lines: list[str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, raw in enumerate(lines, start=1):
        low = raw.lower()
        ip_m = GENERIC_IP_RE.search(raw)
        ip = ip_m.group(0) if ip_m else "unknown"
        ts_m = re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", raw)
        ts = _parse_generic_ts(ts_m.group(0)) if ts_m else pd.NaT

        outcome = "info"
        action = "log_event"
        if any(k in low for k in ("failed password", "failed login", "invalid user", "auth fail")):
            outcome = "failure"
            action = "login_failed"
        elif any(k in low for k in ("error", "denied", "forbidden", "unauthorized", "fail")):
            outcome = "failure"
            action = "access_denied"
        elif any(k in low for k in ("accepted", "login success", "succeeded")):
            outcome = "success"
            action = "login_success"

        records.append(
            {
                "event_id": idx,
                "timestamp": ts,
                "source_type": "system",
                "source_ip": ip,
                "username": "",
                "service": "generic",
                "action": action,
                "outcome": outcome,
                "method": "",
                "endpoint": "",
                "status_code": None,
                "bytes_sent": 0,
                "user_agent": "",
                "message": raw,
                "raw_line": raw,
            }
        )
    return records


def parse_log_content(content: str, filename: str = "") -> tuple[pd.DataFrame, dict[str, Any]]:
    """Parse raw log text into a normalized Pandas DataFrame + parsing metadata."""
    lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
    fmt = detect_format(content, filename)

    records: list[dict[str, Any]] = []
    if fmt == "json":
        try:
            records = _parse_json(content)
        except Exception:
            records = _parse_generic(lines)
            fmt = "generic"
    elif fmt == "csv":
        try:
            records = _parse_csv(content)
        except Exception:
            records = _parse_generic(lines)
            fmt = "generic"
    elif fmt == "web_access":
        records = _parse_clf_lines(lines)
    elif fmt == "auth_syslog":
        records = _parse_syslog_lines(lines)
    elif fmt == "generic":
        records = _parse_generic(lines)

    if not records and lines:
        records = _parse_generic(lines)
        fmt = "generic"

    df = pd.DataFrame(records, columns=COLUMNS)
    if df.empty:
        return df, {
            "format": fmt,
            "raw_lines": len(lines),
            "parsed_events": 0,
            "time_start": None,
            "time_end": None,
            "has_timestamps": False,
        }

    # Ensure timestamp dtype and fill missing timestamps monotonically if needed
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    has_timestamps = bool(df["timestamp"].notna().any())

    if has_timestamps:
        df["timestamp"] = df["timestamp"].ffill().bfill()
    else:
        base = pd.Timestamp.utcnow().replace(tzinfo=None, microsecond=0) - pd.Timedelta(minutes=len(df))
        df["timestamp"] = [base + pd.Timedelta(seconds=i * 15) for i in range(len(df))]

    df = df.sort_values(["timestamp", "event_id"], ascending=[True, True]).reset_index(drop=True)
    df["event_id"] = range(1, len(df) + 1)

    # Clean numeric / string columns
    df["bytes_sent"] = pd.to_numeric(df["bytes_sent"], errors="coerce").fillna(0).astype(int)
    df["source_ip"] = df["source_ip"].fillna("unknown").astype(str)
    df["username"] = df["username"].fillna("").astype(str)
    df["endpoint"] = df["endpoint"].fillna("").astype(str)
    df["user_agent"] = df["user_agent"].fillna("").astype(str)
    df["message"] = df["message"].fillna("").astype(str)

    meta = {
        "format": fmt,
        "raw_lines": len(lines),
        "parsed_events": int(len(df)),
        "time_start": df["timestamp"].min().isoformat() if not df.empty else None,
        "time_end": df["timestamp"].max().isoformat() if not df.empty else None,
        "has_timestamps": has_timestamps,
    }
    return df, meta
