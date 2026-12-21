/* Lightweight client-side log analyzer for the static GitHub Pages demo.
   Sample datasets in docs/data/*.json are pre-computed by the full Python,
   Pandas, and Scikit-learn IsolationForest backend. */
(function () {
  "use strict";

  const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
  const FAILED_ACTIONS = new Set([
    "login_failed",
    "login_failed_invalid_user",
    "invalid_user",
    "auth_failure",
    "sudo_failure",
  ]);
  const SUCCESS_ACTIONS = new Set(["login_success", "auth_success"]);

  const SYSLOG_RE = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([\w\-./]+)(?:\[(\d+)\])?:\s+(.*)$/;
  const CLF_RE = /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP\/[\d.]+)?"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/;
  const FAILED_PW_RE = /Failed\s+\S+\s+for\s+(invalid user\s+)?(\S+)\s+from\s+([\da-fA-F:.]+)/;
  const INVALID_USER_RE = /Invalid user\s+(\S+)\s+from\s+([\da-fA-F:.]+)/;
  const ACCEPTED_RE = /Accepted\s+\S+\s+for\s+(\S+)\s+from\s+([\da-fA-F:.]+)/;
  const SUDO_RE = /(\S+)\s*:.*?USER=(\S+)\s*;\s*COMMAND=(.*)$/;
  const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;

  const PATTERNS = [
    {
      key: "command_injection",
      title: "Command injection attempt",
      phase: "Exploitation",
      severity: "critical",
      re: /(?:;\s*(?:wget|curl|cat|id|whoami|uname|nc|bash|sh)\b|\|\s*(?:sh|bash|nc)\b|\$\([^)]+\)|base64\s+-d|\/bin\/(?:sh|bash))/i,
      advice: "Verify host processes and outbound connections immediately.",
    },
    {
      key: "sql_injection",
      title: "SQL injection probe",
      phase: "Exploitation",
      severity: "high",
      re: /(?:union\s+(?:all\s+)?select|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d+\)|information_schema|drop\s+table|or\s+1=1)/i,
      advice: "Inspect database query logs and verify parameterized queries.",
    },
    {
      key: "path_traversal",
      title: "Path traversal / LFI attempt",
      phase: "Exploitation",
      severity: "high",
      re: /(?:\.\.\/|\.\.\\|\/etc\/passwd|\/etc\/shadow|boot\.ini|proc\/self\/environ)/i,
      advice: "Enforce canonical path validation and deny directory traversal.",
    },
    {
      key: "xss_probe",
      title: "Cross-site scripting (XSS) probe",
      phase: "Exploitation",
      severity: "medium",
      re: /(?:<script|javascript:|onerror\s*=|onload\s*=|alert\s*\()/i,
      advice: "Confirm proper output encoding and Content-Security-Policy headers.",
    },
    {
      key: "sensitive_probe",
      title: "Sensitive file or admin endpoint probing",
      phase: "Reconnaissance",
      severity: "medium",
      re: /(?:\/\.env|\/\.git|\/\.htaccess|\/wp-admin|\/wp-login\.php|\/phpmyadmin|\/actuator|\/server-status|\/config\.php|\/backup)/i,
      advice: "Restrict admin routes and block dotfiles at the reverse proxy.",
    },
  ];
  const SCANNER_UA_RE = /(?:sqlmap|nikto|nmap|hydra|gobuster|dirbuster|masscan|nuclei|wfuzz|acunetix|ffuf)/i;
  const SENSITIVE_SUDO_RE = /(?:\/etc\/shadow|\/etc\/sudoers|useradd|usermod|visudo|chmod\s+777|chmod\s+\+s|curl\s+http|wget\s+http|systemctl\s+stop\s+(?:ufw|firewalld|fail2ban))/i;

  function safeDecode(s) {
    try {
      return decodeURIComponent(decodeURIComponent(s));
    } catch (_e) {
      return s;
    }
  }

  function parseTs(str) {
    if (!str) return null;
    if (/^\d{4}-\d{2}-\d{2}/.test(str)) {
      const d = new Date(str.replace(" ", "T"));
      return Number.isNaN(d.getTime()) ? null : d;
    }
    const yr = new Date().getUTCFullYear();
    const d1 = new Date(`${str} ${yr} UTC`);
    if (!Number.isNaN(d1.getTime())) return d1;
    const clf = str.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s*([+-]\d{4})?/);
    if (clf) {
      const d2 = new Date(`${clf[2]} ${clf[1]}, ${clf[3]} ${clf[4]} ${clf[5] || "UTC"}`);
      if (!Number.isNaN(d2.getTime())) return d2;
    }
    return null;
  }

  function classifyIp(ip) {
    if (!ip || ip === "unknown") return "unknown";
    if (ip === "local") return "local";
    if (ip.startsWith("127.")) return "loopback";
    if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return "private";
    return "public";
  }

  function parseCsv(text) {
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
    if (lines.length < 2) return [];
    const splitLine = (ln) => {
      const out = [];
      let cur = "";
      let q = false;
      for (let i = 0; i < ln.length; i++) {
        const ch = ln[i];
        if (ch === '"') {
          if (q && ln[i + 1] === '"') {
            cur += '"';
            i++;
          } else q = !q;
        } else if (ch === "," && !q) {
          out.push(cur);
          cur = "";
        } else cur += ch;
      }
      out.push(cur);
      return out;
    };
    const headers = splitLine(lines[0]).map((h) => h.trim().toLowerCase());
    return lines.slice(1).map((ln) => {
      const vals = splitLine(ln);
      const obj = {};
      headers.forEach((h, i) => (obj[h] = (vals[i] || "").trim()));
      return obj;
    });
  }

  function pick(obj, keys, def) {
    for (const k of keys) {
      if (obj[k] !== undefined && obj[k] !== null && obj[k] !== "") return obj[k];
    }
    return def;
  }

  function parseStructured(rows, hint) {
    return rows.map((row, i) => {
      const norm = {};
      Object.keys(row).forEach((k) => (norm[k.toLowerCase()] = row[k]));
      const ts = parseTs(String(pick(norm, ["timestamp", "time", "datetime", "event_time", "ts"], "")));
      const ip = String(pick(norm, ["source_ip", "src_ip", "ip", "client_ip", "remote_addr"], "unknown"));
      const user = String(pick(norm, ["username", "user", "account"], ""));
      const service = String(pick(norm, ["service", "source", "app"], hint));
      const actionRaw = String(pick(norm, ["action", "event", "event_type"], "")).toLowerCase();
      const statusRaw = pick(norm, ["status_code", "status", "http_status"], null);
      const status = statusRaw !== null && /^\d+$/.test(String(statusRaw)) ? Number(statusRaw) : null;
      const endpoint = String(pick(norm, ["endpoint", "path", "url", "command"], ""));
      const method = String(pick(norm, ["method", "http_method"], "")).toUpperCase();
      const ua = String(pick(norm, ["user_agent", "ua", "agent"], ""));
      const msg = String(pick(norm, ["message", "msg", "details"], `${actionRaw} ${endpoint}`.trim()));
      let outcome = String(pick(norm, ["outcome", "result"], "")).toLowerCase();
      if (!outcome) {
        if (status !== null) outcome = status >= 400 ? "failure" : "success";
        else if (/fail|denied|invalid|error/i.test(actionRaw + " " + msg)) outcome = "failure";
        else if (/success|accepted|ok/i.test(actionRaw + " " + msg)) outcome = "success";
        else outcome = "info";
      }
      return {
        event_id: i + 1,
        timestamp: ts,
        source_ip: ip,
        username: user,
        service,
        action: actionRaw || (method ? "http_request" : "log_event"),
        outcome,
        method,
        endpoint,
        status_code: status,
        user_agent: ua,
        message: msg,
        raw_line: JSON.stringify(row),
      };
    });
  }

  function parseLogs(text, filename) {
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const ext = (filename || "").toLowerCase().split(".").pop();
    let format = "generic";
    let events = [];

    if (ext === "json" || ext === "jsonl" || ext === "ndjson" || (lines[0] && /^[{\[]/.test(lines[0]))) {
      format = "json";
      try {
        const rows = text.trim().startsWith("[")
          ? JSON.parse(text)
          : lines.map((l) => { try { return JSON.parse(l); } catch (_e) { return null; } }).filter(Boolean);
        events = parseStructured(rows, "json");
      } catch (_e) {
        format = "generic";
      }
    } else if (ext === "csv" || (lines[0] && lines[0].includes(",") && /timestamp|source_ip|status|action|user/i.test(lines[0]))) {
      format = "csv";
      events = parseStructured(parseCsv(text), "csv");
    }

    if (!events.length && lines.length) {
      const clfHits = lines.slice(0, 25).filter((l) => CLF_RE.test(l)).length;
      const sysHits = lines.slice(0, 25).filter((l) => SYSLOG_RE.test(l)).length;
      if (clfHits >= sysHits && clfHits > 0) {
        format = "web_access";
        events = lines.map((raw, i) => {
          const m = raw.match(CLF_RE);
          if (!m) return null;
          const status = Number(m[6]);
          const path = m[5];
          const isAuthFail = (status === 401 || status === 403) && /login|signin|auth|admin/i.test(path);
          return {
            event_id: i + 1,
            timestamp: parseTs(m[3]),
            source_ip: m[1],
            username: m[2] === "-" ? "" : m[2],
            service: "http",
            action: isAuthFail ? "login_failed" : status >= 400 ? "http_error" : "http_request",
            outcome: status >= 400 ? "failure" : "success",
            method: m[4],
            endpoint: path,
            status_code: status,
            user_agent: m[9] || "",
            message: `${m[4]} ${path} -> ${status}`,
            raw_line: raw,
          };
        }).filter(Boolean);
      } else if (sysHits > 0) {
        format = "auth_syslog";
        events = lines.map((raw, i) => {
          const m = raw.match(SYSLOG_RE);
          if (!m) return null;
          const msg = m[5];
          let ip = "unknown", user = "", action = "system_event", outcome = "info", endpoint = "";
          const fm = msg.match(FAILED_PW_RE);
          const im = msg.match(INVALID_USER_RE);
          const am = msg.match(ACCEPTED_RE);
          const sm = msg.match(SUDO_RE);
          if (fm) {
            user = fm[2]; ip = fm[3]; outcome = "failure";
            action = fm[1] ? "login_failed_invalid_user" : "login_failed";
          } else if (im) {
            user = im[1]; ip = im[2]; outcome = "failure"; action = "invalid_user";
          } else if (am) {
            user = am[1]; ip = am[2]; outcome = "success"; action = "login_success";
          } else if (sm) {
            user = sm[1]; ip = "local"; outcome = "success"; action = "sudo_command"; endpoint = sm[3].trim();
          } else {
            const gi = msg.match(IP_RE);
            if (gi) ip = gi[0];
            if (/failed|authentication failure|denied/i.test(msg)) { outcome = "failure"; action = "auth_failure"; }
          }
          return {
            event_id: i + 1,
            timestamp: parseTs(m[1]),
            source_ip: ip,
            username: user,
            service: m[3].toLowerCase(),
            action,
            outcome,
            method: "",
            endpoint,
            status_code: null,
            user_agent: "",
            message: msg,
            raw_line: raw,
          };
        }).filter(Boolean);
      } else {
        format = "generic";
        events = lines.map((raw, i) => {
          const ipm = raw.match(IP_RE);
          const low = raw.toLowerCase();
          return {
            event_id: i + 1,
            timestamp: null,
            source_ip: ipm ? ipm[0] : "unknown",
            username: "",
            service: "generic",
            action: /failed password|invalid user|auth fail/.test(low) ? "login_failed" : "log_event",
            outcome: /fail|error|denied|invalid/.test(low) ? "failure" : "info",
            method: "",
            endpoint: "",
            status_code: null,
            user_agent: "",
            message: raw,
            raw_line: raw,
          };
        });
      }
    }

    const hasTs = events.some((e) => e.timestamp instanceof Date && !Number.isNaN(e.timestamp.getTime()));
    const base = Date.now() - events.length * 15000;
    let lastValid = hasTs ? events.find((e) => e.timestamp).timestamp : new Date(base);
    events.forEach((e, idx) => {
      if (e.timestamp instanceof Date && !Number.isNaN(e.timestamp.getTime())) lastValid = e.timestamp;
      else e.timestamp = hasTs ? new Date(lastValid.getTime()) : new Date(base + idx * 15000);
    });
    events.sort((a, b) => a.timestamp - b.timestamp || a.event_id - b.event_id);
    events.forEach((e, i) => (e.event_id = i + 1));

    const meta = {
      format,
      raw_lines: lines.length,
      parsed_events: events.length,
      time_start: events.length ? events[0].timestamp.toISOString() : null,
      time_end: events.length ? events[events.length - 1].timestamp.toISOString() : null,
      has_timestamps: hasTs,
    };
    return { events, meta };
  }

  function brief(e) {
    return {
      event_id: e.event_id,
      timestamp: e.timestamp.toISOString(),
      source_ip: e.source_ip,
      username: e.username,
      service: e.service,
      action: e.action,
      outcome: e.outcome,
      method: e.method,
      endpoint: e.endpoint,
      status_code: e.status_code,
      message: String(e.message || "").slice(0, 220),
      raw_line: String(e.raw_line || "").slice(0, 320),
    };
  }

  function analyze(text, filename, samples) {
    const { events, meta } = parseLogs(text, filename);
    const alerts = [];
    const timeline = [];
    const flags = {};
    const patHits = {};

    const flag = (id, severity, category, phase, label, ip) => {
      if (!flags[id] || SEV_ORDER[severity] > SEV_ORDER[flags[id].severity]) {
        flags[id] = { severity, category, phase, label, ip };
      }
    };

    const addAlert = (obj) => {
      const id = `ALT-${String(alerts.length + 1).padStart(3, "0")}`;
      alerts.push({
        id,
        status: "open",
        notes: "",
        extra: {},
        ...obj,
        evidence: (obj.rows || []).slice(0, 10).map(brief),
        event_count: (obj.rows || []).length,
        first_seen: obj.rows.length ? obj.rows[0].timestamp.toISOString() : "",
        last_seen: obj.rows.length ? obj.rows[obj.rows.length - 1].timestamp.toISOString() : "",
      });
      return id;
    };

    // Group by IP
    const byIp = {};
    events.forEach((e) => {
      if (e.source_ip === "unknown") return;
      (byIp[e.source_ip] = byIp[e.source_ip] || []).push(e);
    });

    // Brute force & compromise
    Object.keys(byIp).forEach((ip) => {
      const rows = byIp[ip];
      const fails = rows.filter((e) => FAILED_ACTIONS.has(e.action));
      if (fails.length >= 5) {
        const users = Array.from(new Set(fails.map((e) => e.username).filter(Boolean)));
        const spray = users.length >= 4;
        const sev = fails.length >= 8 || spray ? "high" : "medium";
        const title = spray
          ? `Password spraying from ${ip} (${users.length} accounts)`
          : `Repeated failed logins from ${ip}`;
        const aid = addAlert({
          title,
          severity: sev,
          category: "Brute Force",
          phase: "Credential Access",
          source_engine: "Browser JS Engine",
          description: `${ip} triggered ${fails.length} failed login attempts across ${users.length || 1} account(s).`,
          affected_ips: [ip],
          affected_users: users,
          rows: fails,
          advice: "Rate-limit or block this IP, enforce key-only SSH/MFA, and check lockout policies.",
          confidence: 88,
        });
        fails.forEach((e) => flag(e.event_id, sev, "Brute Force", "Credential Access", title, ip));
        [fails[0], fails[Math.floor(fails.length / 2)], fails[fails.length - 1]].forEach((e) =>
          timeline.push({ ...brief(e), severity: sev, category: "Brute Force", phase: "Credential Access", title, detail: `Failed login for '${e.username || "unknown"}'`, alert_id: aid })
        );

        const afterOk = rows.filter((e) => SUCCESS_ACTIONS.has(e.action) && e.timestamp >= fails[0].timestamp);
        if (afterOk.length) {
          const aid2 = addAlert({
            title: `Possible compromise: login succeeded after failures (${ip})`,
            severity: "critical",
            category: "Brute Force",
            phase: "Initial Access",
            source_engine: "Browser JS Engine",
            description: `After failed login attempts from ${ip}, a login succeeded for ${afterOk[0].username || "an account"}.`,
            affected_ips: [ip],
            affected_users: afterOk.map((e) => e.username).filter(Boolean),
            rows: [...fails.slice(-3), ...afterOk],
            advice: "Revoke active sessions, reset affected credentials, and inspect post-login commands.",
            confidence: 95,
          });
          afterOk.forEach((e) => {
            flag(e.event_id, "critical", "Brute Force", "Initial Access", "Login after brute force", ip);
            timeline.push({ ...brief(e), severity: "critical", category: "Brute Force", phase: "Initial Access", title: `Successful login after brute force (${e.username || "unknown"})`, detail: `Authenticated from ${ip} after failed attempts.`, alert_id: aid2 });
          });
        }
      }
    });

    // Suspicious patterns
    PATTERNS.forEach((pat) => {
      const hitsByIp = {};
      events.forEach((e) => {
        if (e.action === "sudo_command" && pat.key !== "command_injection") return;
        const blob = safeDecode(`${e.endpoint} ${e.message}`);
        if (pat.re.test(blob)) {
          (hitsByIp[e.source_ip] = hitsByIp[e.source_ip] || []).push(e);
          patHits[e.source_ip] = (patHits[e.source_ip] || 0) + 1;
        }
      });
      Object.keys(hitsByIp).forEach((ip) => {
        const rows = hitsByIp[ip];
        const aid = addAlert({
          title: `${pat.title} from ${ip}`,
          severity: pat.severity,
          category: "Access Pattern",
          phase: pat.phase,
          source_engine: "Browser JS Engine",
          description: `Matched ${rows.length} event(s) for ${pat.title.toLowerCase()} from ${ip}.`,
          affected_ips: [ip],
          affected_users: [],
          rows,
          advice: pat.advice,
          confidence: 86,
        });
        rows.forEach((e) => flag(e.event_id, pat.severity, "Access Pattern", pat.phase, pat.title, ip));
        rows.slice(0, 3).forEach((e) =>
          timeline.push({ ...brief(e), severity: pat.severity, category: "Access Pattern", phase: pat.phase, title: pat.title, detail: e.endpoint || e.message.slice(0, 120), alert_id: aid })
        );
      });
    });

    // Scanner UAs & sensitive sudo
    const sudoSens = events.filter((e) => e.action === "sudo_command" && SENSITIVE_SUDO_RE.test(e.endpoint));
    if (sudoSens.length) {
      const aid = addAlert({
        title: "Sensitive privilege escalation / sudo commands",
        severity: "high",
        category: "Access Pattern",
        phase: "Privilege Escalation",
        source_engine: "Browser JS Engine",
        description: `Detected ${sudoSens.length} sensitive sudo command(s).`,
        affected_ips: Array.from(new Set(sudoSens.map((e) => e.source_ip))),
        affected_users: Array.from(new Set(sudoSens.map((e) => e.username).filter(Boolean))),
        rows: sudoSens,
        advice: "Verify each command maps to an approved change ticket.",
        confidence: 85,
      });
      sudoSens.forEach((e) => {
        flag(e.event_id, "high", "Access Pattern", "Privilege Escalation", "Sensitive sudo command", e.source_ip);
        timeline.push({ ...brief(e), severity: "high", category: "Access Pattern", phase: "Privilege Escalation", title: `Sensitive sudo by ${e.username || "user"}`, detail: e.endpoint, alert_id: aid });
      });
    }

    const uaByIp = {};
    events.filter((e) => SCANNER_UA_RE.test(e.user_agent || "")).forEach((e) => {
      (uaByIp[e.source_ip] = uaByIp[e.source_ip] || []).push(e);
    });
    Object.keys(uaByIp).forEach((ip) => {
      const rows = uaByIp[ip];
      const aid = addAlert({
        title: `Automated scanner detected (${ip})`,
        severity: rows.length >= 5 ? "high" : "medium",
        category: "Access Pattern",
        phase: "Reconnaissance",
        source_engine: "Browser JS Engine",
        description: `${ip} sent ${rows.length} requests using scanner user-agent ${rows[0].user_agent}.`,
        affected_ips: [ip],
        affected_users: [],
        rows,
        advice: "Rate-limit or block unauthorized scanning sources.",
        confidence: 90,
      });
      rows.forEach((e) => flag(e.event_id, rows.length >= 5 ? "high" : "medium", "Access Pattern", "Reconnaissance", "Scanner user-agent", ip));
      timeline.push({ ...brief(rows[0]), severity: rows.length >= 5 ? "high" : "medium", category: "Access Pattern", phase: "Reconnaissance", title: `Scanner activity started (${ip})`, detail: rows[0].user_agent, alert_id: aid });
    });

    // Simple heuristic IP risk scoring in browser (full IsolationForest runs in Flask backend)
    const profiles = Object.keys(byIp).map((ip) => {
      const rows = byIp[ip];
      const fails = rows.filter((e) => FAILED_ACTIONS.has(e.action)).length;
      const failAll = rows.filter((e) => e.outcome === "failure").length;
      const ok = rows.filter((e) => SUCCESS_ACTIONS.has(e.action)).length;
      const hits = patHits[ip] || 0;
      const score = Math.min(100, Math.round((fails * 4 + hits * 14 + (failAll / rows.length) * 28 + Math.min(20, rows.length)) * 10) / 10);
      const risk = score >= 80 ? "critical" : score >= 60 ? "high" : score >= 35 ? "medium" : "low";
      const reasons = [];
      if (fails >= 5) reasons.push(`${fails} failed login attempts`);
      if (hits >= 1) reasons.push(`${hits} suspicious payload/path matches`);
      if (rows.length >= 10) reasons.push(`high volume (${rows.length} events)`);
      if (!reasons.length) reasons.push("Within baseline traffic behavior");
      return {
        ip,
        ip_type: classifyIp(ip),
        total_events: rows.length,
        failed_logins: fails,
        success_logins: ok,
        failures_total: failAll,
        failure_ratio: Math.round((failAll / rows.length) * 1000) / 1000,
        unique_users: new Set(rows.map((e) => e.username).filter(Boolean)).size,
        unique_endpoints: new Set(rows.map((e) => e.endpoint).filter(Boolean)).size,
        events_per_minute: rows.length,
        burst_peak_1m: rows.length,
        off_hours_ratio: 0,
        pattern_hits: hits,
        anomaly_score: score,
        ml_is_anomaly: score >= 60,
        risk_level: risk,
        reasons,
        users: Array.from(new Set(rows.map((e) => e.username).filter(Boolean))).slice(0, 6),
      };
    }).sort((a, b) => b.anomaly_score - a.anomaly_score);

    alerts.sort((a, b) => SEV_ORDER[b.severity] - SEV_ORDER[a.severity] || b.event_count - a.event_count);
    const idMap = {};
    alerts.forEach((a, i) => {
      const nid = `ALT-${String(i + 1).padStart(3, "0")}`;
      idMap[a.id] = nid;
      a.id = nid;
    });
    timeline.forEach((t) => { if (idMap[t.alert_id]) t.alert_id = idMap[t.alert_id]; });
    timeline.sort((a, b) => a.timestamp.localeCompare(b.timestamp));

    const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    const catCounts = {};
    alerts.forEach((a) => {
      sevCounts[a.severity] = (sevCounts[a.severity] || 0) + 1;
      catCounts[a.category] = (catCounts[a.category] || 0) + 1;
    });

    // Time-series buckets
    const spanMs = events.length ? Math.max(60000, events[events.length - 1].timestamp - events[0].timestamp) : 60000;
    const bucketMs = spanMs <= 1800000 ? 60000 : spanMs <= 7200000 ? 300000 : 1800000;
    const buckets = {};
    events.forEach((e) => {
      const k = Math.floor(e.timestamp.getTime() / bucketMs) * bucketMs;
      if (!buckets[k]) buckets[k] = { normal: 0, failed: 0, suspicious: 0 };
      if (flags[e.event_id]) buckets[k].suspicious++;
      else if (e.outcome === "failure") buckets[k].failed++;
      else buckets[k].normal++;
    });
    const bKeys = Object.keys(buckets).map(Number).sort((a, b) => a - b);

    const overallRisk = sevCounts.critical > 0 ? "Critical" : sevCounts.high > 0 ? "High" : alerts.length > 0 ? "Moderate" : "Low";
    const summary = {
      engine: "Browser JS Demo Engine",
      overall_risk: overallRisk,
      risk_headline: overallRisk === "Low"
        ? "No high-confidence threats detected in the uploaded log."
        : "Suspicious activity detected — run the local Flask backend for full Scikit-learn Isolation Forest scoring.",
      executive_summary: `Analyzed ${events.length} events from ${filename} in your browser (static demo mode) across ${profiles.length} source IPs. Detected ${alerts.length} alert(s) (${sevCounts.critical} critical, ${sevCounts.high} high, ${sevCounts.medium} medium).`,
      key_findings: alerts.length
        ? alerts.slice(0, 5).map((a) => `[${a.severity.toUpperCase()}] ${a.title}: ${a.description}`)
        : ["No threshold rules matched."],
      recommended_actions: alerts.length
        ? [
            "Inspect affected source IPs and verify whether activity is authorized.",
            "Rate-limit or block offending IPs and enforce MFA / key-only authentication.",
            "For full Pandas + Scikit-learn Isolation Forest scoring, run app.py locally.",
          ]
        : ["Continue routine monitoring."],
    };

    return {
      dataset_name: filename,
      meta,
      summary,
      samples,
      alerts,
      ip_profiles: profiles,
      timeline_events: timeline,
      events: events.slice(0, 500).map((e) => ({ ...brief(e), flag: flags[e.event_id] || null })),
      stats: {
        total_events: events.length,
        total_alerts: alerts.length,
        critical_alerts: sevCounts.critical,
        high_alerts: sevCounts.high,
        medium_alerts: sevCounts.medium,
        low_alerts: sevCounts.low,
        suspicious_ips: profiles.filter((p) => p.ml_is_anomaly).length,
        unique_ips: profiles.length,
        failed_logins: events.filter((e) => FAILED_ACTIONS.has(e.action)).length,
        success_logins: events.filter((e) => SUCCESS_ACTIONS.has(e.action)).length,
        peak_anomaly_score: profiles.length ? profiles[0].anomaly_score : 0,
        attack_duration_minutes: Math.round((spanMs / 60000) * 10) / 10,
        model_mode: "browser_static",
        time_series: {
          bucket_freq: bucketMs === 60000 ? "1min" : bucketMs === 300000 ? "5min" : "30min",
          labels: bKeys.map((k) => new Date(k).toTimeString().slice(0, 5)),
          normal: bKeys.map((k) => buckets[k].normal),
          failed: bKeys.map((k) => buckets[k].failed),
          suspicious: bKeys.map((k) => buckets[k].suspicious),
        },
        category_breakdown: catCounts,
        severity_breakdown: sevCounts,
        top_ips: profiles.slice(0, 7).map((p) => ({
          ip: p.ip,
          total_events: p.total_events,
          failed_logins: p.failed_logins,
          anomaly_score: p.anomaly_score,
          risk_level: p.risk_level,
        })),
      },
    };
  }

  window.LogwatchStaticAnalyzer = { analyze };
})();
