(() => {
  "use strict";

  const PALETTE = {
    critical: "#9f2222",
    high: "#a84716",
    medium: "#b58214",
    low: "#2d6e5a",
    normal: "#c8cdd3",
    failed: "#d89c6a",
    suspicious: "#9f2222",
    accent: "#2c527a",
    grid: "#ece8df",
    text: "#5d6570",
  };

  const PHASE_LANES = [
    "Reconnaissance",
    "Anomaly",
    "Credential Access",
    "Exploitation",
    "Initial Access",
    "Privilege Escalation",
  ];

  const state = {
    data: null,
    activeTab: "overview",
    ipFilter: null,
    charts: {
      volume: null,
      severity: null,
      category: null,
      topIps: null,
      timeline: null,
    },
    tl: {
      severity: "all",
      category: "all",
      ip: "all",
      filtered: [],
      selectedIndex: -1,
      playing: false,
      timer: null,
    },
    activeAlertId: null,
    uploadMode: "file",
    selectedFile: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtTime(iso, withDate = false) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    if (withDate) {
      return d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      });
    }
    return d.toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 3000);
  }

  function setLoading(flag) {
    $("loadingBanner").classList.toggle("hidden", !flag);
  }

  function severityPill(sev) {
    const s = String(sev || "low").toLowerCase();
    return `<span class="pill pill-${esc(s)}">${esc(s)}</span>`;
  }

  function statusTag(status) {
    const s = String(status || "open").toLowerCase();
    const label = s.replace(/_/g, " ");
    return `<span class="status-tag status-${esc(s)}">${esc(label)}</span>`;
  }

  function phaseIndex(phase) {
    const idx = PHASE_LANES.indexOf(phase);
    return idx >= 0 ? idx : 1;
  }

  function destroyChart(key) {
    if (state.charts[key]) {
      state.charts[key].destroy();
      state.charts[key] = null;
    }
  }

  /* ---------------- Data Loading ---------------- */
  async function loadInitial() {
    setLoading(true);
    try {
      const resp = await fetch("./data/auth_incident.log.json");
      if (!resp.ok) throw new Error("Failed to load initial analysis.");
      const data = await resp.json();
      applyAnalysis(data);
    } catch (err) {
      showToast(err.message || "Error loading analysis.");
    } finally {
      setLoading(false);
    }
  }

  async function loadSample(sampleId) {
    if (!sampleId) return;
    stopPlayback();
    setLoading(true);
    try {
      const resp = await fetch(`./data/${encodeURIComponent(sampleId)}.json`);
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Failed to load sample.");
      state.ipFilter = null;
      applyAnalysis(data);
      showToast(`Loaded sample: ${data.dataset_name}`);
    } catch (err) {
      showToast(err.message);
    } finally {
      setLoading(false);
      $("sampleSelect").value = "";
    }
  }

  function applyAnalysis(data) {
    state.data = data;
    populateSampleSelect(data.samples || []);
    renderContextBar();
    renderKpis();
    renderSummary();
    renderOverviewCharts();
    renderOverviewAlerts();
    populateTimelineIpSelect();
    updateTimelineView();
    renderAlertsTable();
    renderIpsTable();
    renderLogsTable();

    $("alertsCount").textContent = String(data.stats.total_alerts);
    $("timelineCount").textContent = String((data.timeline_events || []).length);
  }

  function populateSampleSelect(samples) {
    const sel = $("sampleSelect");
    const existing = sel.options.length;
    if (existing > 1) return;
    samples.forEach((s) => {
      const opt = document.createElement("option");
      opt.value = s.id;
      opt.textContent = s.label;
      sel.appendChild(opt);
    });
  }

  function renderContextBar() {
    const { dataset_name, meta, stats } = state.data;
    $("metaDataset").textContent = dataset_name || "—";
    $("metaFormat").textContent = (meta.format || "unknown").replace(/_/g, " ");
    $("metaWindow").textContent = meta.time_start
      ? `${fmtTime(meta.time_start, true)} – ${fmtTime(meta.time_end)}`
      : "—";
    $("metaModel").textContent =
      stats.model_mode === "isolation_forest"
        ? "Isolation Forest (scikit-learn)"
        : stats.model_mode === "heuristic_fallback"
          ? "Heuristic (< 4 IPs)"
          : stats.model_mode === "browser_static"
            ? "Browser JS Heuristic (static demo)"
            : "Insufficient data";

    const chip = $("activeFilterChip");
    if (state.ipFilter) {
      $("activeFilterIp").textContent = state.ipFilter;
      chip.classList.remove("hidden");
    } else {
      chip.classList.add("hidden");
    }
  }

  /* ---------------- Overview ---------------- */
  function renderKpis() {
    const s = state.data.stats;
    $("kpiTotalEvents").textContent = s.total_events.toLocaleString();
    $("kpiDuration").textContent = `${s.attack_duration_minutes} min window`;
    $("kpiTotalAlerts").textContent = s.total_alerts;
    $("kpiAlertBreakdown").textContent = `${s.critical_alerts} critical · ${s.high_alerts} high · ${s.medium_alerts} med`;
    $("kpiFailedLogins").textContent = s.failed_logins;
    $("kpiSuccessLogins").textContent = `${s.success_logins} successful logins`;
    $("kpiSuspiciousIps").textContent = s.suspicious_ips;
    $("kpiUniqueIps").textContent = `of ${s.unique_ips} unique source IPs`;
    $("kpiPeakScore").textContent = Number(s.peak_anomaly_score || 0).toFixed(1);
  }

  function renderSummary() {
    const sum = state.data.summary;
    const card = $("summaryCard");
    const risk = String(sum.overall_risk || "Low").toLowerCase();
    card.className = `panel summary-panel risk-${risk}`;

    const pill = $("summaryRiskPill");
    pill.textContent = `${sum.overall_risk} risk`;
    pill.className = `pill pill-${risk === "moderate" ? "medium" : risk}`;

    $("summaryEngine").textContent = sum.engine || "Local Analysis Engine";
    $("summaryHeadline").textContent = sum.risk_headline || "";
    $("summaryProse").textContent = sum.executive_summary || "";

    $("summaryActions").innerHTML = (sum.recommended_actions || [])
      .map((a) => `<li>${esc(a)}</li>`)
      .join("");
    $("summaryFindings").innerHTML = (sum.key_findings || [])
      .map((f) => `<li>${esc(f)}</li>`)
      .join("");
  }

  function renderOverviewCharts() {
    const s = state.data.stats;
    const baseGrid = { color: PALETTE.grid, drawBorder: false };
    const tickStyle = { color: PALETTE.text, font: { size: 11 } };

    // 1. Volume Over Time (stacked bar)
    destroyChart("volume");
    $("bucketNote").textContent = s.time_series.bucket_freq ? `bucket: ${s.time_series.bucket_freq}` : "";
    state.charts.volume = new Chart($("volumeChart"), {
      type: "bar",
      data: {
        labels: s.time_series.labels,
        datasets: [
          {
            label: "Normal",
            data: s.time_series.normal,
            backgroundColor: PALETTE.normal,
            borderRadius: 2,
          },
          {
            label: "Failed / Error",
            data: s.time_series.failed,
            backgroundColor: PALETTE.failed,
            borderRadius: 2,
          },
          {
            label: "Flagged Suspicious",
            data: s.time_series.suspicious,
            backgroundColor: PALETTE.suspicious,
            borderRadius: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 11, color: "#3d444d", font: { size: 11.5 } } },
          tooltip: { mode: "index", intersect: false },
        },
        scales: {
          x: { stacked: true, grid: { display: false }, ticks: { ...tickStyle, maxRotation: 0, autoSkip: true } },
          y: { stacked: true, beginAtZero: true, grid: baseGrid, ticks: { ...tickStyle, precision: 0 } },
        },
      },
    });

    // 2. Severity Doughnut
    destroyChart("severity");
    const sb = s.severity_breakdown;
    state.charts.severity = new Chart($("severityChart"), {
      type: "doughnut",
      data: {
        labels: ["Critical", "High", "Medium", "Low"],
        datasets: [
          {
            data: [sb.critical || 0, sb.high || 0, sb.medium || 0, sb.low || 0],
            backgroundColor: [PALETTE.critical, PALETTE.high, PALETTE.medium, PALETTE.low],
            borderWidth: 2,
            borderColor: "#ffffff",
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "62%",
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 11, color: "#3d444d", font: { size: 11.5 } } },
        },
      },
    });

    // 3. Category Horizontal Bar
    destroyChart("category");
    const catEntries = Object.entries(s.category_breakdown || {}).sort((a, b) => b[1] - a[1]);
    state.charts.category = new Chart($("categoryChart"), {
      type: "bar",
      data: {
        labels: catEntries.map(([k]) => k),
        datasets: [
          {
            label: "Alerts",
            data: catEntries.map(([, v]) => v),
            backgroundColor: PALETTE.accent,
            borderRadius: 3,
            barThickness: 20,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, grid: baseGrid, ticks: { ...tickStyle, precision: 0 } },
          y: { grid: { display: false }, ticks: { color: "#2b313a", font: { size: 12 } } },
        },
      },
    });

    // 4. Top Source IPs by Risk Score
    destroyChart("topIps");
    const topIps = s.top_ips || [];
    state.charts.topIps = new Chart($("topIpsChart"), {
      type: "bar",
      data: {
        labels: topIps.map((p) => p.ip),
        datasets: [
          {
            label: "Anomaly Score (0–100)",
            data: topIps.map((p) => p.anomaly_score),
            backgroundColor: topIps.map((p) => PALETTE[p.risk_level] || PALETTE.low),
            borderRadius: 3,
            barThickness: 18,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { min: 0, max: 100, grid: baseGrid, ticks: tickStyle },
          y: { grid: { display: false }, ticks: { color: "#2b313a", font: { family: "monospace", size: 11.5 } } },
        },
      },
    });
  }

  function renderOverviewAlerts() {
    const alerts = (state.data.alerts || []).slice(0, 6);
    const body = $("overviewAlertsBody");
    if (!alerts.length) {
      body.innerHTML = `<tr><td colspan="6" class="empty-state">No security alerts triggered for this dataset.</td></tr>`;
      return;
    }
    body.innerHTML = alerts
      .map(
        (a) => `
      <tr class="clickable" data-alert-id="${esc(a.id)}">
        <td class="mono muted">${esc(a.id)}</td>
        <td>${severityPill(a.severity)}</td>
        <td><strong>${esc(a.title)}</strong><div class="small muted">${esc(a.category)} · ${esc(a.source_engine)}</div></td>
        <td class="mono small">${esc((a.affected_ips || []).slice(0, 2).join(", ") || "—")}</td>
        <td class="mono">${a.event_count}</td>
        <td>${statusTag(a.status)}</td>
      </tr>`
      )
      .join("");
  }

  /* ---------------- Interactive Attack Timeline ---------------- */
  function populateTimelineIpSelect() {
    const sel = $("tlIpFilter");
    const ips = Array.from(
      new Set((state.data.timeline_events || []).map((e) => e.source_ip).filter(Boolean))
    ).sort();
    sel.innerHTML = `<option value="all">All source IPs</option>` +
      ips.map((ip) => `<option value="${esc(ip)}">${esc(ip)}</option>`).join("");
    state.tl.ip = state.ipFilter && ips.includes(state.ipFilter) ? state.ipFilter : "all";
    sel.value = state.tl.ip;
  }

  function updateTimelineView() {
    const allEvents = state.data.timeline_events || [];
    const filtered = allEvents.filter((ev) => {
      if (state.tl.severity !== "all" && ev.severity !== state.tl.severity) return false;
      if (state.tl.category !== "all" && ev.category !== state.tl.category) return false;
      if (state.tl.ip !== "all" && ev.source_ip !== state.tl.ip) return false;
      return true;
    });

    state.tl.filtered = filtered;
    if (filtered.length === 0) {
      state.tl.selectedIndex = -1;
      stopPlayback();
    } else if (state.tl.selectedIndex < 0 || state.tl.selectedIndex >= filtered.length) {
      state.tl.selectedIndex = 0;
    }

    $("tlEmpty").classList.toggle("hidden", filtered.length > 0);
    $("tlSpotlight").classList.toggle("hidden", filtered.length === 0);
    $("tlCounter").textContent = filtered.length ? `${state.tl.selectedIndex + 1} / ${filtered.length}` : "0 / 0";

    renderTimelineChart();
    renderTimelineRail();
    renderSpotlight();
  }

  function renderTimelineChart() {
    destroyChart("timeline");
    const events = state.tl.filtered;
    if (!events.length) return;

    const bySev = { critical: [], high: [], medium: [], low: [] };
    events.forEach((ev, idx) => {
      const point = {
        x: idx + 1,
        y: phaseIndex(ev.phase),
        evIndex: idx,
        ts: ev.timestamp,
        title: ev.title,
        ip: ev.source_ip,
        phase: ev.phase,
        sev: ev.severity,
      };
      (bySev[ev.severity] || bySev.low).push(point);
    });

    const selected = state.tl.selectedIndex;
    const makeDataset = (sev, label, color, radius) => ({
      label,
      data: bySev[sev],
      backgroundColor: color,
      borderColor: (ctx) => (ctx.raw && ctx.raw.evIndex === selected ? "#1f242b" : "#ffffff"),
      borderWidth: (ctx) => (ctx.raw && ctx.raw.evIndex === selected ? 3 : 1.5),
      pointRadius: (ctx) => (ctx.raw && ctx.raw.evIndex === selected ? radius + 3 : radius),
      pointHoverRadius: radius + 4,
    });

    state.charts.timeline = new Chart($("timelineChart"), {
      type: "scatter",
      data: {
        datasets: [
          makeDataset("critical", "Critical", PALETTE.critical, 8),
          makeDataset("high", "High", PALETTE.high, 7),
          makeDataset("medium", "Medium", PALETTE.medium, 6),
          makeDataset("low", "Low", PALETTE.low, 5),
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        onClick: (_evt, elements) => {
          if (elements && elements.length) {
            const el = elements[0];
            const ds = state.charts.timeline.data.datasets[el.datasetIndex];
            const pt = ds.data[el.index];
            if (pt && typeof pt.evIndex === "number") {
              selectTimelineIndex(pt.evIndex);
            }
          }
        },
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 11, color: "#3d444d", font: { size: 11.5 } } },
          tooltip: {
            callbacks: {
              title: (items) => {
                const raw = items[0]?.raw;
                return raw ? `${fmtTime(raw.ts, true)} · ${raw.phase}` : "";
              },
              label: (item) => {
                const raw = item.raw;
                return [`${raw.title}`, `IP: ${raw.ip} (${raw.sev.toUpperCase()})`];
              },
            },
          },
        },
        scales: {
          x: {
            min: 0.5,
            max: events.length + 0.5,
            grid: { color: "#f1eee6" },
            ticks: {
              stepSize: Math.max(1, Math.ceil(events.length / 8)),
              color: PALETTE.text,
              font: { family: "monospace", size: 11 },
              callback: (val) => {
                const idx = Math.round(Number(val)) - 1;
                if (idx >= 0 && idx < events.length) return fmtTime(events[idx].timestamp);
                return "";
              },
            },
          },
          y: {
            min: -0.5,
            max: PHASE_LANES.length - 0.5,
            grid: { color: "#e8e4da" },
            ticks: {
              stepSize: 1,
              color: "#384049",
              font: { size: 11.5 },
              callback: (val) => PHASE_LANES[val] || "",
            },
          },
        },
      },
    });
  }

  function renderTimelineRail() {
    const rail = $("timelineRail");
    const events = state.tl.filtered;
    if (!events.length) {
      rail.innerHTML = `<li class="empty-state">No events match the active filters.</li>`;
      return;
    }
    rail.innerHTML = events
      .map(
        (ev, idx) => `
      <li class="rail-item ${idx === state.tl.selectedIndex ? "selected" : ""}" data-tl-idx="${idx}">
        <span class="rail-dot ${esc(ev.severity)}"></span>
        <div class="rail-head">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="rail-title">${esc(ev.title)}</span>
            ${severityPill(ev.severity)}
            <span class="phase-tag">${esc(ev.phase)}</span>
          </div>
          <span class="mono small muted">${esc(fmtTime(ev.timestamp, true))}</span>
        </div>
        <div class="rail-detail">
          <span class="mono">${esc(ev.source_ip)}</span> · ${esc(ev.detail || ev.message)}
        </div>
      </li>`
      )
      .join("");
  }

  function renderSpotlight() {
    const idx = state.tl.selectedIndex;
    const ev = state.tl.filtered[idx];
    if (!ev) return;

    const pill = $("spSeverity");
    pill.textContent = ev.severity;
    pill.className = `pill pill-${ev.severity}`;
    $("spPhase").textContent = ev.phase;
    $("spTime").textContent = fmtTime(ev.timestamp, true);
    $("spTitle").textContent = ev.title;
    $("spDetail").textContent = `Source IP ${ev.source_ip}${ev.username ? ` · User ${ev.username}` : ""} — ${ev.detail || ev.message}`;
    $("spRaw").textContent = ev.raw_line || ev.message;
    $("spFilterIpBtn").dataset.ip = ev.source_ip;
    $("spOpenAlertBtn").dataset.alertId = ev.alert_id || "";
    $("spOpenAlertBtn").classList.toggle("hidden", !ev.alert_id);
  }

  function selectTimelineIndex(idx) {
    if (idx < 0 || idx >= state.tl.filtered.length) return;
    state.tl.selectedIndex = idx;
    $("tlCounter").textContent = `${idx + 1} / ${state.tl.filtered.length}`;
    if (state.charts.timeline) state.charts.timeline.update("none");
    document.querySelectorAll("#timelineRail .rail-item").forEach((el) => {
      el.classList.toggle("selected", Number(el.dataset.tlIdx) === idx);
    });
    renderSpotlight();
  }

  function togglePlayback() {
    if (state.tl.playing) {
      stopPlayback();
      return;
    }
    if (!state.tl.filtered.length) return;
    state.tl.playing = true;
    $("tlPlayBtn").textContent = "Pause";
    if (state.tl.selectedIndex >= state.tl.filtered.length - 1) {
      selectTimelineIndex(0);
    }
    state.tl.timer = setInterval(() => {
      if (state.tl.selectedIndex < state.tl.filtered.length - 1) {
        selectTimelineIndex(state.tl.selectedIndex + 1);
      } else {
        stopPlayback();
      }
    }, 1200);
  }

  function stopPlayback() {
    state.tl.playing = false;
    $("tlPlayBtn").textContent = "Play";
    if (state.tl.timer) {
      clearInterval(state.tl.timer);
      state.tl.timer = null;
    }
  }

  /* ---------------- Alerts Tab ---------------- */
  function renderAlertsTable() {
    const q = $("alertSearch").value.trim().toLowerCase();
    const sev = $("alertSevFilter").value;
    const cat = $("alertCatFilter").value;
    const status = $("alertStatusFilter").value;

    const list = (state.data.alerts || []).filter((a) => {
      if (state.ipFilter && !(a.affected_ips || []).includes(state.ipFilter)) return false;
      if (sev !== "all" && a.severity !== sev) return false;
      if (cat !== "all" && a.category !== cat) return false;
      if (status !== "all" && a.status !== status) return false;
      if (q) {
        const hay = `${a.id} ${a.title} ${a.description} ${(a.affected_ips || []).join(" ")} ${(a.affected_users || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const body = $("alertsBody");
    if (!list.length) {
      body.innerHTML = `<tr><td colspan="8" class="empty-state">No alerts match your filters.</td></tr>`;
      return;
    }
    body.innerHTML = list
      .map(
        (a) => `
      <tr class="clickable" data-alert-id="${esc(a.id)}">
        <td class="mono muted">${esc(a.id)}</td>
        <td>${severityPill(a.severity)}</td>
        <td><strong>${esc(a.title)}</strong><div class="small muted">${esc(a.description.slice(0, 110))}${a.description.length > 110 ? "…" : ""}</div></td>
        <td>${esc(a.category)}</td>
        <td class="mono small">${esc((a.affected_ips || []).join(", ") || "—")}</td>
        <td class="small muted">${esc(a.source_engine)}</td>
        <td class="mono">${a.event_count}</td>
        <td>${statusTag(a.status)}</td>
      </tr>`
      )
      .join("");
  }

  /* ---------------- IP Activity Tab ---------------- */
  function renderIpsTable() {
    const q = $("ipSearch").value.trim().toLowerCase();
    const profiles = (state.data.ip_profiles || []).filter((p) => {
      if (state.ipFilter && p.ip !== state.ipFilter) return false;
      if (!q) return true;
      return `${p.ip} ${p.ip_type} ${(p.users || []).join(" ")} ${(p.reasons || []).join(" ")}`.toLowerCase().includes(q);
    });

    $("ipModelDesc").textContent =
      state.data.stats.model_mode === "isolation_forest"
        ? "Per-IP behavioral features scored by Scikit-learn Isolation Forest (higher score = more unusual)."
        : state.data.stats.model_mode === "browser_static"
          ? "Custom upload analyzed client-side in your browser using heuristic scoring (run app.py locally for full Scikit-learn Isolation Forest)."
          : "Small dataset (< 4 unique IPs): using behavioral heuristic risk scoring instead of Isolation Forest.";

    const body = $("ipsBody");
    if (!profiles.length) {
      body.innerHTML = `<tr><td colspan="10" class="empty-state">No IP profiles found.</td></tr>`;
      return;
    }
    body.innerHTML = profiles
      .map(
        (p) => `
      <tr>
        <td><button class="ip-link" data-pivot-ip="${esc(p.ip)}" type="button">${esc(p.ip)}</button></td>
        <td class="small muted">${esc(p.ip_type)}</td>
        <td>
          <div class="score-bar-wrap">
            <div class="score-bar-track">
              <div class="score-bar-fill ${esc(p.risk_level)}" style="width:${Math.min(100, Math.max(4, p.anomaly_score))}%"></div>
            </div>
            <span class="mono small">${Number(p.anomaly_score).toFixed(0)}</span>
          </div>
        </td>
        <td>${severityPill(p.risk_level)}</td>
        <td class="mono">${p.total_events}</td>
        <td class="mono">${p.failed_logins}</td>
        <td class="mono">${Math.round(p.failure_ratio * 100)}%</td>
        <td class="mono">${p.burst_peak_1m}</td>
        <td class="reason-cell">${esc((p.reasons || []).slice(0, 2).join("; "))}</td>
        <td><button class="btn btn-secondary btn-sm" data-pivot-ip="${esc(p.ip)}" type="button">Filter</button></td>
      </tr>`
      )
      .join("");
  }

  /* ---------------- Log Explorer Tab ---------------- */
  function renderLogsTable() {
    const q = $("logSearch").value.trim().toLowerCase();
    const outcome = $("logOutcomeFilter").value;
    const flaggedOnly = $("logFlaggedOnly").checked;

    const events = (state.data.events || []).filter((ev) => {
      if (state.ipFilter && ev.source_ip !== state.ipFilter) return false;
      if (outcome !== "all" && ev.outcome !== outcome) return false;
      if (flaggedOnly && !ev.flag) return false;
      if (q) {
        const hay = `${ev.source_ip} ${ev.username} ${ev.service} ${ev.action} ${ev.endpoint} ${ev.message}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $("logCountLabel").textContent = `${events.length} event${events.length === 1 ? "" : "s"} shown`;
    const body = $("logsBody");
    if (!events.length) {
      body.innerHTML = `<tr><td colspan="7" class="empty-state">No log entries match your filters.</td></tr>`;
      return;
    }

    body.innerHTML = events
      .map((ev) => {
        const cls = ev.flag ? (ev.flag.severity === "critical" ? "row-critical" : "row-flagged") : "";
        const target = ev.endpoint ? `${ev.method ? ev.method + " " : ""}${ev.endpoint}${ev.status_code ? " [" + ev.status_code + "]" : ""}` : ev.message;
        return `
        <tr class="${cls}">
          <td class="mono small muted" style="white-space:nowrap;">${esc(fmtTime(ev.timestamp, true))}</td>
          <td><button class="ip-link" data-pivot-ip="${esc(ev.source_ip)}" type="button">${esc(ev.source_ip)}</button></td>
          <td class="mono small">${esc(ev.username || "—")}</td>
          <td class="small">${esc(ev.service)}</td>
          <td class="endpoint-cell"><strong>${esc(ev.action)}</strong><div class="mono muted">${esc(target)}</div></td>
          <td><span class="status-tag">${esc(ev.outcome)}</span></td>
          <td>${ev.flag ? `${severityPill(ev.flag.severity)} <div class="small muted">${esc(ev.flag.label)}</div>` : `<span class="muted small">—</span>`}</td>
        </tr>`;
      })
      .join("");
  }

  /* ---------------- Alert Drawer ---------------- */
  function openAlertDrawer(alertId) {
    const alert = (state.data.alerts || []).find((a) => a.id === alertId);
    if (!alert) return;
    state.activeAlertId = alert.id;

    $("drId").textContent = alert.id;
    const sev = $("drSeverity");
    sev.textContent = alert.severity;
    sev.className = `pill pill-${alert.severity}`;
    $("drPhase").textContent = alert.phase || alert.category;
    $("drTitle").textContent = alert.title;
    $("drDesc").textContent = alert.description;
    $("drCategory").textContent = alert.category;
    $("drEngine").textContent = alert.source_engine;
    $("drConfidence").textContent = `${alert.confidence}%`;
    $("drCount").textContent = alert.event_count;
    $("drFirst").textContent = fmtTime(alert.first_seen, true);
    $("drLast").textContent = fmtTime(alert.last_seen, true);
    $("drAdvice").textContent = alert.advice;
    $("drStatusSelect").value = alert.status;
    $("drNotes").value = alert.notes || "";

    $("drIps").innerHTML = (alert.affected_ips || []).length
      ? alert.affected_ips.map((ip) => `<button class="ip-link phase-tag" data-pivot-ip="${esc(ip)}" type="button">${esc(ip)}</button>`).join("")
      : `<span class="muted small">None recorded</span>`;

    $("drEvidence").innerHTML = (alert.evidence || [])
      .map((e) => `<pre class="raw-code">${esc(e.raw_line || e.message)}</pre>`)
      .join("");

    $("drawerBackdrop").classList.remove("hidden");
    $("alertDrawer").classList.remove("hidden");
  }

  function closeDrawer() {
    $("drawerBackdrop").classList.add("hidden");
    $("alertDrawer").classList.add("hidden");
    state.activeAlertId = null;
  }

  function exportMarkdownReport() {
    if (!state.data) return;
    const { dataset_name, meta, summary, stats, alerts } = state.data;
    const lines = [
      `# Incident Report — ${dataset_name}`,
      "",
      `- **Risk Level:** ${summary.overall_risk}`,
      `- **Summary Engine:** ${summary.engine}`,
      `- **Log Format:** ${meta.format}`,
      `- **Events Analyzed:** ${stats.total_events} (${stats.unique_ips} unique IPs)`,
      `- **Alerts:** ${stats.total_alerts} (${stats.critical_alerts} critical, ${stats.high_alerts} high, ${stats.medium_alerts} medium)`,
      "",
      "## Executive Summary",
      "",
      summary.executive_summary,
      "",
      "## Recommended Actions",
      "",
      ...(summary.recommended_actions || []).map((a) => `- ${a}`),
      "",
      "## Security Alerts",
      "",
    ];
    (alerts || []).forEach((a) => {
      lines.push(`### ${a.id} [${a.severity.toUpperCase()}] ${a.title}`);
      lines.push(`- **Category:** ${a.category} | **Status:** ${a.status} | **Source:** ${a.source_engine}`);
      lines.push(`- **Affected IPs:** ${(a.affected_ips || []).join(", ") || "n/a"}`);
      lines.push(`- **Details:** ${a.description}`);
      if (a.notes) lines.push(`- **Analyst Note:** ${a.notes}`);
      lines.push("");
    });
    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${(dataset_name || "soc-report").replace(/\s+/g, "_")}_report.md`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function saveAlertTriage() {
    if (!state.activeAlertId) return;
    const status = $("drStatusSelect").value;
    const notes = $("drNotes").value;
    const idx = state.data.alerts.findIndex((a) => a.id === state.activeAlertId);
    if (idx >= 0) {
      state.data.alerts[idx].status = status;
      state.data.alerts[idx].notes = notes.slice(0, 1000);
      renderOverviewAlerts();
      renderAlertsTable();
      showToast(`Saved triage for ${state.activeAlertId} (session)`);
    }
  }

  /* ---------------- IP Pivot & Tabs ---------------- */
  function setIpFilter(ip, jumpToLogs = false) {
    state.ipFilter = ip || null;
    renderContextBar();
    renderAlertsTable();
    renderIpsTable();
    renderLogsTable();
    if (ip && state.data.timeline_events) {
      const sel = $("tlIpFilter");
      const hasIp = Array.from(sel.options).some((o) => o.value === ip);
      if (hasIp) {
        state.tl.ip = ip;
        sel.value = ip;
        updateTimelineView();
      }
    }
    if (jumpToLogs) switchTab("logs");
    closeDrawer();
    if (ip) showToast(`Filtered view to IP ${ip}`);
  }

  function switchTab(tab) {
    state.activeTab = tab;
    if (tab !== "timeline") stopPlayback();
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tab}`);
    });
    if (tab === "timeline" && state.charts.timeline) {
      state.charts.timeline.resize();
    }
  }

  /* ---------------- Upload Modal ---------------- */
  function openModal() {
    $("uploadError").classList.add("hidden");
    $("modalBackdrop").classList.remove("hidden");
    $("uploadModal").classList.remove("hidden");
  }

  function closeModal() {
    $("modalBackdrop").classList.add("hidden");
    $("uploadModal").classList.add("hidden");
  }

  async function submitUpload() {
    $("uploadError").classList.add("hidden");
    const btn = $("submitUploadBtn");
    btn.disabled = true;
    btn.textContent = "Analyzing...";

    try {
      let rawText = "";
      let fileName = "pasted_logs.log";
      if (state.uploadMode === "file") {
        if (!state.selectedFile) throw new Error("Choose a log file to upload first.");
        fileName = state.selectedFile.name;
        rawText = await state.selectedFile.text();
      } else {
        rawText = $("pasteArea").value.trim();
        fileName = $("pasteName").value.trim() || "pasted_logs.log";
        if (!rawText) throw new Error("Paste at least one log line to analyze.");
      }
      const data = window.LogwatchStaticAnalyzer.analyze(rawText, fileName, state.data ? state.data.samples : []);
      if (!data.meta.parsed_events) throw new Error("No log entries could be parsed from that input.");
      stopPlayback();
      state.ipFilter = null;
      applyAnalysis(data);
      closeModal();
      switchTab("overview");
      showToast(`Analyzed ${data.meta.parsed_events} events from ${data.dataset_name}`);
    } catch (err) {
      $("uploadError").textContent = err.message;
      $("uploadError").classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze logs";
    }
  }

  async function regenerateSummary() {
    const btn = $("regenSummaryBtn");
    btn.disabled = true;
    btn.textContent = "Updating...";
    try {
      renderSummary();
      showToast(`Summary refreshed (${state.data.summary.engine})`);
    } catch (err) {
      showToast("Failed to regenerate summary.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Regenerate summary";
    }
  }

  /* ---------------- Event Bindings ---------------- */
  function bindEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("sampleSelect").addEventListener("change", (e) => loadSample(e.target.value));
    $("exportBtn").addEventListener("click", () => {
      exportMarkdownReport();
    });
    $("viewAllAlertsBtn").addEventListener("click", () => switchTab("alerts"));
    $("regenSummaryBtn").addEventListener("click", regenerateSummary);
    $("clearIpFilterBtn").addEventListener("click", () => setIpFilter(null));

    // Delegate alert row clicks & IP pivot links
    document.body.addEventListener("click", (e) => {
      const pivotBtn = e.target.closest("[data-pivot-ip]");
      if (pivotBtn) {
        e.stopPropagation();
        setIpFilter(pivotBtn.dataset.pivotIp, true);
        return;
      }
      const alertRow = e.target.closest("[data-alert-id]");
      if (alertRow && alertRow.tagName === "TR") {
        openAlertDrawer(alertRow.dataset.alertId);
        return;
      }
      const railItem = e.target.closest("[data-tl-idx]");
      if (railItem) {
        stopPlayback();
        selectTimelineIndex(Number(railItem.dataset.tlIdx));
      }
    });

    // Timeline controls
    $("tlPlayBtn").addEventListener("click", togglePlayback);
    $("tlPrevBtn").addEventListener("click", () => {
      stopPlayback();
      selectTimelineIndex(state.tl.selectedIndex - 1);
    });
    $("tlNextBtn").addEventListener("click", () => {
      stopPlayback();
      selectTimelineIndex(state.tl.selectedIndex + 1);
    });
    $("spFilterIpBtn").addEventListener("click", (e) => {
      const ip = e.currentTarget.dataset.ip;
      if (ip) setIpFilter(ip, true);
    });
    $("spOpenAlertBtn").addEventListener("click", (e) => {
      const aid = e.currentTarget.dataset.alertId;
      if (aid) openAlertDrawer(aid);
    });

    document.querySelectorAll("#tlSeverityFilters .filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        document.querySelectorAll("#tlSeverityFilters .filter-pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.tl.severity = pill.dataset.val;
        state.tl.selectedIndex = 0;
        updateTimelineView();
      });
    });

    document.querySelectorAll("#tlCategoryFilters .filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        document.querySelectorAll("#tlCategoryFilters .filter-pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.tl.category = pill.dataset.val;
        state.tl.selectedIndex = 0;
        updateTimelineView();
      });
    });

    $("tlIpFilter").addEventListener("change", (e) => {
      state.tl.ip = e.target.value;
      state.tl.selectedIndex = 0;
      updateTimelineView();
    });

    // Filters
    ["alertSearch", "alertSevFilter", "alertCatFilter", "alertStatusFilter"].forEach((id) => {
      $(id).addEventListener("input", renderAlertsTable);
      $(id).addEventListener("change", renderAlertsTable);
    });
    $("ipSearch").addEventListener("input", renderIpsTable);
    ["logSearch", "logOutcomeFilter", "logFlaggedOnly"].forEach((id) => {
      $(id).addEventListener("input", renderLogsTable);
      $(id).addEventListener("change", renderLogsTable);
    });

    // Drawer
    $("closeDrawerBtn").addEventListener("click", closeDrawer);
    $("drawerBackdrop").addEventListener("click", closeDrawer);
    $("drSaveBtn").addEventListener("click", saveAlertTriage);

    // Upload modal
    $("openUploadBtn").addEventListener("click", openModal);
    $("closeModalBtn").addEventListener("click", closeModal);
    $("cancelUploadBtn").addEventListener("click", closeModal);
    $("modalBackdrop").addEventListener("click", closeModal);
    $("submitUploadBtn").addEventListener("click", submitUpload);

    document.querySelectorAll(".modal-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.uploadMode = btn.dataset.mtab;
        document.querySelectorAll(".modal-tab").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        $("mtab-file").classList.toggle("hidden", state.uploadMode !== "file");
        $("mtab-paste").classList.toggle("hidden", state.uploadMode !== "paste");
      });
    });

    const dz = $("dropZone");
    const fi = $("fileInput");
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") fi.click();
    });
    fi.addEventListener("change", () => {
      state.selectedFile = fi.files[0] || null;
      $("selectedFileName").textContent = state.selectedFile ? state.selectedFile.name : "";
    });
    ["dragenter", "dragover"].forEach((ev) => {
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
      });
    });
    dz.addEventListener("drop", (e) => {
      const f = e.dataTransfer?.files?.[0];
      if (f) {
        state.selectedFile = f;
        $("selectedFileName").textContent = f.name;
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeDrawer();
        closeModal();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    loadInitial();
  });
})();
