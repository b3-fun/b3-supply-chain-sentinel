/* B3 Supply Chain Sentinel Frontend — Relative-URL safe, zero CDN deps */
(() => {
  "use strict";

  const STAGE_ORDER = [
    "parsed",
    "deps_dev_packages",
    "deps_dev_transitive",
    "deps_dev_advisories",
    "deps_dev_scorecards",
    "sandbox_audit",
    "synthesize",
  ];

  const state = {
    mode: "manifest", // "manifest" | "repo"
    presets: [],
    scans: [],
    activeScan: null,
    activeView: "matrix",
    severityFilter: "all",
    relationFilter: "all",
    searchQuery: "",
    activeEventSource: null,
    pollTimer: null,
    manifestFilename: null,
    routineLoaded: false,
  };

  const $ = (id) => document.getElementById(id);

  const el = {
    runtimePill: $("runtime-pill"),
    runtimeLabel: $("runtime-label"),
    historyCount: $("history-count"),
    historyList: $("history-list"),
    newScanBtn: $("new-scan-btn"),
    openRoutineTabBtn: $("open-routine-tab-btn"),
    composerSection: $("composer-section"),
    themeToggleBtn: $("theme-toggle-btn"),
    themeToggleLabel: $("theme-toggle-label"),
    activeTargetSubtitle: $("active-target-subtitle"),
    modeManifestBtn: $("mode-manifest-btn"),
    modeRepoBtn: $("mode-repo-btn"),
    manifestInputGroup: $("manifest-input-group"),
    repoInputGroup: $("repo-input-group"),
    presetChips: $("preset-chips"),
    scanForm: $("scan-form"),
    manifestTextarea: $("manifest-textarea"),
    manifestFileInput: $("manifest-file-input"),
    clearManifestBtn: $("clear-manifest-btn"),
    repoUrlInput: $("repo-url-input"),
    ecosystemSelect: $("ecosystem-select"),
    deepSandboxCheckbox: $("deep-sandbox-checkbox"),
    runScanBtn: $("run-scan-btn"),
    formError: $("form-error"),
    timelineSection: $("timeline-section"),
    timelineDot: $("timeline-dot"),
    timelineHeading: $("timeline-heading"),
    timelineScanId: $("timeline-scan-id"),
    stageRail: $("stage-rail"),
    liveLog: $("live-log"),
    resultsSection: $("results-section"),
    riskGaugeArc: $("risk-gauge-arc"),
    kpiRiskScore: $("kpi-risk-score"),
    kpiSeverityBadge: $("kpi-severity-badge"),
    kpiTargetMeta: $("kpi-target-meta"),
    sevBar: $("sev-bar"),
    sevCounts: $("sev-counts"),
    kpiScorecard: $("kpi-scorecard"),
    kpiScorecardSub: $("kpi-scorecard-sub"),
    kpiDepsTotal: $("kpi-deps-total"),
    kpiDepsSub: $("kpi-deps-sub"),
    kpiSandboxFindings: $("kpi-sandbox-findings"),
    kpiSandboxSub: $("kpi-sandbox-sub"),
    sbomDiffBanner: $("sbom-diff-banner"),
    downloadSbomLink: $("download-sbom-link"),
    downloadMdLink: $("download-md-link"),
    deleteScanBtn: $("delete-scan-btn"),
    severityFilterPills: $("severity-filter-pills"),
    relationFilter: $("relation-filter"),
    pkgSearchInput: $("pkg-search-input"),
    tableSortStatus: $("table-sort-status"),
    depTable: $("dep-table"),
    depTableBody: $("dep-table-body"),
    matrixEmptyState: $("matrix-empty-state"),
    synthesisErrorBanner: $("synthesis-error-banner"),
    executiveReportBody: $("executive-report-body"),
    upgradeDiffPre: $("upgrade-diff-pre"),
    copyDiffBtn: $("copy-diff-btn"),
    sandboxMetaBadge: $("sandbox-meta-badge"),
    sandboxProvenance: $("sandbox-provenance"),
    sandboxFindingsList: $("sandbox-findings-list"),
    traceCountBadge: $("trace-count-badge"),
    traceList: $("trace-list"),
    routineRunForm: $("routine-run-form"),
    routineSystem: $("routine-system"),
    routinePkg: $("routine-pkg"),
    routineVer: $("routine-ver"),
    routineProj: $("routine-proj"),
    routineRunBtn: $("routine-run-btn"),
    routineRunStatus: $("routine-run-status"),
    routineRunsList: $("routine-runs-list"),
    routineYamlPre: $("routine-yaml-pre"),
    detailDialog: $("detail-dialog"),
    detailDialogEyebrow: $("detail-dialog-eyebrow"),
    detailDialogTitle: $("detail-dialog-title"),
    detailDialogBody: $("detail-dialog-body"),
  };

  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

  // --- API Helpers (strictly relative URLs for /sbx/... proxy safety) ---

  async function apiJson(path, options = {}) {
    const res = await fetch(path, {
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(options.headers || {}),
      },
      ...options,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_err) {
      data = { detail: text };
    }
    if (!res.ok) {
      const detail =
        typeof data.detail === "string"
          ? data.detail
          : data.detail && typeof data.detail.detail === "string"
          ? `${data.detail.code || "error"}: ${data.detail.detail}`
          : `HTTP ${res.status}`;
      throw new Error(detail);
    }
    return data;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function safeHref(url) {
    if (typeof url !== "string") return "";
    const trimmed = url.trim();
    if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
      return trimmed;
    }
    return "";
  }

  function formatShortTime(iso) {
    if (!iso) return "";
    try {
      const d = new Date(iso);
      return d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_err) {
      return iso;
    }
  }

  // --- Theme Management (reflects <meta name="color-scheme"> cleanly) ---

  function applyTheme(theme) {
    const next = theme === "dark" ? "dark" : "light";
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.content = next;
    document.documentElement.dataset.theme = next;
    el.themeToggleLabel.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
  }

  function initTheme() {
    const current = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
    applyTheme(current);
    el.themeToggleBtn.addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      applyTheme(next);
      try {
        localStorage.setItem("sentinel-color-scheme", next);
      } catch (_err) {}
    });
    window.addEventListener("storage", (e) => {
      if (e.key === "sentinel-color-scheme" && (e.newValue === "light" || e.newValue === "dark")) {
        applyTheme(e.newValue);
      }
    });
  }

  // --- Dialog Light-Dismiss Fallback (Safari) ---

  function initDialogFallback() {
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e, dialog) => {
        const r = dialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOutside = false;
      el.detailDialog.addEventListener("pointerdown", (e) => {
        pressedOutside = outside(e, el.detailDialog);
      });
      el.detailDialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && outside(e, el.detailDialog)) el.detailDialog.close();
      });
    }
    el.detailDialog.addEventListener("close", () => {
      el.detailDialog.returnValue = "";
    });
  }

  // --- Sortable Table (Invoker commands + click fallback, moves existing <tr> nodes) ---

  function sortTableByButton(button) {
    const th = button.closest("th");
    if (!th) return;
    const direction = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
    for (const header of el.depTable.tHead.rows[0].cells) {
      header.removeAttribute("aria-sort");
    }
    th.setAttribute("aria-sort", direction);

    const colIndex = th.cellIndex;
    const type = th.dataset.type || "text";
    const factor = direction === "ascending" ? 1 : -1;
    const rows = [...el.depTableBody.rows];
    const readVal = (row) => {
      const cell = row.cells[colIndex];
      return cell ? cell.dataset.value ?? cell.textContent.trim() : "";
    };
    rows.sort((a, b) => {
      const va = readVal(a);
      const vb = readVal(b);
      if (type === "number") {
        const na = Number(va);
        const nb = Number(vb);
        return factor * ((Number.isNaN(na) ? -1 : na) - (Number.isNaN(nb) ? -1 : nb));
      }
      return factor * collator.compare(va, vb);
    });

    const move = () => {
      for (const row of rows) {
        if (typeof el.depTableBody.moveBefore === "function") {
          el.depTableBody.moveBefore(row, null);
        } else {
          el.depTableBody.appendChild(row);
        }
      }
    };
    move();
    el.tableSortStatus.textContent = `Sorted by ${button.textContent.trim()}, ${direction}, ${rows.length} rows`;
  }

  function initSortableTable() {
    el.depTable.addEventListener("command", (event) => {
      if (event.command === "--sort" && event.source) {
        sortTableByButton(event.source);
      }
    });
    if (!("commandForElement" in HTMLButtonElement.prototype)) {
      for (const btn of el.depTable.tHead.querySelectorAll('button[command="--sort"]')) {
        btn.addEventListener("click", () => sortTableByButton(btn));
      }
    }
  }

  // --- Safe Markdown Renderer (strictly escaped) ---

  function renderSafeMarkdown(md) {
    const lines = String(md || "").split(/\r?\n/);
    const out = [];
    let inUl = false;
    let inOl = false;

    const closeLists = () => {
      if (inUl) { out.push("</ul>"); inUl = false; }
      if (inOl) { out.push("</ol>"); inOl = false; }
    };

    const inlineFormat = (raw) => {
      let s = escapeHtml(raw);
      s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
      s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");
      return s;
    };

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        closeLists();
        continue;
      }
      if (line.startsWith("### ")) {
        closeLists();
        out.push(`<h3>${inlineFormat(line.slice(4))}</h3>`);
      } else if (line.startsWith("## ")) {
        closeLists();
        out.push(`<h3>${inlineFormat(line.slice(3))}</h3>`);
      } else if (line.startsWith("- ") || line.startsWith("* ")) {
        if (inOl) { out.push("</ol>"); inOl = false; }
        if (!inUl) { out.push("<ul>"); inUl = true; }
        out.push(`<li>${inlineFormat(line.slice(2))}</li>`);
      } else if (/^\d+\.\s+/.test(line)) {
        if (inUl) { out.push("</ul>"); inUl = false; }
        if (!inOl) { out.push("<ol>"); inOl = true; }
        out.push(`<li>${inlineFormat(line.replace(/^\d+\.\s+/, ""))}</li>`);
      } else {
        closeLists();
        out.push(`<p>${inlineFormat(line)}</p>`);
      }
    }
    closeLists();
    return out.join("\n") || "<p class=\"muted\">No executive summary generated.</p>";
  }

  // --- Composer & Mode Switching ---

  function setInputMode(mode) {
    state.mode = mode;
    const isManifest = mode === "manifest";
    el.modeManifestBtn.classList.toggle("is-active", isManifest);
    el.modeManifestBtn.setAttribute("aria-selected", String(isManifest));
    el.modeRepoBtn.classList.toggle("is-active", !isManifest);
    el.modeRepoBtn.setAttribute("aria-selected", String(!isManifest));
    el.manifestInputGroup.classList.toggle("is-hidden", !isManifest);
    el.repoInputGroup.classList.toggle("is-hidden", isManifest);
  }

  function showFormError(message) {
    if (!message) {
      el.formError.classList.add("is-hidden");
      el.formError.textContent = "";
      return;
    }
    el.formError.textContent = message;
    el.formError.classList.remove("is-hidden");
  }

  function renderPresets() {
    el.presetChips.innerHTML = "";
    for (const preset of state.presets) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "preset-chip";
      btn.textContent = preset.title;
      btn.title = preset.summary;
      btn.addEventListener("click", () => {
        setInputMode("manifest");
        el.manifestTextarea.value = preset.manifest_text;
        el.ecosystemSelect.value = preset.ecosystem;
        state.manifestFilename = preset.filename;
        showFormError("");
        el.manifestTextarea.focus();
      });
      el.presetChips.appendChild(btn);
    }
  }

  // --- History Rail ---

  function renderHistory() {
    el.historyCount.textContent = String(state.scans.length);
    el.historyList.innerHTML = "";
    if (!state.scans.length) {
      const empty = document.createElement("div");
      empty.className = "empty-rail";
      empty.textContent = "No scans saved yet. Pick a preset or paste a manifest to start.";
      el.historyList.appendChild(empty);
      return;
    }

    for (const s of state.scans) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "history-item";
      if (state.activeScan && state.activeScan.id === s.id) {
        btn.classList.add("is-active");
      }

      const topRow = document.createElement("div");
      topRow.className = "history-row";
      const name = document.createElement("span");
      name.className = "history-name";
      name.textContent = s.target_name || s.id;
      const badge = document.createElement("span");
      const sev = s.status === "failed" ? "critical" : s.severity || "clean";
      badge.className = `sev-badge sev-${sev}`;
      badge.textContent = s.status === "completed" ? `${Math.round(s.risk_score)}` : s.status;
      topRow.append(name, badge);

      const meta = document.createElement("div");
      meta.className = "history-meta mono";
      const leftMeta = document.createElement("span");
      leftMeta.textContent = `${s.ecosystem} · ${s.total_packages} pkgs`;
      const rightMeta = document.createElement("span");
      rightMeta.textContent = formatShortTime(s.created_at);
      meta.append(leftMeta, rightMeta);

      btn.append(topRow, meta);
      btn.addEventListener("click", () => loadScan(s.id));
      el.historyList.appendChild(btn);
    }
  }

  async function refreshHistory() {
    try {
      const data = await apiJson("./api/scans?limit=50");
      state.scans = data.scans || [];
      renderHistory();
    } catch (_err) {
      // Ignore transient poll error
    }
  }

  // --- Live SSE Pipeline ---

  function closeStream() {
    if (state.activeEventSource) {
      state.activeEventSource.close();
      state.activeEventSource = null;
    }
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function resetTimeline(scanId, target) {
    el.timelineSection.classList.remove("is-hidden");
    el.timelineHeading.textContent = `Auditing ${target}…`;
    el.timelineScanId.textContent = scanId;
    el.liveLog.innerHTML = "";
    for (const li of el.stageRail.querySelectorAll("li")) {
      li.classList.remove("is-active", "is-done");
    }
  }

  function markStage(stageKey) {
    const idx = STAGE_ORDER.indexOf(stageKey);
    if (idx < 0) return;
    for (const li of el.stageRail.querySelectorAll("li")) {
      const liIdx = STAGE_ORDER.indexOf(li.dataset.stage);
      li.classList.toggle("is-done", liIdx < idx);
      li.classList.toggle("is-active", liIdx === idx);
    }
  }

  function appendLog(text) {
    const line = document.createElement("div");
    const ts = new Date().toLocaleTimeString([], { hour12: false });
    line.textContent = `[${ts}] ${text}`;
    el.liveLog.appendChild(line);
    el.liveLog.scrollTop = el.liveLog.scrollHeight;
  }

  function openScanStream(scanId, target) {
    closeStream();
    resetTimeline(scanId, target);
    const es = new EventSource(`./api/scans/${encodeURIComponent(scanId)}/stream`);
    state.activeEventSource = es;
    let settled = false;

    const finishCompleted = (scan) => {
      if (settled) return;
      settled = true;
      for (const li of el.stageRail.querySelectorAll("li")) {
        li.classList.remove("is-active");
        li.classList.add("is-done");
      }
      appendLog("Audit complete. Persisted SBOM & risk matrix to SQLite.");
      closeStream();
      el.runScanBtn.disabled = false;
      el.runScanBtn.textContent = "Run Security Audit";
      if (scan) {
        renderScan(scan);
      }
      refreshHistory();
      setTimeout(() => {
        el.timelineSection.classList.add("is-hidden");
      }, 1100);
    };

    const finishFailed = (errText) => {
      if (settled) return;
      settled = true;
      appendLog(`ERROR: ${errText}`);
      showFormError(errText);
      closeStream();
      el.runScanBtn.disabled = false;
      el.runScanBtn.textContent = "Run Security Audit";
      refreshHistory();
    };

    es.addEventListener("stage", (ev) => {
      const msg = JSON.parse(ev.data);
      const data = msg.data || {};
      if (data.stage) markStage(data.stage);
      if (data.message) appendLog(data.message);
    });

    es.addEventListener("parsed", (ev) => {
      const msg = JSON.parse(ev.data);
      const d = msg.data || {};
      markStage("parsed");
      appendLog(
        `Parsed ${d.filename} (${d.ecosystem}): ${d.direct_dependencies} direct dependencies, ${d.scripts_count} scripts.`
      );
    });

    es.addEventListener("package_checked", (ev) => {
      const msg = JSON.parse(ev.data);
      const d = msg.data || {};
      const advNote = d.advisories_count ? ` [${d.advisories_count} advisories]` : "";
      appendLog(`Checked ${d.name}@${d.version || "?"} (latest: ${d.latest || "?"})${advNote}`);
    });

    es.addEventListener("sandbox_complete", (ev) => {
      const msg = JSON.parse(ev.data);
      const d = msg.data || {};
      appendLog(
        `Firecracker sandbox ${d.sandbox_id || "n/a"} (egress: ${d.egress_mode}) finished; deleted=${d.deleted}`
      );
    });

    es.addEventListener("completed", (ev) => {
      const msg = JSON.parse(ev.data);
      finishCompleted(msg.data && msg.data.scan);
    });

    es.addEventListener("error", (ev) => {
      if (ev.data) {
        try {
          const msg = JSON.parse(ev.data);
          finishFailed((msg.data && msg.data.message) || "Scan failed.");
        } catch (_err) {
          finishFailed("Scan failed with an unexpected error.");
        }
      }
    });

    // Lightweight polling fallback guarantees live updates even behind SSE-buffering proxies.
    state.pollTimer = setInterval(async () => {
      if (settled) {
        closeStream();
        return;
      }
      try {
        const data = await apiJson(`./api/scans/${encodeURIComponent(scanId)}`);
        const scan = data && data.scan;
        if (!scan) return;
        if (scan.status === "completed") {
          finishCompleted(scan);
        } else if (scan.status === "failed") {
          finishFailed(scan.error_message || "Scan failed.");
        }
      } catch (_err) {
        // Ignore transient poll errors while scan is running
      }
    }, 750);
  }

  // --- Render Completed Scan ---

  function severityColorVar(sev) {
    switch (sev) {
      case "critical": return "var(--sev-critical)";
      case "high": return "var(--sev-high)";
      case "medium": return "var(--sev-medium)";
      case "low": return "var(--sev-low)";
      default: return "var(--sev-clean)";
    }
  }

  function renderScan(scan) {
    state.activeScan = scan;
    el.resultsSection.classList.remove("is-hidden");
    el.activeTargetSubtitle.textContent = `${scan.target_name} · ${scan.ecosystem} (${scan.manifest_filename || "manifest"}) · ${scan.id}`;

    // Exports
    el.downloadSbomLink.href = `./api/scans/${encodeURIComponent(scan.id)}/sbom.json`;
    el.downloadMdLink.href = `./api/scans/${encodeURIComponent(scan.id)}/report.md`;

    // Risk Gauge
    const risk = Number(scan.risk_score || 0);
    const sev = scan.severity || "clean";
    const circumference = 226.19;
    const offset = circumference * (1 - Math.max(0, Math.min(100, risk)) / 100);
    el.riskGaugeArc.style.strokeDashoffset = String(offset);
    el.riskGaugeArc.style.stroke = severityColorVar(sev);
    el.kpiRiskScore.textContent = String(Math.round(risk));
    el.kpiSeverityBadge.className = `sev-badge sev-${sev}`;
    el.kpiSeverityBadge.textContent = sev.toUpperCase();
    el.kpiTargetMeta.textContent = `${scan.ecosystem} · ${scan.manifest_filename || "manifest"}`;

    // Severity Distribution Bar
    const counts = scan.counts || { critical: 0, high: 0, medium: 0, low: 0, clean: 0 };
    const total = Math.max(1, Object.values(counts).reduce((a, b) => a + b, 0));
    el.sevBar.innerHTML = "";
    el.sevCounts.innerHTML = "";
    for (const tier of ["critical", "high", "medium", "low", "clean"]) {
      const c = counts[tier] || 0;
      if (c > 0) {
        const seg = document.createElement("button");
        seg.type = "button";
        seg.className = `sev-seg ${tier}`;
        seg.style.flex = String(c / total);
        seg.title = `Filter ${tier}: ${c}`;
        seg.setAttribute("aria-label", `Filter ${tier} packages (${c})`);
        seg.addEventListener("click", () => setSeverityFilter(tier));
        el.sevBar.appendChild(seg);
      }
      const item = document.createElement("span");
      item.textContent = `${tier[0].toUpperCase()}:${c}`;
      el.sevCounts.appendChild(item);
    }

    // OpenSSF Scorecard
    if (typeof scan.avg_scorecard === "number") {
      el.kpiScorecard.textContent = `${scan.avg_scorecard.toFixed(1)} / 10`;
      el.kpiScorecardSub.textContent =
        scan.avg_scorecard >= 7
          ? "Strong maintainer posture"
          : scan.avg_scorecard >= 5
          ? "Moderate maintainer hygiene"
          : "Weak OpenSSF security posture";
    } else {
      el.kpiScorecard.textContent = "N/A";
      el.kpiScorecardSub.textContent = "No source repos scored";
    }

    // Dependencies & Advisories
    el.kpiDepsTotal.textContent = String(scan.total_packages || 0);
    el.kpiDepsSub.textContent = `${scan.direct_count || 0} direct · ${scan.transitive_count || 0} transitive · ${scan.advisory_count || 0} CVEs`;

    // Firecracker Sandbox KPI
    const sbx = scan.sandbox_audit;
    if (sbx) {
      const fc = sbx.findings_count || (sbx.findings ? sbx.findings.length : 0);
      el.kpiSandboxFindings.textContent = `${fc} finding${fc === 1 ? "" : "s"}`;
      el.kpiSandboxSub.textContent = `egress:${sbx.egress_mode || "deny"} · deleted:${String(Boolean(sbx.deleted))}`;
    } else {
      el.kpiSandboxFindings.textContent = "Skipped";
      el.kpiSandboxSub.textContent = "Deep sandbox audit disabled";
    }

    // SBOM Diff Banner
    if (scan.diff) {
      const d = scan.diff;
      const deltaStr =
        typeof d.risk_delta === "number"
          ? `${d.risk_delta > 0 ? "+" : ""}${d.risk_delta.toFixed(1)} risk`
          : "compared";
      el.sbomDiffBanner.innerHTML = "";
      const left = document.createElement("div");
      left.innerHTML = `<strong>SBOM Diff vs previous scan</strong> (<code class="mono">${escapeHtml(d.previous_scan_id || "")}</code>): <span class="mono">${escapeHtml(deltaStr)}</span>`;
      const right = document.createElement("div");
      right.className = "mono";
      right.textContent = `+${(d.added || []).length} added · -${(d.removed || []).length} removed · ${(d.version_changed || []).length} changed · +${(d.new_advisories || []).length} new CVEs · -${(d.resolved_advisories || []).length} resolved`;
      el.sbomDiffBanner.append(left, right);
      el.sbomDiffBanner.classList.remove("is-hidden");
    } else {
      el.sbomDiffBanner.classList.add("is-hidden");
    }

    renderMatrix(scan);
    renderReportAndDiff(scan);
    renderSandboxAndTrace(scan);
    renderHistory();
  }

  function renderMatrix(scan) {
    const packages = scan.packages || [];
    const q = state.searchQuery.trim().toLowerCase();
    const filtered = packages.filter((pkg) => {
      if (state.severityFilter !== "all" && pkg.severity !== state.severityFilter) return false;
      if (state.relationFilter !== "all" && pkg.relation !== state.relationFilter) return false;
      if (q) {
        const hay = [
          pkg.name,
          pkg.resolved_version,
          pkg.latest_version,
          ...(pkg.licenses || []),
          ...(pkg.flags || []),
          ...(pkg.advisories || []).flatMap((a) => [a.id, a.title, ...(a.aliases || [])]),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    el.depTableBody.innerHTML = "";
    el.matrixEmptyState.classList.toggle("is-hidden", filtered.length > 0);

    for (const pkg of filtered) {
      const tr = document.createElement("tr");
      tr.tabIndex = 0;
      tr.addEventListener("click", () => openPackageDrawer(pkg));
      tr.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openPackageDrawer(pkg);
        }
      });

      // Col 1: Package (row header)
      const thPkg = document.createElement("th");
      thPkg.scope = "row";
      thPkg.dataset.value = pkg.name;
      const pkgCell = document.createElement("div");
      pkgCell.className = "pkg-cell";
      const nameRow = document.createElement("div");
      nameRow.className = "pkg-name-row";
      const nameSpan = document.createElement("span");
      nameSpan.className = "mono";
      nameSpan.textContent = pkg.name;
      const rel = document.createElement("span");
      rel.className = `rel-tag ${pkg.relation === "INDIRECT" ? "is-indirect" : ""}`;
      rel.textContent = pkg.relation === "INDIRECT" ? "transitive" : "direct";
      nameRow.append(nameSpan, rel);
      pkgCell.appendChild(nameRow);
      if (pkg.is_deprecated) {
        const depNote = document.createElement("span");
        depNote.className = "flag-tag is-warn";
        depNote.textContent = "deprecated";
        pkgCell.appendChild(depNote);
      }
      thPkg.appendChild(pkgCell);

      // Col 2: Current -> Latest
      const tdVer = document.createElement("td");
      tdVer.className = "mono";
      const curr = pkg.resolved_version || pkg.spec || "—";
      const latest = pkg.latest_version || "—";
      tdVer.dataset.value = curr;
      tdVer.textContent = pkg.latest_version && curr !== latest ? `${curr} → ${latest}` : curr;

      // Col 3: Advisories / CVEs
      const advs = pkg.advisories || [];
      const tdAdv = document.createElement("td");
      tdAdv.className = "mono";
      tdAdv.dataset.value = String(advs.length);
      if (advs.length) {
        const maxCvss = Math.max(
          0,
          ...advs.map((a) => (typeof a.cvss3_score === "number" ? a.cvss3_score : 0))
        );
        const badge = document.createElement("span");
        badge.className = `sev-badge sev-${maxCvss >= 9 ? "critical" : maxCvss >= 7 ? "high" : "medium"}`;
        badge.textContent = maxCvss > 0 ? `${advs.length} · CVSS ${maxCvss.toFixed(1)}` : `${advs.length} advisory`;
        tdAdv.appendChild(badge);
      } else {
        const cleanSpan = document.createElement("span");
        cleanSpan.className = "muted";
        cleanSpan.textContent = "0";
        tdAdv.appendChild(cleanSpan);
      }

      // Col 4: OpenSSF Scorecard
      const tdSc = document.createElement("td");
      tdSc.dataset.value = typeof pkg.scorecard_score === "number" ? String(pkg.scorecard_score) : "-1";
      if (typeof pkg.scorecard_score === "number") {
        const wrap = document.createElement("div");
        wrap.className = "scorecard-chip";
        const val = document.createElement("span");
        val.textContent = pkg.scorecard_score.toFixed(1);
        const bar = document.createElement("span");
        bar.className = "scorecard-bar";
        const fill = document.createElement("span");
        fill.className = "scorecard-fill";
        fill.style.width = `${Math.max(0, Math.min(100, pkg.scorecard_score * 10))}%`;
        fill.style.background =
          pkg.scorecard_score >= 7
            ? "var(--sev-clean)"
            : pkg.scorecard_score >= 4.5
            ? "var(--sev-medium)"
            : "var(--sev-critical)";
        bar.appendChild(fill);
        wrap.append(val, bar);
        tdSc.appendChild(wrap);
      } else {
        tdSc.className = "muted mono";
        tdSc.textContent = "—";
      }

      // Col 5: License
      const tdLic = document.createElement("td");
      const lics = (pkg.licenses || []).join(", ") || "—";
      tdLic.dataset.value = lics;
      const hasLicFlag = (pkg.flags || []).some((f) => String(f).startsWith("license:"));
      const licSpan = document.createElement("span");
      licSpan.className = hasLicFlag ? "flag-tag is-warn mono" : "mono";
      licSpan.textContent = lics;
      tdLic.appendChild(licSpan);

      // Col 6: Sandbox Check
      const tdSbx = document.createElement("td");
      const sbxFindings = pkg.sandbox_findings || [];
      if (sbxFindings.length) {
        const tag = document.createElement("span");
        tag.className = "flag-tag is-warn mono";
        tag.textContent = `${sbxFindings.length} flagged`;
        tdSbx.appendChild(tag);
      } else if (scan.sandbox_audit && scan.sandbox_audit.status !== "error") {
        const tag = document.createElement("span");
        tag.className = "muted mono";
        tag.textContent = "pass";
        tdSbx.appendChild(tag);
      } else {
        tdSbx.className = "muted mono";
        tdSbx.textContent = "—";
      }

      // Col 7: Risk Score + Severity
      const tdRisk = document.createElement("td");
      tdRisk.dataset.value = String(pkg.risk_score || 0);
      const sevBadge = document.createElement("span");
      sevBadge.className = `sev-badge sev-${pkg.severity || "clean"}`;
      sevBadge.textContent = `${pkg.severity} · ${Number(pkg.risk_score || 0).toFixed(0)}`;
      tdRisk.appendChild(sevBadge);

      tr.append(thPkg, tdVer, tdAdv, tdSc, tdLic, tdSbx, tdRisk);
      el.depTableBody.appendChild(tr);
    }
  }

  function renderReportAndDiff(scan) {
    if (scan.synthesis_error) {
      el.synthesisErrorBanner.textContent = `Upstream inference notice: ${scan.synthesis_error}`;
      el.synthesisErrorBanner.classList.remove("is-hidden");
    } else {
      el.synthesisErrorBanner.classList.add("is-hidden");
    }
    el.executiveReportBody.innerHTML = renderSafeMarkdown(scan.executive_report || "");

    const diffText = scan.upgrade_diff || "# No upgrade diff generated.";
    el.upgradeDiffPre.innerHTML = "";
    for (const line of diffText.split("\n")) {
      const span = document.createElement("div");
      if (line.startsWith("+") && !line.startsWith("+++")) {
        span.className = "diff-line-add";
      } else if (line.startsWith("-") && !line.startsWith("---")) {
        span.className = "diff-line-del";
      } else if (line.startsWith("---") || line.startsWith("+++")) {
        span.className = "diff-line-hdr";
      }
      span.textContent = line;
      el.upgradeDiffPre.appendChild(span);
    }
  }

  function renderSandboxAndTrace(scan) {
    const sbx = scan.sandbox_audit;
    el.sandboxProvenance.innerHTML = "";
    el.sandboxFindingsList.innerHTML = "";

    if (!sbx) {
      el.sandboxMetaBadge.textContent = "disabled";
      const note = document.createElement("div");
      note.className = "muted";
      note.textContent = "Deep Firecracker sandbox audit was disabled for this scan.";
      el.sandboxFindingsList.appendChild(note);
    } else {
      el.sandboxMetaBadge.textContent = `${sbx.status || "done"} · ${sbx.duration_ms || 0} ms`;
      const provItems = [
        ["SANDBOX ID", sbx.sandbox_id || "n/a"],
        ["EGRESS POLICY", `${sbx.egress_mode || "deny"} (zero outbound)`],
        ["ISOLATION", `template:${sbx.template || "base"} · 0 secrets · 0 grant`],
        ["TEARDOWN", sbx.deleted ? "Deleted in finally()" : "Check trace"],
      ];
      for (const [k, v] of provItems) {
        const cell = document.createElement("div");
        cell.className = "prov-cell";
        const kEl = document.createElement("span");
        kEl.className = "eyebrow";
        kEl.textContent = k;
        const vEl = document.createElement("span");
        vEl.textContent = v;
        cell.append(kEl, vEl);
        el.sandboxProvenance.appendChild(cell);
      }

      if (sbx.error) {
        const errBox = document.createElement("div");
        errBox.className = "alert-banner is-error";
        errBox.textContent = `Sandbox error: ${sbx.error}`;
        el.sandboxFindingsList.appendChild(errBox);
      }

      const findings = sbx.findings || [];
      if (!findings.length && !sbx.error) {
        const ok = document.createElement("div");
        ok.className = "alert-banner is-ok";
        ok.textContent = "No suspicious lifecycle hooks, typosquats, or insecure manifest patterns detected.";
        el.sandboxFindingsList.appendChild(ok);
      } else {
        for (const f of findings) {
          const row = document.createElement("div");
          row.className = "finding-row";
          const head = document.createElement("div");
          head.className = "finding-head";
          const rule = document.createElement("strong");
          rule.className = "mono";
          rule.textContent = `${f.rule} (${f.location})`;
          const badge = document.createElement("span");
          badge.className = `sev-badge sev-${f.severity || "medium"}`;
          badge.textContent = f.severity || "medium";
          head.append(rule, badge);

          const msg = document.createElement("div");
          msg.textContent = f.message || "";
          const ev = document.createElement("div");
          ev.className = "finding-evidence mono";
          ev.textContent = f.evidence || "";
          const rem = document.createElement("div");
          rem.className = "muted";
          rem.textContent = `Remediation: ${f.remediation || ""}`;

          row.append(head, msg, ev, rem);
          el.sandboxFindingsList.appendChild(row);
        }
      }
    }

    // Gateway Trace
    const trace = scan.trace || [];
    el.traceCountBadge.textContent = `${trace.length} calls`;
    el.traceList.innerHTML = "";
    for (const item of trace) {
      const row = document.createElement("div");
      row.className = "trace-row";
      const left = document.createElement("div");
      left.textContent = `${item.step} · ${item.target || item.sandbox_id || item.model || item.endpoint || ""}`;
      const right = document.createElement("div");
      right.className = "muted";
      const dur = typeof item.duration_ms === "number" ? `${item.duration_ms}ms` : "";
      right.textContent = `${item.status || "ok"}${dur ? ` · ${dur}` : ""}`;
      row.append(left, right);
      el.traceList.appendChild(row);
    }
  }

  // --- Package Inspector Modal Drawer ---

  function openPackageDrawer(pkg) {
    el.detailDialogEyebrow.textContent = `${pkg.ecosystem.toUpperCase()} · ${pkg.relation} · ${pkg.section || "dependencies"}`;
    el.detailDialogTitle.textContent = `${pkg.name}@${pkg.resolved_version || pkg.spec || "?"}`;
    el.detailDialogBody.innerHTML = "";

    // Overview section
    const overview = document.createElement("div");
    overview.className = "drawer-section";
    const summaryGrid = document.createElement("div");
    summaryGrid.className = "provenance-grid mono";
    const metaRows = [
      ["RISK / SEVERITY", `${Number(pkg.risk_score || 0).toFixed(1)}/100 (${String(pkg.severity).toUpperCase()})`],
      ["CURRENT → LATEST", `${pkg.resolved_version || pkg.spec || "—"} → ${pkg.latest_version || "—"}`],
      ["LICENSES", (pkg.licenses || []).join(", ") || "Unknown"],
      ["TRANSITIVE GRAPH", `${pkg.direct_deps_count || 0} direct · ${pkg.indirect_deps_count || 0} indirect`],
    ];
    for (const [k, v] of metaRows) {
      const cell = document.createElement("div");
      cell.className = "prov-cell";
      cell.innerHTML = `<span class="eyebrow">${escapeHtml(k)}</span><span>${escapeHtml(v)}</span>`;
      summaryGrid.appendChild(cell);
    }
    overview.appendChild(summaryGrid);

    if (pkg.is_deprecated) {
      const depAlert = document.createElement("div");
      depAlert.className = "alert-banner is-warn";
      depAlert.textContent = `Deprecated package: ${pkg.deprecated_reason || "No longer maintained upstream."}`;
      overview.appendChild(depAlert);
    }

    if (pkg.source_repo || pkg.homepage) {
      const links = document.createElement("div");
      links.style.display = "flex";
      links.style.gap = "12px";
      if (safeHref(pkg.source_repo)) {
        const a = document.createElement("a");
        a.href = safeHref(pkg.source_repo);
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.className = "adv-link";
        a.textContent = "Source Repository ↗";
        links.appendChild(a);
      }
      if (safeHref(pkg.homepage)) {
        const a = document.createElement("a");
        a.href = safeHref(pkg.homepage);
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.className = "adv-link";
        a.textContent = "Homepage ↗";
        links.appendChild(a);
      }
      overview.appendChild(links);
    }
    el.detailDialogBody.appendChild(overview);

    // Advisories Section
    const advSec = document.createElement("div");
    advSec.className = "drawer-section";
    const advHead = document.createElement("div");
    advHead.className = "eyebrow";
    advHead.textContent = `SECURITY ADVISORIES (${(pkg.advisories || []).length})`;
    advSec.appendChild(advHead);

    if (!(pkg.advisories || []).length) {
      const none = document.createElement("div");
      none.className = "muted";
      none.textContent = "No known advisories returned by deps.dev for this version.";
      advSec.appendChild(none);
    } else {
      for (const adv of pkg.advisories) {
        const card = document.createElement("div");
        card.className = "adv-card";
        const top = document.createElement("div");
        top.className = "finding-head";
        const link = document.createElement("a");
        link.className = "adv-link mono";
        link.href = safeHref(adv.url) || `https://osv.dev/vulnerability/${encodeURIComponent(adv.id)}`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = adv.id;
        const cvss = typeof adv.cvss3_score === "number" ? adv.cvss3_score : null;
        const badge = document.createElement("span");
        badge.className = `sev-badge sev-${cvss >= 9 ? "critical" : cvss >= 7 ? "high" : "medium"}`;
        badge.textContent = cvss !== null ? `CVSS ${cvss.toFixed(1)}` : "Advisory";
        top.append(link, badge);

        const title = document.createElement("div");
        title.textContent = adv.title || adv.id;
        card.append(top, title);

        if (adv.aliases && adv.aliases.length) {
          const al = document.createElement("div");
          al.className = "mono muted";
          al.style.fontSize = "12px";
          al.textContent = `Aliases: ${adv.aliases.join(", ")}`;
          card.appendChild(al);
        }
        if (adv.cvss3_vector) {
          const vec = document.createElement("div");
          vec.className = "mono muted";
          vec.style.fontSize = "11.5px";
          vec.textContent = adv.cvss3_vector;
          card.appendChild(vec);
        }
        advSec.appendChild(card);
      }
    }
    el.detailDialogBody.appendChild(advSec);

    // Sandbox findings for this package
    if ((pkg.sandbox_findings || []).length) {
      const sSec = document.createElement("div");
      sSec.className = "drawer-section";
      const sHead = document.createElement("div");
      sHead.className = "eyebrow";
      sHead.textContent = "FIRECRACKER SANDBOX FINDINGS";
      sSec.appendChild(sHead);
      for (const f of pkg.sandbox_findings) {
        const box = document.createElement("div");
        box.className = "finding-row";
        box.innerHTML = `<strong class="mono">${escapeHtml(f.rule)}</strong><div>${escapeHtml(f.message)}</div><div class="muted">${escapeHtml(f.remediation)}</div>`;
        sSec.appendChild(box);
      }
      el.detailDialogBody.appendChild(sSec);
    }

    // OpenSSF Scorecard Breakdown
    const scSec = document.createElement("div");
    scSec.className = "drawer-section";
    const scHead = document.createElement("div");
    scHead.className = "eyebrow";
    scHead.textContent =
      typeof pkg.scorecard_score === "number"
        ? `OPENSSF SCORECARD · ${pkg.scorecard_score.toFixed(1)}/10 (${pkg.scorecard_date || ""})`
        : "OPENSSF SCORECARD";
    scSec.appendChild(scHead);

    const checks = pkg.scorecard_checks || [];
    if (!checks.length) {
      const none = document.createElement("div");
      none.className = "muted";
      none.textContent = "No Scorecard check breakdown available for this package repository.";
      scSec.appendChild(none);
    } else {
      for (const chk of checks) {
        const row = document.createElement("div");
        row.className = "check-row";
        const name = document.createElement("span");
        name.className = "mono";
        name.textContent = chk.name;
        const score = document.createElement("span");
        score.className = "mono";
        score.textContent = chk.score === -1 || chk.score == null ? "N/A" : `${chk.score}/10`;
        const reason = document.createElement("span");
        reason.className = "muted";
        reason.textContent = chk.reason || "";
        row.append(name, score, reason);
        scSec.appendChild(row);
      }
    }
    el.detailDialogBody.appendChild(scSec);

    // Remediation Hint
    const remSec = document.createElement("div");
    remSec.className = "drawer-section";
    const remHead = document.createElement("div");
    remHead.className = "eyebrow";
    remHead.textContent = "REMEDIATION GUIDANCE";
    const remText = document.createElement("div");
    if (pkg.is_deprecated) {
      remText.textContent = `Replace deprecated '${pkg.name}' with an actively maintained alternative and audit transitive consumers.`;
    } else if (pkg.latest_version && pkg.resolved_version !== pkg.latest_version) {
      remText.textContent = `Upgrade '${pkg.name}' from ${pkg.resolved_version || pkg.spec} to exact pinned ${pkg.latest_version} and regenerate lockfile.`;
    } else if (!pkg.pinned) {
      remText.textContent = `Pin '${pkg.name}' to an exact version (${pkg.resolved_version || pkg.latest_version || "latest"}) to prevent unexpected minor/patch drift.`;
    } else {
      remText.textContent = "No version drift detected. Monitor via watch-deps routine for newly published OSV advisories.";
    }
    remSec.append(remHead, remText);
    el.detailDialogBody.appendChild(remSec);

    el.detailDialog.showModal();
  }

  // --- Views, Filters & Routine ---

  function setView(viewName) {
    state.activeView = viewName;
    for (const btn of document.querySelectorAll(".results-toolbar [data-view]")) {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    }
    for (const name of ["matrix", "report", "sandbox", "routine"]) {
      const pane = $(`view-${name}`);
      if (pane) pane.classList.toggle("is-hidden", name !== viewName);
    }
    if (viewName === "routine") {
      loadWatchRoutine();
    }
  }

  function setSeverityFilter(sev) {
    state.severityFilter = sev;
    for (const btn of el.severityFilterPills.querySelectorAll("[data-sev]")) {
      btn.classList.toggle("is-active", btn.dataset.sev === sev);
    }
    if (state.activeScan) renderMatrix(state.activeScan);
  }

  async function loadScan(scanId) {
    closeStream();
    showFormError("");
    try {
      const data = await apiJson(`./api/scans/${encodeURIComponent(scanId)}`);
      const scan = data.scan;
      if (!scan) return;
      if (scan.status === "queued" || scan.status === "running") {
        openScanStream(scan.id, scan.target_name);
      } else if (scan.status === "failed") {
        state.activeScan = scan;
        renderHistory();
        showFormError(`Scan '${scan.target_name}' failed: ${scan.error_message || "Unknown error"}`);
      } else {
        renderScan(scan);
      }
    } catch (err) {
      showFormError(err.message);
    }
  }

  async function loadWatchRoutine() {
    try {
      const data = await apiJson("./api/routines/watch-deps");
      el.routineYamlPre.textContent = data.definition || "# routines/watch-deps.yaml";
      renderRoutineRuns(data.runs || []);
      state.routineLoaded = true;
    } catch (err) {
      el.routineYamlPre.textContent = `# Failed to load routine: ${err.message}`;
    }
  }

  function renderRoutineRuns(runs) {
    el.routineRunsList.innerHTML = "";
    if (!runs.length) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.textContent = "No watch-deps runs recorded yet.";
      el.routineRunsList.appendChild(empty);
      return;
    }
    for (const run of runs) {
      const row = document.createElement("div");
      row.className = "trace-row";
      const inp = run.input || {};
      const out = run.output || {};
      const advs = Array.isArray(out.advisories) ? out.advisories.length : 0;
      const left = document.createElement("div");
      left.textContent = `${inp.system || "?"}:${inp.package_name || "?"}@${inp.version || "?"} → latest ${out.latest_version || "?"} (${advs} adv, SC ${out.scorecard_score ?? "—"})`;
      const right = document.createElement("div");
      right.className = "muted";
      right.textContent = `${run.status} · ${formatShortTime(run.created_at)}`;
      row.append(left, right);
      el.routineRunsList.appendChild(row);
    }
  }

  // --- Event Listeners ---

  function wireEvents() {
    el.modeManifestBtn.addEventListener("click", () => setInputMode("manifest"));
    el.modeRepoBtn.addEventListener("click", () => setInputMode("repo"));

    el.newScanBtn.addEventListener("click", () => {
      el.manifestTextarea.focus();
      el.composerSection?.scrollIntoView?.({ behavior: "smooth" });
      window.scrollTo({ top: 0, behavior: "smooth" });
    });

    el.openRoutineTabBtn.addEventListener("click", () => {
      el.resultsSection.classList.remove("is-hidden");
      setView("routine");
    });

    el.clearManifestBtn.addEventListener("click", () => {
      el.manifestTextarea.value = "";
      state.manifestFilename = null;
      showFormError("");
    });

    el.manifestFileInput.addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      state.manifestFilename = file.name;
      el.manifestTextarea.value = await file.text();
      if (file.name.endsWith(".json")) el.ecosystemSelect.value = "npm";
      else if (file.name.toLowerCase().includes("cargo")) el.ecosystemSelect.value = "cargo";
      else el.ecosystemSelect.value = "pypi";
      showFormError("");
    });

    el.scanForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      showFormError("");
      const payload = {
        ecosystem: el.ecosystemSelect.value,
        deep_sandbox_audit: el.deepSandboxCheckbox.checked,
      };
      if (state.mode === "repo") {
        payload.repo_url = el.repoUrlInput.value.trim();
        if (!payload.repo_url) {
          showFormError("Enter a public GitHub repository URL.");
          return;
        }
      } else {
        payload.manifest_text = el.manifestTextarea.value;
        if (state.manifestFilename) payload.manifest_filename = state.manifestFilename;
        if (!payload.manifest_text.trim()) {
          showFormError("Paste a dependency manifest or click a 1-click preset first.");
          return;
        }
      }

      el.runScanBtn.disabled = true;
      el.runScanBtn.textContent = "Running Audit…";
      try {
        const res = await apiJson("./api/scans", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        const scan = res.scan;
        await refreshHistory();
        openScanStream(scan.id, scan.target_name || "target");
      } catch (err) {
        showFormError(err.message);
        el.runScanBtn.disabled = false;
        el.runScanBtn.textContent = "Run Security Audit";
      }
    });

    for (const btn of document.querySelectorAll(".results-toolbar [data-view]")) {
      btn.addEventListener("click", () => setView(btn.dataset.view));
    }

    for (const btn of el.severityFilterPills.querySelectorAll("[data-sev]")) {
      btn.addEventListener("click", () => setSeverityFilter(btn.dataset.sev));
    }

    el.relationFilter.addEventListener("change", () => {
      state.relationFilter = el.relationFilter.value;
      if (state.activeScan) renderMatrix(state.activeScan);
    });

    el.pkgSearchInput.addEventListener("input", () => {
      state.searchQuery = el.pkgSearchInput.value;
      if (state.activeScan) renderMatrix(state.activeScan);
    });

    el.copyDiffBtn.addEventListener("click", async () => {
      const text = (state.activeScan && state.activeScan.upgrade_diff) || "";
      try {
        await navigator.clipboard.writeText(text);
        el.copyDiffBtn.textContent = "Copied!";
        setTimeout(() => (el.copyDiffBtn.textContent = "Copy Diff"), 1500);
      } catch (_err) {
        el.copyDiffBtn.textContent = "Copy failed";
      }
    });

    el.deleteScanBtn.addEventListener("click", async () => {
      if (!state.activeScan) return;
      const id = state.activeScan.id;
      try {
        await apiJson(`./api/scans/${encodeURIComponent(id)}`, { method: "DELETE" });
        state.activeScan = null;
        el.resultsSection.classList.add("is-hidden");
        await refreshHistory();
        if (state.scans.length) {
          loadScan(state.scans[0].id);
        }
      } catch (err) {
        showFormError(err.message);
      }
    });

    el.routineRunForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      el.routineRunBtn.disabled = true;
      el.routineRunStatus.className = "alert-banner";
      el.routineRunStatus.textContent = "Invoking POST /v1/routines/watch-deps/runs?wait=30 …";
      el.routineRunStatus.classList.remove("is-hidden");
      try {
        const res = await apiJson("./api/routines/watch-deps/run", {
          method: "POST",
          body: JSON.stringify({
            system: el.routineSystem.value,
            package_name: el.routinePkg.value.trim(),
            version: el.routineVer.value.trim(),
            project: el.routineProj.value.trim(),
          }),
        });
        const run = res.run || {};
        el.routineRunStatus.className = "alert-banner is-ok";
        el.routineRunStatus.textContent = `Routine completed (${run.status}) in ${run.duration_ms || 0} ms.`;
        await loadWatchRoutine();
      } catch (err) {
        el.routineRunStatus.className = "alert-banner is-error";
        el.routineRunStatus.textContent = `Routine call failed: ${err.message}`;
      } finally {
        el.routineRunBtn.disabled = false;
      }
    });

    // Keyboard shortcuts: Cmd/Ctrl+Enter to submit audit, "/" to focus matrix search
    document.addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        if (!el.runScanBtn.disabled) {
          el.scanForm.requestSubmit();
        }
      } else if (
        e.key === "/" &&
        document.activeElement &&
        !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)
      ) {
        if (!el.resultsSection.classList.contains("is-hidden") && state.activeView === "matrix") {
          e.preventDefault();
          el.pkgSearchInput.focus();
        }
      }
    });
  }

  // --- Bootstrap ---

  async function init() {
    initTheme();
    initDialogFallback();
    initSortableTable();
    wireEvents();

    try {
      const [health, presetData, scanData] = await Promise.all([
        apiJson("./healthz"),
        apiJson("./api/presets"),
        apiJson("./api/scans?limit=50"),
      ]);
      if (health.demo_mode) {
        el.runtimePill.classList.add("is-demo");
        el.runtimeLabel.textContent = "Demo mode (offline fixtures)";
      } else {
        el.runtimeLabel.textContent = `B3IQ Ready · ${health.model || "b3os/default"}`;
      }
      state.presets = presetData.presets || [];
      renderPresets();
      if (state.presets.length && !el.manifestTextarea.value) {
        el.manifestTextarea.value = state.presets[0].manifest_text;
        el.ecosystemSelect.value = state.presets[0].ecosystem;
        state.manifestFilename = state.presets[0].filename;
      }
      state.scans = scanData.scans || [];
      renderHistory();
      const latestCompleted = state.scans.find((s) => s.status === "completed") || state.scans[0];
      if (latestCompleted) {
        loadScan(latestCompleted.id);
      }
    } catch (err) {
      el.runtimePill.classList.add("is-error");
      el.runtimeLabel.textContent = "Gateway check failed";
      showFormError(`Initialization error: ${err.message}`);
    }
  }

  init();
})();
