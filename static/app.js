/* B3 Supply Chain Sentinel Frontend — B3IQ v4, Relative-URL safe, zero CDN deps */
(() => {
  "use strict";

  B3UI.mount();

  const STAGE_ORDER = [
    "parsed",
    "deps_dev_packages",
    "deps_dev_transitive",
    "deps_dev_advisories",
    "deps_dev_scorecards",
    "sandbox_audit",
    "synthesize",
  ];

  const ICONS = {
    check:
      '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5"/></svg>',
    circleCheck:
      '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="m5.6 8.1 1.6 1.6 3.3-3.4"/></svg>',
    triangleAlert:
      '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7.13 2.55a1 1 0 0 1 1.74 0l5.15 8.95A1 1 0 0 1 13.15 13H2.85a1 1 0 0 1-.87-1.5l5.15-8.95Z"/><path d="M8 6.2v2.8M8 11.1h.01"/></svg>',
    shieldAlert:
      '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 1.75 2.75 4v4.1c0 3.1 2.2 5.45 5.25 6.15 3.05-.7 5.25-3.05 5.25-6.15V4L8 1.75Z"/><path d="M8 5.5v3M8 10.7h.01"/></svg>',
    info:
      '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="M8 7.2v3.6M8 5.2h.01"/></svg>',
  };

  const state = {
    screen: "scan", // "scan" | "composer" | "routine"
    mode: "manifest", // "manifest" | "repo"
    presets: [],
    scans: [],
    activeScan: null,
    activeView: "matrix",
    severityFilter: "all",
    searchQuery: "",
    activeEventSource: null,
    pollTimer: null,
    manifestFilename: null,
    compareRuns: [],
    comparisonRead: 0,
    selectedComparison: null,
    compareRevision: 0,
    demoMode: false,
  };

  const $ = (id) => document.getElementById(id);

  const el = {
    globalNotice: $("global-notice"),
    globalError: $("global-error"),
    failedScanBanner: $("failed-scan-banner"),
    historyCount: $("history-count"),
    historyList: $("history-list"),
    newScanBtn: $("new-scan-btn"),
    openRoutineTabBtn: $("open-routine-tab-btn"),
    pageTitle: $("page-title"),
    pageLead: $("page-lead"),
    headerStatus: $("header-status"),
    headerStatusLabel: $("header-status-label"),
    scanHeaderActions: $("scan-header-actions"),
    secondaryHeaderActions: $("secondary-header-actions"),
    backToScanBtn: $("back-to-scan-btn"),
    exportMenu: $("export-menu"),
    rescanBtn: $("rescan-btn"),
    downloadSbomLink: $("download-sbom-link"),
    downloadMdLink: $("download-md-link"),
    downloadJsonBtn: $("download-json-btn"),
    editManifestBtn: $("edit-manifest-btn"),
    deleteScanBtn: $("delete-scan-btn"),
    themeToggleBtn: $("theme-toggle-btn"),
    composerSection: $("composer-section"),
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
    timelineStageLabel: $("timeline-stage-label"),
    stageRail: $("stage-rail"),
    liveLog: $("live-log"),
    resultsSection: $("results-section"),
    kpiRiskScore: $("kpi-risk-score"),
    kpiSeverityBadge: $("kpi-severity-badge"),
    kpiTargetMeta: $("kpi-target-meta"),
    kpiCvesTotal: $("kpi-cves-total"),
    sevBar: $("sev-bar"),
    sevCounts: $("sev-counts"),
    kpiScorecard: $("kpi-scorecard"),
    kpiScorecardDenom: $("kpi-scorecard-denom"),
    kpiScorecardSub: $("kpi-scorecard-sub"),
    kpiSandboxFindings: $("kpi-sandbox-findings"),
    kpiSandboxSub: $("kpi-sandbox-sub"),
    sbomDiffBanner: $("sbom-diff-banner"),
    auditViewTabs: $("audit-view-tabs"),
    matrixFilters: $("matrix-filters"),
    severityFilterSelect: $("severity-filter-select"),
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
    routineSection: $("routine-section"),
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
        hour: "numeric",
        minute: "2-digit",
      });
    } catch (_err) {
      return iso;
    }
  }

  function formatRelativeAuditTime(iso) {
    if (!iso) return "";
    const ts = Date.parse(iso);
    if (Number.isNaN(ts)) return "";
    const diffSec = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (diffSec < 60) return "just now";
    const diffMin = Math.round(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHr = Math.round(diffMin / 60);
    if (diffHr < 24) return `${diffHr}h ago`;
    return formatShortTime(iso);
  }

  function capitalize(s) {
    const str = String(s || "");
    return str ? str.charAt(0).toUpperCase() + str.slice(1).toLowerCase() : "";
  }

  function packageTier(pkg) {
    // A missing lookup or substituted default tells us nothing about the requested version.
    if (!pkg.resolved_version || !Array.isArray(pkg.advisories) ||
        pkg.flags?.some(f => /^(?:not_found_on_deps_dev|(?:version_)?lookup_error|resolved_to_default_version)/.test(f))) {
      return "unknown";
    }
    return pkg.severity || "unknown";
  }

  function severityTone(sev) {
    if (!sev || sev === "unknown") return "quiet";
    switch (String(sev || "").toLowerCase()) {
      case "critical": return "error";
      case "high": return "high";
      case "medium": return "warning";
      case "low": return "brand";
      default: return "success";
    }
  }

  function severityIcon(sev) {
    if (!sev || sev === "unknown") return ICONS.info;
    switch (String(sev || "").toLowerCase()) {
      case "critical": return ICONS.shieldAlert;
      case "high":
      case "medium": return ICONS.triangleAlert;
      case "low": return ICONS.info;
      default: return ICONS.circleCheck;
    }
  }

  function formatSeverityLabel(sev) {
    switch (String(sev || "").toLowerCase()) {
      case "critical": return "Critical";
      case "high": return "High";
      case "medium": return "Medium";
      case "low": return "Low";
      case "clean": return "Clean";
      default: return "Unverified";
    }
  }

  function humanizeStep(step) {
    const map = {
      parse: "Parse manifest",
      vision_scrape: "Fetch repository manifest",
      deps_dev_package: "Resolve package metadata",
      deps_dev_get_package: "Resolve package metadata",
      deps_dev_version: "Check version & licenses",
      deps_dev_get_version: "Check version & licenses",
      deps_dev_dependencies: "Expand transitive graph",
      deps_dev_get_dependencies: "Expand transitive graph",
      deps_dev_advisory: "Fetch vulnerability advisory",
      deps_dev_get_advisory: "Fetch vulnerability advisory",
      deps_dev_project: "Fetch OpenSSF scorecard",
      deps_dev_get_project: "Fetch OpenSSF scorecard",
      deps_dev_demo_fixtures: "Load demo vulnerability fixtures",
      sandbox_create: "Provision isolated microVM",
      sandbox_upload: "Stage manifest payload",
      sandbox_exec: "Run static analysis",
      sandbox_audit_error: "Isolated microVM audit error",
      sandbox_delete: "Tear down microVM",
      infer: "Generate remediation brief",
      infer_synthesis: "Generate remediation brief",
    };
    return map[step] || String(step || "Step").replaceAll("_", " ");
  }

  function setHeaderStatus(tone, label) {
    el.headerStatus.dataset.tone = tone;
    el.headerStatusLabel.textContent = label;
  }

  // --- Theme Management ---

  function applyTheme(theme) {
    const next = theme === "dark" ? "dark" : "light";
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.content = next;
    document.documentElement.dataset.theme = next;
    el.themeToggleBtn.title = next === "dark" ? "Switch to light theme" : "Switch to dark theme";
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

  // --- Native <details class="b3-menu"> Dismiss ---

  function closeExportMenu() {
    if (el.exportMenu) el.exportMenu.removeAttribute("open");
  }

  // --- Screen Switching (Scan Report vs New Audit Composer vs Watch Routine) ---

  function showScreen(screenName, { keepTimeline = false, refreshSaved = true } = {}) {
    state.screen = screenName;
    closeExportMenu();

    if (!keepTimeline) {
      closeStream();
      el.timelineSection.classList.add("is-hidden");
    }
    if (el.globalError) {
      el.globalError.classList.add("is-hidden");
      el.globalError.textContent = "";
    }

    const isScan = screenName === "scan";
    const isComposer = screenName === "composer";
    const isRoutine = screenName === "routine";

    el.composerSection.classList.toggle("is-hidden", !isComposer);
    el.resultsSection.classList.toggle("is-hidden", !isScan || !state.activeScan);
    el.routineSection.classList.toggle("is-hidden", !isRoutine);

    el.scanHeaderActions.classList.toggle("is-hidden", !isScan || !state.activeScan);
    el.secondaryHeaderActions.classList.toggle("is-hidden", isScan || !state.activeScan);
    el.openRoutineTabBtn.classList.toggle("active", isRoutine);

    if (isComposer) {
      el.pageTitle.textContent = "Check dependencies";
      el.pageLead.textContent =
        "Find advisories and risky scripts in a manifest or public repository.";
      setHeaderStatus(state.demoMode ? "warning" : "live", state.demoMode ? "Demo" : "Ready");
    } else if (isRoutine) {
      el.pageTitle.textContent = "Compare npm releases";
      el.pageLead.textContent = "Check advisories, licenses and deprecation without running package code.";
      updateComparisonMode();
      if (refreshSaved) void loadComparisons();
    } else if (state.activeScan) {
      updateScanHeader(state.activeScan);
    }

    renderHistory();
  }

  function updateScanHeader(scan) {
    el.pageTitle.textContent = scan.target_name || "Audit report";
    // Concise subtitle: npm · package.json · 2h ago (no duplicate dependency count)
    const parts = [
      scan.ecosystem || "manifest",
      scan.manifest_filename || "manifest",
      formatRelativeAuditTime(scan.completed_at || scan.created_at),
    ].filter(Boolean);
    el.pageLead.textContent = parts.join(" · ");

    if (scan.status === "failed") {
      setHeaderStatus("error", "Failed");
    } else if (scan.status === "running" || scan.status === "queued") {
      setHeaderStatus("warning", "Scanning");
    } else {
      setHeaderStatus(state.demoMode ? "quiet" : "live", state.demoMode ? "Sample data" : "Ready");
    }
  }

  function openNewAuditComposer(prefillScan = null) {
    showFormError("");
    if (prefillScan) {
      if (prefillScan.source_type === "github_repo" && prefillScan.repo_url) {
        setInputMode("repo");
        el.repoUrlInput.value = prefillScan.repo_url;
      } else {
        setInputMode("manifest");
        el.manifestTextarea.value = prefillScan.manifest_text || "";
        updateManifestSummary();
        el.ecosystemSelect.value = prefillScan.ecosystem || "auto";
        state.manifestFilename = prefillScan.manifest_filename || null;
      }
      el.deepSandboxCheckbox.checked = prefillScan.deep_sandbox_audit !== false;
    } else {
      setInputMode("manifest");
      el.manifestTextarea.value = "";
      updateManifestSummary();
      el.repoUrlInput.value = "";
      el.ecosystemSelect.value = "auto";
      state.manifestFilename = null;
      el.deepSandboxCheckbox.checked = true;
    }
    showScreen("composer");
    if (state.mode === "repo") {
      el.repoUrlInput.focus();
    } else {
      el.manifestTextarea.focus();
    }
  }

  // --- Dialog Light-Dismiss Fallback ---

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

  // --- Sortable Table ---

  function sortTableByButton(button, order) {
    const th = button.closest("th");
    if (!th) return;
    const direction = order || (th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending");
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

    for (const row of rows) {
      if (typeof el.depTableBody.moveBefore === "function") {
        el.depTableBody.moveBefore(row, null);
      } else {
        el.depTableBody.appendChild(row);
      }
    }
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

  // --- Safe Markdown Renderer ---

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
    return out.join("\n") || '<p class="muted">No executive summary generated.</p>';
  }

  // --- Composer & Mode Switching ---

  function setInputMode(mode) {
    state.mode = mode;
    const isManifest = mode === "manifest";
    el.modeManifestBtn.classList.toggle("active", isManifest);
    el.modeManifestBtn.setAttribute("aria-selected", String(isManifest));
    el.modeRepoBtn.classList.toggle("active", !isManifest);
    el.modeRepoBtn.setAttribute("aria-selected", String(!isManifest));
    el.manifestInputGroup.classList.toggle("is-hidden", !isManifest);
    el.repoInputGroup.classList.toggle("is-hidden", isManifest);
  }

  function showFormError(message) {
    if (!message) {
      el.formError.classList.add("is-hidden");
      el.formError.textContent = "";
      if (el.globalError) {
        el.globalError.classList.add("is-hidden");
        el.globalError.textContent = "";
      }
      return;
    }
    if (state.screen === "composer") {
      el.formError.textContent = message;
      el.formError.classList.remove("is-hidden");
      if (el.globalError) {
        el.globalError.classList.add("is-hidden");
        el.globalError.textContent = "";
      }
    } else {
      el.formError.classList.add("is-hidden");
      el.formError.textContent = "";
      if (el.globalError) {
        el.globalError.textContent = message;
        el.globalError.classList.remove("is-hidden");
      }
    }
  }

  function updateManifestSummary() {
    const source = el.manifestTextarea.value.trim();
    const summary = $("manifest-summary");
    summary.textContent = "";
    if (!source) return;
    const lines = source.split(/\r?\n/);
    if (source.startsWith("{")) {
      try {
        const pkg = JSON.parse(source);
        const groups = [["dependencies","direct"],["devDependencies","dev"],["peerDependencies","peer"],["optionalDependencies","optional"]];
        const counts = groups.map(([field]) => Object.keys(pkg[field] || {}).length);
        const total = counts.reduce((a,b) => a+b, 0);
        if (total) {
          groups.forEach(([,label], i) => {
            const entry = document.createElement("span");
            entry.textContent = `${counts[i]} ${label}`;
            entry.style.setProperty("--share", `${100 * counts[i] / total}%`);
            summary.append(entry);
          });
          return;
        }
      } catch {
        summary.textContent = "Incomplete JSON. Check brackets and commas.";
        return;
      }
    }
    summary.textContent = `${lines.length} lines · ${new Blob([source]).size.toLocaleString()} bytes`;
  }

  el.manifestTextarea.addEventListener("input", updateManifestSummary);

  function renderPresets() {
    el.presetChips.innerHTML = "";
    for (const preset of state.presets) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "b3-btn b3-btn-raised";
      btn.dataset.size = "xs";
      btn.textContent = preset.title;
      btn.title = preset.summary;
      btn.addEventListener("click", () => {
        setInputMode("manifest");
        el.manifestTextarea.value = preset.manifest_text;
        updateManifestSummary();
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
      empty.textContent = "No saved audits";
      el.historyList.appendChild(empty);
      return;
    }

    for (const s of state.scans) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "b3-nav-item history-item";
      const isSelected = state.screen === "scan" && state.activeScan && state.activeScan.id === s.id;
      if (isSelected) {
        btn.classList.add("active");
        btn.setAttribute("aria-current", "page");
      }

      const topRow = document.createElement("div");
      topRow.className = "history-row";
      const name = document.createElement("span");
      name.className = "history-name";
      name.textContent = s.target_name || "Untitled audit";

      const badge = document.createElement("span");
      const sev = s.status === "failed" ? "critical" : s.severity || "unknown";
      badge.className = "b3-pill history-score";
      badge.dataset.tone = severityTone(sev);
      badge.textContent = s.status === "completed" ? `${Math.round(s.risk_score)}` : capitalize(s.status);
      topRow.append(name, badge);

      const meta = document.createElement("div");
      meta.className = "history-meta";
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

  // --- Live Audit Stream ---

  // Only pass fixed tool labels and aggregate counts to the activity dock.
  // Replayed SSE events and polling snapshots can contain the same stage.
  function startActivity(title, mode) {
    const run = window.B3Activity?.start({ title, mode });
    const seen = new Set();
    let ended = false;
    let partial = false;
    return {
      mode,
      log(tool, label, tone = "info", detail = "") {
        const key = tool + "/" + label;
        if (ended || seen.has(key)) return;
        seen.add(key);
        if (tone === "warning") partial = true;
        run?.log(tool, label, { tone, detail });
      },
      end(label, tone) {
        if (ended) return;
        ended = true;
        run?.end(label, { tone: tone || (partial ? "warning" : "success") });
      },
    };
  }

  const scanStages = new Map([
    ["queued", ["Queue", "Audit queued"]],
    ["fetch_repo", ["GitHub", "Fetching dependency manifest"]],
    ["deps_dev_packages", ["deps.dev", "Looking up package versions", "Loading sample package data"]],
    ["deps_dev_transitive", ["deps.dev", "Checking transitive dependencies"]],
    ["deps_dev_advisories", ["deps.dev", "Looking up advisories"]],
    ["deps_dev_scorecards", ["deps.dev", "Checking project scorecards"]],
    ["sandbox_audit", ["Sandbox", "Running isolated static checks"]],
    ["synthesize", ["Inference", "Preparing the risk summary", "Building the sample report"]],
  ]);

  function sandboxProgress(activity, result) {
    if (!result) return;
    if (result.status === "completed_demo") {
      activity.log("Checks", "Static checks ran locally", "success");
      return;
    }
    if (result.status === "completed") activity.log("Sandbox", "Static checks complete", "success");
    if (result.status === "error") activity.log("Sandbox", "Static checks unavailable", "warning");
    if (result.deleted === false) activity.log("Sandbox", "Cleanup unconfirmed", "warning");
    if (result.deleted === true) activity.log("Sandbox", "Released workspace", "success");
  }

  function closeStream() {
    state.scanRequest = null;
    state.scanActivity?.end("Tracking paused", "warning");
    state.scanActivity = null;
    setBusyRunning(false);
    if (state.activeEventSource) {
      state.activeEventSource.close();
      state.activeEventSource = null;
    }
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function resetTimeline(target) {
    el.timelineSection.classList.remove("is-hidden");
    if (el.timelineDot) {
      el.timelineDot.className = "b3-live-dot is-running";
    }
    el.timelineHeading.textContent = `Auditing ${target}…`;
    el.timelineStageLabel.textContent = "In progress";
    setHeaderStatus("warning", "Scanning");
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

  function setBusyRunning(running) {
    el.runScanBtn.disabled = running;
    el.rescanBtn.disabled = running;
    const runLabel = el.runScanBtn.querySelector("span");
    if (runLabel) runLabel.textContent = running ? "Running audit…" : "Run security audit";
    const rescanLabel = el.rescanBtn.querySelector("span");
    if (rescanLabel) rescanLabel.textContent = running ? "Scanning…" : "Re-scan";
  }

  function openScanStream(scanId, target, activity) {
    state.scanActivity = activity;
    setBusyRunning(true);
    resetTimeline(target);
    const es = new EventSource(`./api/scans/${encodeURIComponent(scanId)}/stream`);
    state.activeEventSource = es;
    let settled = false;

    const current = () => !settled && state.activeEventSource === es;
    const finishCompleted = (scan) => {
      if (!current() || scan?.status !== "completed") return;
      settled = true;
      sandboxProgress(activity, scan.sandbox_audit);
      if (scan.synthesis_error) activity.log("Report", "Using the rule-based summary", "warning");
      if (scan.sbom) activity.log("SBOM", "Saved dependency inventory", "success");
      activity.end("Audit ready");
      for (const li of el.stageRail.querySelectorAll("li")) {
        li.classList.remove("is-active");
        li.classList.add("is-done");
      }
      if (el.timelineDot) {
        el.timelineDot.className = "b3-live-dot is-done";
      }
      el.timelineStageLabel.textContent = "Completed";
      appendLog("Audit complete.");
      closeStream();
      renderScan(scan, { keepTimeline: true });
      refreshHistory();
      setTimeout(() => {
        if (state.scanActivity || state.activeScan?.id !== scanId) return;
        el.timelineSection.classList.add("is-hidden");
      }, 900);
    };

    const finishFailed = (errText) => {
      if (!current()) return;
      settled = true;
      activity.end("Audit failed", "error");
      if (el.timelineDot) {
        el.timelineDot.className = "b3-live-dot is-error";
      }
      for (const li of el.stageRail.querySelectorAll("li")) {
        li.classList.remove("is-active");
      }
      el.timelineStageLabel.textContent = "Failed";
      setHeaderStatus("error", "Failed");
      appendLog(`Error: ${errText}`);
      showFormError(errText);
      closeStream();
      refreshHistory();
    };

    es.addEventListener("stage", (ev) => {
      if (!current()) return;
      const msg = JSON.parse(ev.data);
      const data = msg.data || {};
      if (scanStages.has(data.stage)) {
        const [tool, label, sample] = scanStages.get(data.stage);
        if (activity.mode === "demo" && sample) activity.log("Sample", sample);
        else activity.log(tool, label);
        markStage(data.stage);
      }
      if (data.message) appendLog(data.message);
    });

    es.addEventListener("parsed", (ev) => {
      if (!current()) return;
      const msg = JSON.parse(ev.data);
      const d = msg.data || {};
      markStage("parsed");
      const detail = Number.isSafeInteger(d.direct_dependencies) ? d.direct_dependencies + " direct dependencies" : "";
      activity.log("Manifest", "Parsed dependencies", "success", detail);
      appendLog(
        `Parsed ${d.filename} (${d.ecosystem}): ${d.direct_dependencies} direct dependencies, ${d.scripts_count} scripts.`
      );
    });

    es.addEventListener("package_checked", (ev) => {
      if (!current()) return;
      const msg = JSON.parse(ev.data);
      const d = msg.data || {};
      activity.log("Packages", "Reviewing package results");
      const advNote = d.advisories_count ? ` (${d.advisories_count} advisories)` : "";
      appendLog(`Checked ${d.name}@${d.version || "?"} (latest: ${d.latest || "?"})${advNote}`);
    });

    es.addEventListener("sandbox_complete", (ev) => {
      if (!current()) return;
      const msg = JSON.parse(ev.data);
      const d = msg.data || {};
      sandboxProgress(activity, d);
      if (d.status !== "completed") {
        appendLog("Isolated static check unavailable.");
        return;
      }
      const count = d.findings_count ?? 0;
      appendLog(`Isolated microVM static check finished (${count} finding${count === 1 ? "" : "s"}).`);
    });

    es.addEventListener("completed", (ev) => {
      if (!current()) return;
      const msg = JSON.parse(ev.data);
      finishCompleted(msg.data && msg.data.scan);
    });

    es.addEventListener("error", (ev) => {
      if (!current()) return;
      if (!ev.data) {
        es.close();
        activity.log("Updates", "Checking progress by polling");
      } else {
        try {
          const msg = JSON.parse(ev.data);
          finishFailed((msg.data && msg.data.message) || "Audit failed.");
        } catch (_err) {
          finishFailed("Audit failed with an unexpected error.");
        }
      }
    });

    // Polling fallback guarantees live updates behind SSE-buffering proxies.
    let polling = false;
    let failures = 0;
    state.pollTimer = setInterval(async () => {
      if (!current() || polling) return;
      polling = true;
      try {
        const data = await apiJson(`./api/scans/${encodeURIComponent(scanId)}`);
        const scan = data && data.scan;
        if (!current()) return;
        if (!scan) throw new Error();
        failures = 0;
        if (scan.status === "completed") {
          finishCompleted(scan);
        } else if (scan.status === "failed") {
          finishFailed(scan.error_message || "Audit failed.");
        }
      } catch (_err) {
        if (current() && es.readyState !== EventSource.OPEN && ++failures >= 5) {
          activity.end("Updates unavailable", "warning");
          closeStream();
          setHeaderStatus("warning", "Updates paused");
          el.timelineSection.classList.add("is-hidden");
          showFormError("Reopen the audit to check its status.");
        }
      } finally {
        polling = false;
      }
    }, 750);
  }

  // --- Render Completed or Failed Scan ---

  function renderScan(scan, { keepTimeline = false } = {}) {
    if (state.activeScan?.id !== scan.id) {
      state.searchQuery = el.pkgSearchInput.value = "";
      state.severityFilter = el.severityFilterSelect.value = "all";
      setView("matrix");
    }
    $("affected").textContent = "—";
    $("audited").textContent = "";
    state.activeScan = scan;
    showScreen("scan", { keepTimeline });

    const isFailed = scan.status === "failed";

    // Exports
    el.downloadSbomLink.href = isFailed ? "#" : `./api/scans/${encodeURIComponent(scan.id)}/sbom.json`;
    el.downloadMdLink.href = isFailed ? "#" : `./api/scans/${encodeURIComponent(scan.id)}/report.md`;
    el.downloadSbomLink.classList.toggle("is-hidden", isFailed);
    el.downloadMdLink.classList.toggle("is-hidden", isFailed);

    if (el.failedScanBanner) {
      if (isFailed) {
        el.failedScanBanner.textContent = `Audit failed for '${scan.target_name || "target"}': ${scan.error_message || "Unknown error"}`;
        el.failedScanBanner.classList.remove("is-hidden");
      } else {
        el.failedScanBanner.classList.add("is-hidden");
        el.failedScanBanner.textContent = "";
      }
    }

    if (isFailed) {
      el.kpiRiskScore.textContent = "—";
      el.kpiSeverityBadge.className = "b3-pill";
      el.kpiSeverityBadge.dataset.tone = "error";
      el.kpiSeverityBadge.innerHTML = `${ICONS.shieldAlert}<span>Failed</span>`;
      el.kpiTargetMeta.textContent = "Audit failed before scoring completed";

      el.kpiCvesTotal.textContent = "—";
      el.sevBar.innerHTML = "";
      el.sevCounts.textContent = "Audit did not complete";
      updateSeverityFilterOptions({ critical: 0, high: 0, medium: 0, low: 0, clean: 0 });

      el.kpiScorecard.textContent = "—";
      el.kpiScorecardDenom.classList.add("is-hidden");
      el.kpiScorecardSub.textContent = "Not evaluated";

      const sbx = scan.sandbox_audit;
      if (sbx && sbx.status === "error") {
        el.kpiSandboxFindings.textContent = "Error";
        el.kpiSandboxSub.textContent = "Isolated microVM check failed";
      } else {
        el.kpiSandboxFindings.textContent = "Not run";
        el.kpiSandboxSub.textContent = "Audit stopped before sandbox check";
      }

      el.sbomDiffBanner.classList.add("is-hidden");
      renderMatrix(scan);
      renderReportAndDiff(scan);
      renderSandboxAndTrace(scan);
      renderHistory();
      return;
    }

    // KPI 1: Risk Score
    const risk = Math.round(Number(scan.risk_score || 0));
    const rows = scan.packages || [];
    const counts = {critical:0, high:0, medium:0, low:0, clean:0, unknown:0};
    const affected = new Set();
    for (const pkg of rows) {
      const tier = packageTier(pkg);
      counts[tier]++;
      if (pkg.advisories?.length && tier !== "unknown") affected.add(pkg.name);
    }
    const unverified = counts.unknown + Math.max(0, (scan.total_packages || 0) - rows.length);
    const incomplete = !rows.length || unverified > 0 || scan.risk_score == null;
    const sev = incomplete && (!scan.severity || scan.severity === "clean") ? "unknown" : scan.severity;
    el.kpiRiskScore.textContent = sev === "unknown" ? "—" : String(risk);
    el.kpiSeverityBadge.className = "b3-pill";
    el.kpiSeverityBadge.dataset.tone = severityTone(sev);
    el.kpiSeverityBadge.innerHTML = `${severityIcon(sev)}<span>${escapeHtml(formatSeverityLabel(sev))}</span>`;
    el.kpiTargetMeta.textContent = `${scan.total_packages || 0} packages · ${scan.direct_count || 0} direct · ${scan.transitive_count || 0} transitive`;

    const packages = new Set(rows.map(p => p.name));
    $("affected").textContent = !rows.length || (!affected.size && incomplete) ? "—" : String(affected.size);
    $("audited").textContent = rows.length ? `of ${packages.size}` : "";
    el.kpiCvesTotal.textContent = [
      scan.advisory_count == null || !rows.length ? "Count unavailable" :
        `${scan.advisory_count} unique ${scan.advisory_count === 1 ? "advisory" : "advisories"}`,
      unverified ? `${unverified} unverified` : ""
    ].filter(Boolean).join(" · ");
    el.sevBar.replaceChildren();
    const peak = Math.max(...Object.values(counts), 1);
    for (const [tier, count] of Object.entries(counts)) {
      if (!count) continue;
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.tier = tier;
      button.className = "sev-seg";
      button.innerHTML = `<span>${formatSeverityLabel(tier)}</span><b>${count}</b><i aria-hidden="true"></i>`;
      button.style.setProperty("--share", `${100 * count / peak}%`);
      button.addEventListener("click", () => setSeverityFilter(state.severityFilter === tier ? "all" : tier));
      el.sevBar.appendChild(button);
    }
    updateSeverityFilterOptions(counts);

    // KPI 3: OpenSSF Scorecard
    if (typeof scan.avg_scorecard === "number") {
      el.kpiScorecard.textContent = scan.avg_scorecard.toFixed(1);
      el.kpiScorecardDenom.classList.remove("is-hidden");
      el.kpiScorecardSub.textContent =
        scan.avg_scorecard >= 7
          ? "Strong maintainer posture"
          : scan.avg_scorecard >= 5
          ? "Moderate hygiene"
          : "Weak maintainer posture";
    } else {
      el.kpiScorecard.textContent = "—";
      el.kpiScorecardDenom.classList.add("is-hidden");
      el.kpiScorecardSub.textContent = "No source repos scored";
    }

    // KPI 4: Sandbox Audit
    const sbx = scan.sandbox_audit;
    if (sbx && ["completed", "completed_demo"].includes(sbx.status)) {
      const fc = sbx.findings_count ?? (sbx.findings ? sbx.findings.length : 0);
      el.kpiSandboxFindings.textContent = fc === 0 ? "Passed" : `${fc} finding${fc === 1 ? "" : "s"}`;
      el.kpiSandboxSub.textContent =
        fc === 0
          ? "No script findings"
          : "Review the findings";
    } else if (sbx && sbx.status === "error") {
      el.kpiSandboxFindings.textContent = "Error";
      el.kpiSandboxSub.textContent = "Isolated microVM check failed";
    } else {
      el.kpiSandboxFindings.textContent = "Skipped";
      el.kpiSandboxSub.textContent = "Static microVM check disabled";
    }

    // SBOM Diff Banner
    if (scan.diff) {
      const d = scan.diff;
      const deltaStr =
        typeof d.risk_delta === "number"
          ? `${d.risk_delta > 0 ? "+" : ""}${d.risk_delta.toFixed(1)} risk score`
          : "compared";
      el.sbomDiffBanner.innerHTML = "";
      const left = document.createElement("div");
      left.innerHTML = `<strong>Changes since previous audit</strong> · <span class="tabular-nums">${escapeHtml(deltaStr)}</span>`;
      const right = document.createElement("div");
      right.className = "muted tabular-nums";
      right.textContent = `+${(d.added || []).length} added · -${(d.removed || []).length} removed · ${(d.version_changed || []).length} updated · +${(d.new_advisories || []).length} new advisories · -${(d.resolved_advisories || []).length} resolved`;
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

  function updateSeverityFilterOptions(counts) {
    const labels = {
      all: "All severities",
      critical: `Critical (${counts.critical || 0})`,
      high: `High (${counts.high || 0})`,
      medium: `Medium (${counts.medium || 0})`,
      low: `Low (${counts.low || 0})`,
      clean: `Clean (${counts.clean || 0})`,
      unknown: `Unverified (${counts.unknown || 0})`,
    };
    B3UI.setOptions(el.severityFilterSelect,
      Object.entries(labels).map(([value, label]) => ({ value, label })), state.severityFilter);
  }

  function renderMatrix(scan) {
    const packages = scan.packages || [];
    const q = state.searchQuery.trim().toLowerCase();
    const filtered = packages.filter((pkg) => {
      if (state.severityFilter !== "all" && packageTier(pkg) !== state.severityFilter) return false;
      if (q) {
        const hay = [
          pkg.name,
          pkg.relation === "INDIRECT" ? "transitive" : "direct",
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

    for (const button of el.sevBar.children) {
      button.setAttribute("aria-pressed", String(button.dataset.tier === state.severityFilter));
    }
    el.sevCounts.textContent = `${filtered.length} of ${packages.length} shown`;
    el.depTableBody.innerHTML = "";
    el.matrixEmptyState.textContent =
      scan.status === "failed"
        ? "Audit failed before dependency analysis completed."
        : "No dependencies match the current filter.";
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

      // Col 1: Package (semibold name + quiet unboxed 11px sub-tag; Deprecated only if deprecated)
      const thPkg = document.createElement("th");
      thPkg.scope = "row";
      thPkg.dataset.value = pkg.name;
      const nameRow = document.createElement("div");
      nameRow.className = "pkg-name-row";
      const nameSpan = document.createElement("span");
      nameSpan.className = "mono pkg-name";
      nameSpan.textContent = pkg.name;
      const rel = document.createElement("span");
      rel.className = "rel-sub";
      rel.textContent = pkg.relation === "INDIRECT" ? "transitive" : "direct";
      nameRow.append(nameSpan, rel);
      if (pkg.is_deprecated) {
        const depNote = document.createElement("span");
        depNote.className = "tag-deprecated";
        depNote.textContent = "Deprecated";
        nameRow.appendChild(depNote);
      }
      thPkg.appendChild(nameRow);

      // Col 2: Current -> Latest
      const tdVer = document.createElement("td");
      tdVer.className = "mono version-cell";
      const curr = pkg.resolved_version || "—";
      const latest = pkg.latest_version || "—";
      tdVer.dataset.value = curr;
      tdVer.textContent = packageTier(pkg) === "unknown" ? "Unverified" : curr;
      const tdLatest = document.createElement("td");
      tdLatest.className = "mono latest";
      tdLatest.dataset.value = latest;
      tdLatest.textContent = latest;
      tdLatest.title = "Published version. Check the advisory for a confirmed fix.";

      // Col 3: Advisories (crisp tabular-nums text, NO heavy bordered pill)
      const advs = pkg.advisories || [];
      const tdAdv = document.createElement("td");
      tdAdv.dataset.value = String(advs.length);
      const advSpan = document.createElement("span");
      if (advs.length) {
        const maxCvss = Math.max(
          0,
          ...advs.map((a) => (typeof a.cvss3_score === "number" ? a.cvss3_score : 0))
        );
        const cls = maxCvss >= 9 ? "is-critical" : maxCvss >= 7 ? "is-high" : "is-medium";
        advSpan.className = B3UI.cn("cve-text", cls);
        advSpan.textContent =
          maxCvss > 0
            ? `${advs.length} · CVSS ${maxCvss.toFixed(1)}`
            : `${advs.length} ${advs.length === 1 ? "advisory" : "advisories"}`;
      } else {
        advSpan.className = "cve-text is-zero";
        advSpan.textContent = packageTier(pkg) === "unknown" ? "—" : "0";
      }
      tdAdv.appendChild(advSpan);

      // Col 4: OpenSSF Scorecard (crisp 6.2 + slim 4px bar)
      const tdSc = document.createElement("td");
      tdSc.dataset.value = typeof pkg.scorecard_score === "number" ? String(pkg.scorecard_score) : "-1";
      if (typeof pkg.scorecard_score === "number") {
        const wrap = document.createElement("div");
        wrap.className = "scorecard-chip";
        const val = document.createElement("span");
        val.className = "scorecard-val";
        val.textContent = pkg.scorecard_score.toFixed(1);
        const bar = document.createElement("span");
        bar.className = "scorecard-bar";
        const fill = document.createElement("span");
        fill.className = "scorecard-fill";
        fill.style.width = `${Math.max(0, Math.min(100, pkg.scorecard_score * 10))}%`;
        fill.style.background =
          pkg.scorecard_score >= 7
            ? "var(--hp4-live)"
            : pkg.scorecard_score >= 4.5
            ? "var(--hp4-warm)"
            : "var(--hp4-red-500)";
        bar.appendChild(fill);
        wrap.append(val, bar);
        tdSc.appendChild(wrap);
      } else {
        tdSc.className = "faint";
        tdSc.textContent = "—";
      }

      // Col 5: License (quiet text, zero extra pill)
      const tdLic = document.createElement("td");
      const lics = (pkg.licenses || []).join(", ") || "—";
      tdLic.dataset.value = lics;
      const hasLicFlag = (pkg.flags || []).some((f) => String(f).startsWith("license:"));
      const licSpan = document.createElement("span");
      licSpan.className = hasLicFlag ? "lic-warn" : lics === "—" ? "faint" : "muted";
      licSpan.textContent = lics;
      tdLic.appendChild(licSpan);

      // Col 6: Sandbox (clean green ✓ icon ONLY — drop repeated word "Pass")
      const tdSbx = document.createElement("td");
      tdSbx.className = "sandbox-cell";
      const sbxFindings = pkg.sandbox_findings || [];
      if (sbxFindings.length) {
        const tag = document.createElement("span");
        tag.className = "sandbox-status is-flagged";
        tag.innerHTML = `${ICONS.triangleAlert}<span>${sbxFindings.length}</span>`;
        tag.title = `${sbxFindings.length} sandbox finding${sbxFindings.length === 1 ? "" : "s"}`;
        tdSbx.appendChild(tag);
      } else if (["completed", "completed_demo"].includes(scan.sandbox_audit?.status)) {
        const icon = document.createElement("span");
        icon.className = "sandbox-check";
        icon.setAttribute("role", "img");
        icon.setAttribute("aria-label", "Sandbox audit passed");
        icon.title = "Sandbox audit passed";
        icon.innerHTML = ICONS.check;
        tdSbx.appendChild(icon);
      } else {
        const dash = document.createElement("span");
        dash.className = "faint";
        dash.textContent = "—";
        tdSbx.appendChild(dash);
      }

      // Col 7: Risk (the ONLY colored .b3-pill per row for instantaneous visual scanning)
      const tdRisk = document.createElement("td");
      tdRisk.dataset.value = String(pkg.risk_score || 0);
      const sevLevel = packageTier(pkg);
      const sevBadge = document.createElement("span");
      sevBadge.className = "b3-pill tabular-nums";
      sevBadge.dataset.tone = severityTone(sevLevel);
      sevBadge.innerHTML = `${severityIcon(sevLevel)}<span>${escapeHtml(formatSeverityLabel(sevLevel))} · ${Number(pkg.risk_score || 0).toFixed(0)}</span>`;
      if (sevLevel === "unknown") sevBadge.textContent = "Unverified";
      tdRisk.appendChild(sevBadge);

      tr.append(thPkg, tdVer, tdLatest, tdAdv, tdSc, tdLic, tdSbx, tdRisk);
      el.depTableBody.appendChild(tr);
    }
    const current = el.depTable.querySelector("th[aria-sort]");
    if (current) sortTableByButton(current.querySelector("button"), current.getAttribute("aria-sort"));
  }

  function renderReportAndDiff(scan) {
    if (scan.synthesis_error) {
      el.synthesisErrorBanner.textContent = `Report generation notice: ${scan.synthesis_error}`;
      el.synthesisErrorBanner.classList.remove("is-hidden");
    } else {
      el.synthesisErrorBanner.classList.add("is-hidden");
    }
    el.executiveReportBody.innerHTML =
      scan.status === "failed" && !scan.executive_report
        ? '<p class="muted">Audit failed before an executive summary could be generated.</p>'
        : renderSafeMarkdown(scan.executive_report || "");

    const diffText =
      scan.upgrade_diff ||
      (scan.status === "failed" ? "# Audit failed — no upgrade diff generated." : "# No upgrade diff generated.");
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
      el.sandboxMetaBadge.dataset.tone = "quiet";
      el.sandboxMetaBadge.textContent = scan.status === "failed" ? "Not run" : "Disabled";
      const note = document.createElement("div");
      note.className = "b3-well";
      note.textContent =
        scan.status === "failed"
          ? "Audit failed before isolated microVM static inspection ran."
          : "Isolated microVM static audit was skipped for this scan.";
      el.sandboxFindingsList.appendChild(note);
    } else {
      const fc = sbx.findings_count ?? (sbx.findings ? sbx.findings.length : 0);
      el.sandboxMetaBadge.dataset.tone = sbx.status === "error" ? "error" : fc > 0 ? "warning" : "success";
      el.sandboxMetaBadge.innerHTML = `${sbx.status === "error" || fc > 0 ? ICONS.triangleAlert : ICONS.circleCheck}<span>${sbx.status === "error" ? "Failed" : fc > 0 ? `${fc} finding${fc === 1 ? "" : "s"}` : "All checks passed"}</span>`;

      const lifecycleLabel = sbx.deleted
        ? "Ephemeral cleanup verified"
        : !sbx.sandbox_id
        ? sbx.status === "skipped"
          ? "Skipped"
          : "Not created"
        : "Pending cleanup";
      const provItems = [
        ["Environment", "Isolated microVM"],
        ["Network access", "Blocked (offline)"],
        ["Duration", `${Math.round(sbx.duration_ms || 0)} ms`],
        ["Lifecycle", lifecycleLabel],
      ];
      for (const [k, v] of provItems) {
        const cell = document.createElement("div");
        cell.className = "prov-cell";
        const kEl = document.createElement("span");
        kEl.className = "b3-label";
        kEl.textContent = k;
        const vEl = document.createElement("span");
        vEl.className = "prov-value";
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
          const sevLevel = f.severity || "medium";
          const badge = document.createElement("span");
          badge.className = "b3-pill";
          badge.dataset.tone = severityTone(sevLevel);
          badge.innerHTML = `${severityIcon(sevLevel)}<span>${escapeHtml(formatSeverityLabel(sevLevel))}</span>`;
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

    // Execution Trace
    const trace = scan.trace || [];
    el.traceCountBadge.textContent = `${trace.length} step${trace.length === 1 ? "" : "s"}`;
    el.traceList.innerHTML = "";
    if (!trace.length) {
      const empty = document.createElement("div");
      empty.className = "trace-row muted";
      empty.textContent = "No trace entries recorded.";
      el.traceList.appendChild(empty);
      return;
    }
    const OK_TRACE_STATUSES = new Set([
      "",
      "ok",
      "completed",
      "created",
      "deleted",
      "http_200",
      "demo_fixture",
      "demo_mode",
    ]);
    for (const item of trace) {
      const row = document.createElement("div");
      row.className = "trace-row";
      const left = document.createElement("div");
      left.className = "trace-left";
      const isOk = OK_TRACE_STATUSES.has(String(item.status || "").toLowerCase());
      const iconWrap = document.createElement("span");
      iconWrap.className = B3UI.cn("sandbox-status", isOk ? "is-pass" : "is-flagged");
      iconWrap.innerHTML = isOk ? ICONS.circleCheck : ICONS.triangleAlert;
      const label = document.createElement("span");
      const detail = item.target || item.endpoint || "";
      label.innerHTML = `<strong>${escapeHtml(humanizeStep(item.step))}</strong>${detail ? ` <span class="muted mono">${escapeHtml(detail)}</span>` : ""}`;
      left.append(iconWrap, label);

      const right = document.createElement("div");
      right.className = "trace-right";
      const dur = typeof item.duration_ms === "number" ? `${Math.round(item.duration_ms)} ms` : "";
      right.textContent = [capitalize(item.status || "ok"), dur].filter(Boolean).join(" · ");
      row.append(left, right);
      el.traceList.appendChild(row);
    }
  }

  // --- Package Inspector Modal Drawer ---

  function openPackageDrawer(pkg) {
    const unverified = packageTier(pkg) === "unknown";
    const relLabel = pkg.relation === "INDIRECT" ? "Transitive dependency" : "Direct dependency";
    el.detailDialogEyebrow.textContent = `${pkg.ecosystem} · ${relLabel} · ${pkg.section || "dependencies"}`;
    el.detailDialogTitle.textContent = `${pkg.name}@${pkg.resolved_version || pkg.spec || "?"}`;
    el.detailDialogBody.innerHTML = "";

    // Overview
    const overview = document.createElement("div");
    overview.className = "drawer-section";
    const summaryGrid = document.createElement("div");
    summaryGrid.className = "drawer-grid";
    const metaRows = [
      ["Risk & severity", packageTier(pkg) === "unknown" ? "Unable to verify requested version" : `${Number(pkg.risk_score || 0).toFixed(0)} / 100 · ${formatSeverityLabel(pkg.severity)}`],
      [unverified ? "Requested version" : "Checked → latest release", unverified ? pkg.spec || "—" : `${pkg.resolved_version} → ${pkg.latest_version || "—"}`],
      ["Licenses", (pkg.licenses || []).join(", ") || "Unknown"],
      ["Dependency graph", `${pkg.direct_deps_count || 0} direct · ${pkg.indirect_deps_count || 0} transitive`],
    ];
    for (const [k, v] of metaRows) {
      const cell = document.createElement("div");
      cell.className = "prov-cell";
      cell.innerHTML = `<span class="b3-label">${escapeHtml(k)}</span><span class="prov-value">${escapeHtml(v)}</span>`;
      summaryGrid.appendChild(cell);
    }
    overview.appendChild(summaryGrid);
    if (pkg.ecosystem === "npm" && !unverified && pkg.resolved_version) {
      const compare = document.createElement("button");
      compare.type = "button";
      compare.className = "b3-btn b3-btn-raised";
      compare.id = "compare-package";
      compare.textContent = "Compare this release";
      compare.addEventListener("click", () => {
        el.detailDialog.close();
        showScreen("routine");
        setCompareInput(`${pkg.name}@${pkg.resolved_version}`);
      });
      overview.appendChild(compare);
    }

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
        a.className = "cve-link";
        a.textContent = "Source repository ↗";
        links.appendChild(a);
      }
      if (safeHref(pkg.homepage)) {
        const a = document.createElement("a");
        a.href = safeHref(pkg.homepage);
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.className = "cve-link";
        a.textContent = "Homepage ↗";
        links.appendChild(a);
      }
      overview.appendChild(links);
    }
    el.detailDialogBody.appendChild(overview);

    // Advisories
    const advSec = document.createElement("div");
    advSec.className = "drawer-section";
    const advHead = document.createElement("h3");
    advHead.className = "subhead-title";
    advHead.textContent = `Security advisories (${(pkg.advisories || []).length})`;
    advSec.appendChild(advHead);

    if (unverified) {
      advHead.textContent = "Advisory coverage unavailable";
      const note = document.createElement("p");
      note.textContent = "The lookup did not verify the requested version. Its advisory status is unknown.";
      advSec.appendChild(note);
    } else if (!(pkg.advisories || []).length) {
      const none = document.createElement("div");
      none.className = "muted";
      none.textContent = "No known advisories for this version.";
      advSec.appendChild(none);
    } else {
      for (const adv of pkg.advisories) {
        const card = document.createElement("div");
        card.className = "cve-card";
        const top = document.createElement("div");
        top.className = "finding-head";
        const link = document.createElement("a");
        link.className = "cve-link mono";
        link.href = safeHref(adv.url) || `https://osv.dev/vulnerability/${encodeURIComponent(adv.id)}`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = adv.id;
        const cvss = typeof adv.cvss3_score === "number" ? adv.cvss3_score : null;
        const sevLevel = cvss >= 9 ? "critical" : cvss >= 7 ? "high" : "medium";
        const badge = document.createElement("span");
        badge.className = "b3-pill tabular-nums";
        badge.dataset.tone = severityTone(sevLevel);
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
        advSec.appendChild(card);
      }
    }
    el.detailDialogBody.appendChild(advSec);

    // Sandbox findings
    if ((pkg.sandbox_findings || []).length) {
      const sSec = document.createElement("div");
      sSec.className = "drawer-section";
      const sHead = document.createElement("h3");
      sHead.className = "subhead-title";
      sHead.textContent = "Sandbox findings";
      sSec.appendChild(sHead);
      for (const f of pkg.sandbox_findings) {
        const box = document.createElement("div");
        box.className = "finding-row";
        box.innerHTML = `<strong class="mono">${escapeHtml(f.rule)}</strong><div>${escapeHtml(f.message)}</div><div class="muted">${escapeHtml(f.remediation)}</div>`;
        sSec.appendChild(box);
      }
      el.detailDialogBody.appendChild(sSec);
    }

    // OpenSSF Scorecard
    const scSec = document.createElement("div");
    scSec.className = "drawer-section";
    const scHead = document.createElement("h3");
    scHead.className = "subhead-title";
    scHead.textContent =
      typeof pkg.scorecard_score === "number"
        ? `OpenSSF scorecard · ${pkg.scorecard_score.toFixed(1)} / 10`
        : "OpenSSF scorecard";
    scSec.appendChild(scHead);

    const checks = pkg.scorecard_checks || [];
    if (!checks.length) {
      const none = document.createElement("div");
      none.className = "muted";
      none.textContent = "No Scorecard breakdown available for this repository.";
      scSec.appendChild(none);
    } else {
      for (const chk of checks) {
        const row = document.createElement("div");
        row.className = "check-row";
        const name = document.createElement("span");
        name.className = "mono";
        name.textContent = chk.name;
        const score = document.createElement("span");
        score.className = "tabular-nums";
        score.textContent = chk.score === -1 || chk.score == null ? "—" : `${chk.score}/10`;
        const reason = document.createElement("span");
        reason.className = "muted";
        reason.textContent = chk.reason || "";
        row.append(name, score, reason);
        scSec.appendChild(row);
      }
    }
    el.detailDialogBody.appendChild(scSec);

    // Remediation
    const remSec = document.createElement("div");
    remSec.className = "drawer-section";
    const remHead = document.createElement("h3");
    remHead.className = "subhead-title";
    remHead.textContent = "Remediation";
    const remText = document.createElement("div");
    if (unverified) {
      remText.textContent = "Check the package name and version, then retry the audit.";
    } else if (pkg.is_deprecated) {
      remText.textContent = `Replace deprecated '${pkg.name}' with an actively maintained alternative and audit transitive consumers.`;
    } else if (pkg.latest_version && pkg.resolved_version !== pkg.latest_version) {
      remText.textContent = `Review the advisory ranges and compatibility before updating ${pkg.name}. The latest release is ${pkg.latest_version}.`;
    } else if (pkg.advisories?.length) {
      remText.textContent = "Check affected ranges and available fixes in the advisories above.";
    } else if (!pkg.pinned) {
      remText.textContent = `Pin '${pkg.name}' to an exact version (${pkg.resolved_version || pkg.latest_version || "latest"}) to prevent unexpected version drift.`;
    } else {
      remText.textContent = "The checked version matches the registry default. Re-scan to refresh advisory data.";
    }
    remSec.append(remHead, remText);
    el.detailDialogBody.appendChild(remSec);

    el.detailDialog.showModal();
  }

  // --- Views, Filters & Routine ---

  function setView(viewName, { focus = false } = {}) {
    state.activeView = viewName;
    const viewButtons = Array.from(el.auditViewTabs.querySelectorAll("[data-view]"));
    for (const btn of viewButtons) {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
      btn.tabIndex = active ? 0 : -1;
      if (active && focus) btn.focus();
    }
    for (const name of ["matrix", "sandbox", "report", "trace"]) {
      const pane = $(`view-${name}`);
      if (pane) pane.classList.toggle("is-hidden", name !== viewName);
    }
    el.matrixFilters.classList.toggle("is-hidden", viewName !== "matrix");
  }

  function setSeverityFilter(sev) {
    state.severityFilter = sev;
    el.severityFilterSelect.value = sev;
    if (state.activeScan) {
      setView("matrix");
      renderMatrix(state.activeScan);
    }
  }

  async function loadScan(scanId) {
    closeStream();
    const request = state.scanRequest = {};
    showFormError("");
    try {
      const data = await apiJson(`./api/scans/${encodeURIComponent(scanId)}`);
      const scan = data.scan;
      if (!scan || state.scanRequest !== request) return;
      if (scan.status === "queued" || scan.status === "running") {
        const activity = startActivity("Dependency audit", scan.demo_mode ? "demo" : "live");
        openScanStream(scan.id, scan.target_name, activity);
      } else {
        renderScan(scan);
      }
    } catch (err) {
      if (state.scanRequest === request) showFormError(err.message);
    }
  }

  async function startAuditPayload(payload) {
    if (state.scanActivity) return;
    closeStream();
    const activity = startActivity("Dependency audit", state.demoMode ? "demo" : "live");
    state.scanActivity = activity;
    activity.log("Audit", "Submitting dependency check");
    showFormError("");
    setBusyRunning(true);
    try {
      const res = await apiJson("./api/scans", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      const scan = res.scan;
      void refreshHistory();
      if (state.scanActivity !== activity) return;
      openScanStream(scan.id, scan.target_name || "target", activity);
    } catch (err) {
      if (state.scanActivity !== activity) return;
      activity.end("Could not start audit", "error");
      closeStream();
      showFormError(err.message);
    }
  }

  function updateComparisonMode() {
    if (state.screen !== "routine") return;
    setHeaderStatus(state.demoMode ? "warning" : "live", state.demoMode ? "Demo" : "Ready");
    document.querySelector(".title-option").hidden = state.demoMode;
    $("compare-btn").textContent = state.demoMode ? "Run demo" : "Check live";
  }

  function markComparison(id) {
    state.selectedComparison = id;
    for (const row of document.querySelectorAll(".comparison-layout button[data-id]")) {
      const selected = row.dataset.id === id;
      row.classList.toggle("active", selected);
      row.setAttribute("aria-pressed", String(selected));
    }
  }

  function setCompareInput(spec) {
    state.compareRevision++;
    $("compare-spec").value = spec;
    markComparison(null);
    $("compare-result").hidden = true;
    $("compare-status").textContent = "";
    $("compare-spec").focus();
  }

  function renderExamples(examples) {
    const list = document.querySelector(".compare-samples");
    for (const run of examples) {
      const { package: name, requested, latest } = run.output;
      const item = document.createElement("button");
      item.type = "button";
      item.className = "b3-nav-item";
      item.dataset.id = run.id;
      item.innerHTML = `<span class="example-name">${escapeHtml(name)}</span>
        <span class="mono">${escapeHtml(requested.version)} → ${escapeHtml(latest.version)}</span>`;
      item.addEventListener("click", () => {
        const activity = startActivity("Release comparison", "sample");
        activity.log("Library", "Loaded saved releases");
        showComparison(run);
        activity.end("Sample ready");
      });
      list.appendChild(item);
    }
    list.closest("section").hidden = !examples.length;
    if (examples.length) showComparison(examples[0]);
  }

  function showComparison(run) {
    state.compareRevision++;
    const { requested, latest, changes, demo_mode, package: name } = run.output;
    const same = requested.version === latest.version;
    const data = run.output;
    const releases = [requested, latest];
    const source = demo_mode ? "Sample data · offline" : "deps.dev · " + formatShortTime(run.created_at);
    const cell = (value, tone) => `<span class="b3-pill" data-tone="${tone}">${value}</span>`;
    const count = r => r.advisories == null ? "Unknown" : cell(r.advisories.length, r.advisories.length ? "warning" : "quiet");
    const licenses = r => [...new Set((r.licenses || []).filter(Boolean))].sort().join(", ");
    const status = r => r.deprecated == null ? "Unknown" : r.deprecated ? cell("Yes","warning") : "No";
    const matrixRow = (label, display, changed) => `<tr>
      <th scope="row">${label}${changed ? '<small>Changed</small>' : ''}</th>
      ${releases.map(r => `<td>${display(r)}</td>`).join("")}</tr>`;
    const groups = changes ? [
      ["Only on " + latest.version, changes.only_latest],
      ["On both versions", changes.both],
      ["Only on " + requested.version, changes.only_requested],
    ] : releases.map(r => ["Listed on " + r.version, r.advisories || []]);
    const details = groups.filter(([,ids]) => ids.length).map(([label, ids]) => `
      <section class="release-group"><h3>${escapeHtml(label)}</h3>
        ${ids.map(id => {
          const title = data.advisory_titles?.[id];
          const link = /^[-\w.:]+$/.test(id)
            ? `<a class="mono" target="_blank" rel="noopener noreferrer" href="https://osv.dev/vulnerability/${encodeURIComponent(id)}">${escapeHtml(id)} ↗</a>`
            : `<span class="mono">${escapeHtml(id)}</span>`;
          return `<div>${typeof title === "string" ? `<span>${escapeHtml(title)}</span>` : ""}${link}</div>`;
        }).join("")}
      </section>`).join("");
    const verdict = !changes ? "Advisory coverage incomplete. Differences unknown."
      : same ? "Selected version is the registry default."
      : !details ? "Neither version lists an advisory."
      : `${changes.only_requested.length} no longer listed · ${changes.both.length} shared · ${changes.only_latest.length} newly listed`;
    const version = (r, heading) => {
      const url = `https://deps.dev/npm/${encodeURIComponent(name)}/${encodeURIComponent(r.version)}`;
      const title = escapeHtml(r.version);
      return `<th scope="col">${heading}<strong class="mono">${demo_mode ? title :
        `<a href="${url}" target="_blank" rel="noopener noreferrer">${title} ↗</a>`}</strong></th>`;
    };
    $("compare-result").innerHTML = `
      <div class="subhead-row"><h2 class="panel-title mono">${escapeHtml(name)}</h2>
        <span class="b3-pill" data-tone="${demo_mode ? "warning" : "quiet"}">${escapeHtml(source)}</span></div>
      <table class="release-matrix" aria-label="npm version comparison">
        <thead><tr><th scope="col">Version</th>${version(requested, "Selected")}${version(latest,"Registry default")}</tr></thead>
        <tbody>
          ${matrixRow("Advisories", count, changes && (changes.only_requested.length || changes.only_latest.length))}
          ${matrixRow("License", r=>escapeHtml(licenses(r) || "Unknown"), releases.every(licenses) && licenses(requested)!==licenses(latest))}
          ${matrixRow("Deprecated", status, releases.every(r=>r.deprecated!=null) && requested.deprecated!==latest.deprecated)}
        </tbody>
      </table>
      <div class="release-verdict">${verdict}</div>
      ${details}
      <p class="panel-desc">${demo_mode ? "Illustrative data. " : ""}Compatibility untested. Run your project’s tests before updating.</p>`;
    $("compare-result").hidden = false;
    markComparison(run.id);
    $("compare-spec").value = run.input.spec;
    $("compare-status").textContent = "";
  }

  function renderComparisons() {
    const list = $("compare-list");
    list.replaceChildren();
    $("saved-comparisons").hidden = !state.compareRuns.length;
    for (const run of state.compareRuns) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "b3-nav-item";
      item.dataset.id = run.id;
      item.innerHTML = `<strong class="mono">${escapeHtml(run.input.spec)}</strong>
        <span class="b3-label">${run.output.demo_mode ? "Demo · " : ""}${formatShortTime(run.created_at)}</span>`;
      item.addEventListener("click", () => showComparison(run));
      list.appendChild(item);
    }
    markComparison(state.selectedComparison);
  }

  async function loadComparisons() {
    const read = ++state.comparisonRead;
    try {
      const { runs } = await apiJson("./api/npm-comparisons");
      if (read !== state.comparisonRead) return;
      state.compareRuns = runs;
      renderComparisons();
    } catch {
      if (read === state.comparisonRead) {
        $("saved-comparisons").hidden = false;
        $("compare-list").textContent = "History unavailable.";
      }
    }
  }

  async function compareRelease(event) {
    event.preventDefault();
    const spec = $("compare-spec").value.trim();
    if ($("compare-btn").disabled) return;
    $("compare-result").hidden = true;
    const revision = ++state.compareRevision;
    markComparison(null);
    $("compare-status").textContent = state.demoMode ? "Loading sample data…" : "Checking deps.dev…";
    $("compare-btn").disabled = true;
    const activity = startActivity("Release comparison", state.demoMode ? "demo" : "live");
    if (state.demoMode) activity.log("Sample", "Loading example releases");
    else activity.log("deps.dev", "Comparing requested and default releases");
    try {
      const { run } = await apiJson("./api/npm-comparisons", { method: "POST", body: JSON.stringify({ spec, include_titles: $("include-titles").checked }) });
      state.comparisonRead += 1;
      state.compareRuns = [run, ...state.compareRuns.filter(r => r.id !== run.id)].slice(0, 12);
      renderComparisons();
      if (revision === state.compareRevision) showComparison(run);
      if (run.status === "partial") activity.end("Advisory data incomplete", "warning");
      else activity.end("Comparison ready");
    } catch (err) {
      activity.end("Comparison failed", "error");
      if (revision === state.compareRevision) $("compare-status").textContent = err.message;
    } finally {
      $("compare-btn").disabled = false;
    }
  }

  async function loadWatchRoutine() {
    try {
      const data = await apiJson("./api/routines/watch-deps");
      el.routineYamlPre.textContent = data.definition || "# routines/watch-deps.yaml";
      renderRoutineRuns(data.runs || []);
    } catch (err) {
      el.routineYamlPre.textContent = `# Failed to load routine: ${err.message}`;
    }
  }

  function renderRoutineRuns(runs) {
    el.routineRunsList.innerHTML = "";
    if (!runs.length) {
      const empty = document.createElement("div");
      empty.className = "trace-row muted";
      empty.textContent = "No routine runs recorded yet.";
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
      left.className = "mono";
      left.textContent = `${inp.system || "?"}:${inp.package_name || "?"}@${inp.version || "?"} → ${out.latest_version || "?"} (${advs} adv)`;
      const right = document.createElement("div");
      right.className = "trace-right";
      right.textContent = `${capitalize(run.status)} · ${formatShortTime(run.created_at)}`;
      row.append(left, right);
      el.routineRunsList.appendChild(row);
    }
  }

  function downloadScanJson() {
    const scan = state.activeScan;
    if (!scan) return;
    const safeName = String(scan.target_name || "audit").replace(/[^A-Za-z0-9._-]+/g, "-");
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${safeName}-${scan.id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // --- Event Listeners ---

  function wireEvents() {
    el.modeManifestBtn.addEventListener("click", () => setInputMode("manifest"));
    el.modeRepoBtn.addEventListener("click", () => setInputMode("repo"));

    el.newScanBtn.addEventListener("click", () => openNewAuditComposer(null));
    el.openRoutineTabBtn.addEventListener("click", () => showScreen("routine"));
    $("project-routine").addEventListener("toggle", () => {
      if ($("project-routine").open) loadWatchRoutine();
    });
    $("compare-form").addEventListener("submit", compareRelease);
    $("compare-spec").addEventListener("input", () => {
      state.compareRevision++;
      markComparison(null);
      $("compare-result").hidden = true;
      $("compare-status").textContent = "";
    });

    el.backToScanBtn.addEventListener("click", () => {
      if (state.activeScan) showScreen("scan");
    });

    el.rescanBtn.addEventListener("click", () => {
      const scan = state.activeScan;
      if (!scan) return;
      const payload = {
        ecosystem: scan.ecosystem || "auto",
        deep_sandbox_audit: scan.deep_sandbox_audit !== false,
      };
      if (scan.source_type === "github_repo" && scan.repo_url) {
        payload.repo_url = scan.repo_url;
      } else if (scan.manifest_text) {
        payload.manifest_text = scan.manifest_text;
        if (scan.manifest_filename) payload.manifest_filename = scan.manifest_filename;
      } else {
        openNewAuditComposer(scan);
        return;
      }
      startAuditPayload(payload);
    });

    document.addEventListener("click", (e) => {
      if (!e.target.closest("#export-menu")) {
        closeExportMenu();
      }
    });

    el.downloadSbomLink.addEventListener("click", closeExportMenu);
    el.downloadMdLink.addEventListener("click", closeExportMenu);

    el.downloadJsonBtn.addEventListener("click", () => {
      closeExportMenu();
      downloadScanJson();
    });

    el.editManifestBtn.addEventListener("click", () => {
      closeExportMenu();
      openNewAuditComposer(state.activeScan);
    });

    el.clearManifestBtn.addEventListener("click", () => {
      el.manifestTextarea.value = "";
      updateManifestSummary();
      state.manifestFilename = null;
      showFormError("");
    });

    el.manifestFileInput.addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      state.manifestFilename = file.name;
      el.manifestTextarea.value = await file.text();
      updateManifestSummary();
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
          showFormError("Paste a dependency manifest or pick a sample manifest first.");
          return;
        }
      }
      await startAuditPayload(payload);
    });

    const viewButtons = Array.from(el.auditViewTabs.querySelectorAll("[data-view]"));
    for (const btn of viewButtons) {
      btn.addEventListener("click", () => setView(btn.dataset.view));
      btn.addEventListener("keydown", (e) => {
        const idx = viewButtons.indexOf(btn);
        let nextIdx = idx;
        if (e.key === "ArrowRight") nextIdx = (idx + 1) % viewButtons.length;
        else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + viewButtons.length) % viewButtons.length;
        else if (e.key === "Home") nextIdx = 0;
        else if (e.key === "End") nextIdx = viewButtons.length - 1;
        else return;
        e.preventDefault();
        setView(viewButtons[nextIdx].dataset.view, { focus: true });
      });
    }

    el.severityFilterSelect.addEventListener("change", () => {
      state.severityFilter = el.severityFilterSelect.value;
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
        el.copyDiffBtn.textContent = "Copied";
        setTimeout(() => (el.copyDiffBtn.textContent = "Copy diff"), 1500);
      } catch (_err) {
        el.copyDiffBtn.textContent = "Copy failed";
      }
    });

    el.deleteScanBtn.addEventListener("click", async () => {
      closeExportMenu();
      if (!state.activeScan) return;
      const { id, target_name: target } = state.activeScan;
      if (!await B3UI.confirm({
        title: "Delete this audit?",
        description: target ? `The audit for ${target} will be permanently removed.` : "The saved audit will be permanently removed.",
        confirmLabel: "Delete audit",
        cancelLabel: "Cancel",
        destructive: true,
      })) return;
      try {
        await apiJson(`./api/scans/${encodeURIComponent(id)}`, { method: "DELETE" });
        if (state.activeScan?.id === id) {
          state.activeScan = null;
          openNewAuditComposer(null);
        }
        await refreshHistory();
      } catch (err) {
        showFormError(err.message);
      }
    });

    el.routineRunForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (el.routineRunBtn.disabled) return;
      el.routineRunBtn.disabled = true;
      const activity = startActivity("Dependency check", state.demoMode ? "demo" : "live");
      if (state.demoMode) activity.log("Sample", "Loading example advisories");
      else activity.log("Routines", "Checking package advisories");
      el.routineRunStatus.className = "alert-banner";
      el.routineRunStatus.textContent = "Running dependency check…";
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
        const done = ["completed", "succeeded", "success"].includes(run.status);
        const failed = ["error", "failed", "canceled", "cancelled", "timed_out"].includes(run.status);
        const label = done ? "Check complete" : failed ? "Check failed" : "Check not yet confirmed";
        activity.end(label, done ? "success" : failed ? "error" : "warning");
        el.routineRunStatus.className = done ? "alert-banner is-ok" : failed ? "alert-banner is-error" : "alert-banner";
        el.routineRunStatus.textContent = label;
        await loadWatchRoutine();
      } catch (err) {
        activity.end("Check failed", "error");
        el.routineRunStatus.className = "alert-banner is-error";
        el.routineRunStatus.textContent = `Check failed: ${err.message}`;
      } finally {
        el.routineRunBtn.disabled = false;
      }
    });

    // Keyboard shortcuts: Cmd/Ctrl+Enter in composer, "/" to focus matrix search, Escape closes menu
    document.addEventListener("keydown", (e) => {
      if (e.defaultPrevented || e.target.closest?.('[role="alertdialog"], [role="listbox"], [role="combobox"]')) return;
      if (e.key === "Escape") {
        closeExportMenu();
      } else if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        if (state.screen === "composer" && !el.runScanBtn.disabled) {
          el.scanForm.requestSubmit();
        }
      } else if (
        e.key === "/" &&
        document.activeElement &&
        !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)
      ) {
        if (state.screen === "scan" && state.activeScan && state.activeView === "matrix") {
          e.preventDefault();
          el.pkgSearchInput.focus();
        }
      }
    });
  }

  // --- Bootstrap ---

  async function init() {
    initTheme();
    const narrow = matchMedia("(max-width:860px)");
    const setRail = () => { document.querySelector(".saved-audits").open = !narrow.matches; };
    narrow.addEventListener("change", setRail);
    setRail();
    initDialogFallback();
    initSortableTable();
    wireEvents();

    try {
      // Saved comparisons can load independently of the launch controls.
      void loadComparisons();
      const [health, presetData, scanData] = await Promise.all([
        apiJson("./healthz"),
        apiJson("./api/presets"),
        apiJson("./api/scans?limit=50"),
      ]);

      state.demoMode = Boolean(health.demo_mode);
      if (health.demo_mode) {
        document.body.classList.add("demo");
      }

      state.presets = presetData.presets || [];
      renderPresets();
      state.scans = scanData.scans || [];
      renderHistory();

      $("compare-btn").disabled = false;
      renderExamples(presetData.comparison_examples || []);
      showScreen("routine", { refreshSaved: false });
    } catch (err) {
      el.globalNotice.className = "alert-banner is-error";
      el.globalNotice.textContent = `Initialization error: ${err.message}`;
      el.globalNotice.classList.remove("is-hidden");
    }
  }

  init();
})();
