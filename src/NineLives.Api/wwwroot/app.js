(() => {
  "use strict";

  const MAX_SAMPLE_BYTES = 25 * 1024 * 1024;
  const el = (id) => document.getElementById(id);

  const SECTION_BREADCRUMBS = {
    quickStartHub: "Control Plane Overview",
    cyberbroCard: "Live Threat Intelligence",
    analystFormsGrid: "Phishing & Malware Triage",
    chambersCard: "Detonation Chambers",
    casesCard: "Investigation Cases",
    auditCard: "Audit Ledger",
    rbacCard: "Identity & Access Governance"
  };

  let currentPrincipal = null;
  let currentPermissions = new Set();
  let cachedChambers = [];
  let cachedCases = [];
  let cachedAuditEntries = [];
  let cachedChainHealth = null;
  let cachedRbacMatrix = null;
  let expandedAuditSeqs = new Set();
  let activeDrawerCase = null;
  let activeDrawerTab = "overview";
  let cmdItems = [];
  let cmdSelectedIndex = 0;
  let demoStage = 0;
  let lastAnalysisId = null;

  const hasPerm = (permission) => currentPermissions.has(permission);

  function setText(id, value) {
    const node = el(id);
    if (node) node.textContent = value;
  }

  function setVisible(id, visible) {
    const node = el(id);
    if (!node) return;
    if (visible) node.classList.remove("hidden");
    else node.classList.add("hidden");
  }

  function formatUtcTimestamp(isoString) {
    if (!isoString) return "—";
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) return isoString;
    return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
  }

  function formatRemainingTtl(isoString) {
    if (!isoString) return "";
    const diffMs = new Date(isoString).getTime() - Date.now();
    if (Number.isNaN(diffMs)) return "";
    if (diffMs <= 0) return "Expired";
    const totalSec = Math.floor(diffMs / 1000);
    const mins = Math.floor(totalSec / 60);
    const secs = totalSec % 60;
    return mins > 0 ? `${mins}m ${secs}s remaining` : `${secs}s remaining`;
  }

  function formatBytes(bytes) {
    if (typeof bytes !== "number" || Number.isNaN(bytes)) return "—";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function uint8ArrayToBase64(bytes) {
    const chunkSize = 0x8000;
    const chunks = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
      chunks.push(String.fromCharCode.apply(null, slice));
    }
    return btoa(chunks.join(""));
  }

  function showToast(message, variant = "info") {
    const region = el("toastRegion");
    if (!region || !message) return;

    const toast = document.createElement("div");
    toast.className = `toast toast-${variant}`;
    toast.setAttribute("role", "status");
    toast.textContent = message;
    region.appendChild(toast);

    window.setTimeout(() => {
      toast.remove();
    }, 4000);
  }

  async function copyToClipboard(text, label = "Value") {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const helper = document.createElement("textarea");
        helper.value = text;
        helper.setAttribute("readonly", "readonly");
        helper.style.position = "fixed";
        helper.style.opacity = "0";
        document.body.appendChild(helper);
        helper.select();
        document.execCommand("copy");
        helper.remove();
      }
      showToast(`${label} copied to clipboard.`, "ok");
    } catch {
      showToast(`Unable to copy ${label.toLowerCase()}.`, "warn");
    }
  }

  function scrollToSection(sectionId) {
    const target = el(sectionId);
    if (!target) return;
    setActiveNav(sectionId);
    target.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function apiFetch(url, options = {}) {
    const { headers: customHeaders, ...restOptions } = options;
    const response = await fetch(url, {
      credentials: "same-origin",
      ...restOptions,
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "NineLives",
        ...(customHeaders || {})
      }
    });
    const text = await response.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
    if (!response.ok) {
      throw new Error((json && (json.message || json.error)) || `HTTP ${response.status}`);
    }
    return json;
  }

  function renderVerdictBadge(verdict) {
    const span = document.createElement("span");
    span.className = "badge";
    span.textContent = verdict || "Unknown";
    if (verdict === "Malicious") span.classList.add("pill-danger");
    else if (verdict === "Suspicious") span.classList.add("pill-warn");
    else if (verdict === "Benign") span.classList.add("pill-ok");
    return span;
  }

  function renderStatusBadge(status) {
    const span = document.createElement("span");
    span.className = "badge";
    span.textContent = status || "Unknown";
    if (status === "Running") span.classList.add("pill-ok");
    else if (status === "Quarantined") span.classList.add("pill-quarantine");
    else if (status === "Burned") span.classList.add("pill-warn");
    else if (status === "Failed") span.classList.add("pill-danger");
    else if (status === "Provisioning" || status === "Terminating") span.classList.add("pill-info");
    return span;
  }

  function renderOutcomeBadge(outcome) {
    const span = document.createElement("span");
    span.className = "badge";
    span.textContent = outcome || "Unknown";
    if (outcome === "Success") span.classList.add("pill-ok");
    else if (outcome === "Denied" || outcome === "Failed") span.classList.add("pill-danger");
    else if (outcome === "Degraded") span.classList.add("pill-warn");
    return span;
  }

  function renderRiskMeter(score) {
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const wrap = document.createElement("div");
    wrap.className = "risk-cell";

    const track = document.createElement("div");
    track.className = "risk-track";
    const fill = document.createElement("div");
    fill.className = "risk-fill";
    if (clamped >= 70) fill.classList.add("risk-high");
    else if (clamped >= 35) fill.classList.add("risk-med");
    fill.style.width = `${clamped}%`;
    track.appendChild(fill);

    const num = document.createElement("span");
    num.className = "mono";
    num.textContent = `${clamped}/100`;

    wrap.append(track, num);
    return wrap;
  }

  function updateAccountPopover() {
    if (!currentPrincipal) {
      setText("popoverDisplayName", "—");
      setText("popoverEmail", "—");
      setText("popoverAuthMethod", "—");
      setText("popoverSessionId", "—");
      setText("popoverRoles", "—");
      setText("popoverExpires", "—");
      el("popoverPermissions")?.replaceChildren();
      return;
    }

    setText("popoverDisplayName", currentPrincipal.displayName || currentPrincipal.email);
    setText("popoverEmail", currentPrincipal.email || currentPrincipal.subject);
    setText("popoverAuthMethod", currentPrincipal.authMethod || "Session");
    setText("popoverSessionId", currentPrincipal.sessionId || "—");
    setText("popoverRoles", (currentPrincipal.roles || []).join(", ") || "None");
    setText("popoverExpires", formatUtcTimestamp(currentPrincipal.expiresAtUtc));

    const permContainer = el("popoverPermissions");
    if (permContainer) {
      permContainer.replaceChildren();
      for (const perm of Array.from(currentPermissions).sort()) {
        const chip = document.createElement("span");
        chip.className = "perm-chip";
        chip.textContent = perm;
        permContainer.appendChild(chip);
      }
    }
  }

  function closeAccountPopover() {
    setVisible("accountPopover", false);
    el("authPill")?.setAttribute("aria-expanded", "false");
  }

  function updateKpiStrip() {
    const runningCount = cachedChambers.filter((c) => c.status === "Running").length;
    const quarantinedCount = cachedChambers.filter((c) => c.status === "Quarantined").length;
    setText("kpiActiveChambers", String(runningCount));
    setText(
      "kpiActiveChambersSub",
      quarantinedCount > 0
        ? `${quarantinedCount} quarantined · ${cachedChambers.length} total provisioned`
        : `${cachedChambers.length} total provisioned`
    );

    const quarantineAllBtn = el("quarantineAllBtn");
    if (quarantineAllBtn) {
      quarantineAllBtn.disabled = runningCount === 0;
    }
    if (hasPerm("chambers:quarantine")) {
      setText(
        "quarantineSummaryText",
        quarantinedCount > 0
          ? `${quarantinedCount} workspace${quarantinedCount === 1 ? "" : "s"} currently quarantined (KasmVNC access locked). Release or burn below after forensic review.`
          : "Lock analyst KasmVNC access immediately while holding a workspace for forensic review, then release or burn."
      );
    }

    const highRiskCount = cachedCases.filter(
      (c) => c.verdict === "Malicious" || c.verdict === "Suspicious"
    ).length;
    setText("kpiTotalCases", String(cachedCases.length));
    setText("kpiCasesSub", `${highRiskCount} malicious or suspicious`);

    const auditStatusNode = el("kpiAuditStatus");
    if (auditStatusNode) {
      auditStatusNode.classList.remove("kpi-value-ok", "kpi-value-danger");
      if (!cachedChainHealth) {
        auditStatusNode.textContent = "Checking...";
      } else if (cachedChainHealth.isValid) {
        auditStatusNode.textContent = "Verified";
        auditStatusNode.classList.add("kpi-value-ok");
        setText("kpiAuditSub", `${cachedChainHealth.totalEntries} chained entries`);
      } else {
        auditStatusNode.textContent = "Tamper Alert";
        auditStatusNode.classList.add("kpi-value-danger");
        setText("kpiAuditSub", cachedChainHealth.failureReason || "Chain integrity failed");
      }
    }

    if (currentPrincipal) {
      const roles = currentPrincipal.roles || [];
      setText("kpiRoleScope", roles.join(", ") || "Authenticated");
      setText("kpiRoleSub", `${currentPermissions.size} granted permissions`);
    } else {
      setText("kpiRoleScope", "—");
      setText("kpiRoleSub", "0 granted permissions");
    }
  }

  function openLivePreview(path) {
    if (!hasPerm("enrich:cyberbro")) return;
    const frame = el("cyberbroFrame");
    const empty = el("cyberbroEmptyState");
    if (!frame || !empty) return;
    frame.src = path;
    empty.classList.add("hidden");
    frame.classList.remove("hidden");
  }

  function renderSummaryCard(containerId, { verdict, riskScore, iocCount, analysisId, caseId, extraText }) {
    const card = el(containerId);
    if (!card) return;
    card.replaceChildren();

    const meta = document.createElement("div");
    meta.className = "verdict-meta";
    meta.appendChild(renderVerdictBadge(verdict));

    if (typeof riskScore === "number") {
      meta.appendChild(renderRiskMeter(riskScore));
    }

    if (typeof iocCount === "number") {
      const iocBadge = document.createElement("span");
      iocBadge.className = "badge";
      iocBadge.textContent = `${iocCount} IoC${iocCount === 1 ? "" : "s"}`;
      meta.appendChild(iocBadge);
    }

    if (extraText) {
      const note = document.createElement("span");
      note.className = "muted";
      note.textContent = extraText;
      meta.appendChild(note);
    }

    card.appendChild(meta);

    const actions = document.createElement("div");
    actions.className = "btn-group";

    if (caseId && hasPerm("cases:read")) {
      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn btn-secondary btn-sm";
      inspectBtn.textContent = "Inspect Case";
      inspectBtn.addEventListener("click", () => openCaseDrawer(caseId));
      actions.appendChild(inspectBtn);
    }

    if (hasPerm("enrich:cyberbro")) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = analysisId ? "Open Report in Live Preview" : "Open Live Preview";
      btn.addEventListener("click", () => {
        openLivePreview(analysisId ? `/results/${encodeURIComponent(analysisId)}` : "/cyberbro");
        scrollToSection("cyberbroCard");
      });
      actions.appendChild(btn);
    }

    if (actions.childElementCount > 0) {
      card.appendChild(actions);
    }

    card.classList.remove("hidden");
  }

  // =========================================================================
  // TABBED CASE INSPECTOR SLIDE-OVER DRAWER (SERVICENOW / SENTINEL BLADE)
  // =========================================================================
  function closeCaseDrawer() {
    setVisible("caseDrawerBackdrop", false);
    setVisible("caseDetailDrawer", false);
    activeDrawerCase = null;
  }

  function createMetaItem(key, value, isMono = false) {
    const item = document.createElement("div");
    item.className = "meta-item";

    const k = document.createElement("span");
    k.className = "meta-key";
    k.textContent = key;

    const v = document.createElement("span");
    v.className = isMono ? "meta-val mono" : "meta-val";
    if (value instanceof Node) {
      v.appendChild(value);
    } else {
      v.textContent = value ?? "—";
    }

    item.append(k, v);
    return item;
  }

  function buildIocListElement(iocs) {
    if (!iocs.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No indicators were extracted for this case.";
      return empty;
    }

    const list = document.createElement("div");
    list.className = "ioc-list";
    for (const ioc of iocs) {
      const row = document.createElement("div");
      row.className = "ioc-row";

      const left = document.createElement("div");
      left.className = "ioc-row-left";
      const typeBadge = document.createElement("span");
      typeBadge.className = "badge badge-info";
      typeBadge.textContent = ioc.type || "IoC";

      const val = document.createElement("span");
      val.className = "ioc-value";
      val.textContent = ioc.defangedValue || ioc.value;
      left.append(typeBadge, val);

      const rowActions = document.createElement("div");
      rowActions.className = "btn-group";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-ghost btn-xs";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", () => copyToClipboard(ioc.defangedValue || ioc.value, "Indicator"));
      rowActions.appendChild(copyBtn);

      if (hasPerm("enrich:cyberbro")) {
        const pivotBtn = document.createElement("button");
        pivotBtn.type = "button";
        pivotBtn.className = "btn btn-secondary btn-xs";
        pivotBtn.textContent = "Enrich";
        pivotBtn.addEventListener("click", () => {
          closeCaseDrawer();
          const input = el("quickIntelInput");
          if (input) {
            input.value = ioc.value || ioc.defangedValue || "";
            scrollToSection("cyberbroCard");
            el("quickIntelForm")?.requestSubmit();
          }
        });
        rowActions.appendChild(pivotBtn);
      }

      row.append(left, rowActions);
      list.appendChild(row);
    }
    return list;
  }

  function renderCaseDrawerTabs(caseData) {
    const tabsBar = el("caseDrawerTabs");
    if (!tabsBar) return;
    tabsBar.replaceChildren();

    const iocCount = (caseData.extractedIocs || []).length;
    const evidenceCount =
      (caseData.phishingInspections || []).length +
      (caseData.artifactAnalyses || []).length +
      (caseData.chambers || []).length;

    const tabDefs = [
      { id: "overview", label: "Overview" },
      { id: "indicators", label: `Indicators (${iocCount})` },
      { id: "evidence", label: `Evidence & Sandboxes (${evidenceCount})` },
      { id: "raw", label: "Raw JSON" }
    ];

    for (const tab of tabDefs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = tab.id === activeDrawerTab ? "drawer-tab is-active" : "drawer-tab";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", tab.id === activeDrawerTab ? "true" : "false");
      btn.textContent = tab.label;
      btn.addEventListener("click", () => {
        activeDrawerTab = tab.id;
        renderCaseDrawerContent(caseData);
      });
      tabsBar.appendChild(btn);
    }
  }

  function renderCaseDrawerContent(caseData) {
    activeDrawerCase = caseData;
    const body = el("caseDrawerBody");
    if (!body) return;
    body.replaceChildren();

    setText("caseDrawerMeta", `${caseData.caseId} · ${caseData.source || "Manual"}`);
    setText("caseDrawerTitle", caseData.title || caseData.caseId);
    renderCaseDrawerTabs(caseData);

    const iocs = caseData.extractedIocs || [];
    const inspections = caseData.phishingInspections || [];
    const artifacts = caseData.artifactAnalyses || [];
    const chambers = caseData.chambers || [];

    if (activeDrawerTab === "overview") {
      const metaSection = document.createElement("section");
      metaSection.className = "drawer-section";
      const metaHeading = document.createElement("h3");
      metaHeading.className = "drawer-section-title";
      metaHeading.textContent = "Case Overview";
      metaSection.appendChild(metaHeading);

      const grid = document.createElement("div");
      grid.className = "meta-grid";
      grid.append(
        createMetaItem("Verdict", renderVerdictBadge(caseData.verdict)),
        createMetaItem("Risk Score", renderRiskMeter(caseData.riskScore)),
        createMetaItem("Severity / Status", `${caseData.severity || "Medium"} · ${caseData.status || "Open"}`),
        createMetaItem("Created By", caseData.createdBy || "—"),
        createMetaItem("Created (UTC)", formatUtcTimestamp(caseData.createdAtUtc), true),
        createMetaItem("Updated (UTC)", formatUtcTimestamp(caseData.updatedAtUtc), true)
      );
      if (caseData.sentinelIncidentId) {
        grid.append(
          createMetaItem("Sentinel Incident", `${caseData.sentinelIncidentId}${caseData.sentinelIncidentNumber ? ` (#${caseData.sentinelIncidentNumber})` : ""}`, true)
        );
      }
      metaSection.appendChild(grid);

      const actionBar = document.createElement("div");
      actionBar.className = "btn-group";

      const copyJsonBtn = document.createElement("button");
      copyJsonBtn.type = "button";
      copyJsonBtn.className = "btn btn-secondary btn-sm";
      copyJsonBtn.textContent = "Copy Case JSON";
      copyJsonBtn.addEventListener("click", () =>
        copyToClipboard(JSON.stringify(caseData, null, 2), "Case JSON")
      );
      actionBar.appendChild(copyJsonBtn);

      if (hasPerm("enrich:cyberbro") && caseData.cyberbroReport && caseData.cyberbroReport.analysisId) {
        const openIntelBtn = document.createElement("button");
        openIntelBtn.type = "button";
        openIntelBtn.className = "btn btn-primary btn-sm";
        openIntelBtn.textContent = "Open Live Threat Intel Report";
        openIntelBtn.addEventListener("click", () => {
          closeCaseDrawer();
          openLivePreview(`/results/${encodeURIComponent(caseData.cyberbroReport.analysisId)}`);
          scrollToSection("cyberbroCard");
        });
        actionBar.appendChild(openIntelBtn);
      }

      if (hasPerm("sentinel:writeback") && caseData.sentinelIncidentId) {
        const wbBtn = document.createElement("button");
        wbBtn.type = "button";
        wbBtn.className = "btn btn-secondary btn-sm";
        wbBtn.textContent = "Write Back to Sentinel";
        wbBtn.addEventListener("click", async () => {
          wbBtn.disabled = true;
          try {
            const res = await apiFetch(`/api/v1/sentinel/cases/${encodeURIComponent(caseData.caseId)}/writeback`, {
              method: "POST"
            });
            showToast(
              res.succeeded
                ? `Sentinel write-back completed (${res.threatIndicatorsPushed} indicators pushed).`
                : (res.message || "Sentinel write-back skipped or unavailable."),
              res.succeeded ? "ok" : "warn"
            );
            await loadAudit();
          } catch (err) {
            showToast(`Sentinel write-back failed: ${err.message}`, "danger");
          } finally {
            wbBtn.disabled = false;
          }
        });
        actionBar.appendChild(wbBtn);
      }

      metaSection.appendChild(actionBar);
      body.appendChild(metaSection);

      const iocSection = document.createElement("section");
      iocSection.className = "drawer-section";
      const iocHeading = document.createElement("h3");
      iocHeading.className = "drawer-section-title";
      iocHeading.textContent = `Extracted Indicators (${iocs.length})`;
      iocSection.append(iocHeading, buildIocListElement(iocs));
      body.appendChild(iocSection);
    } else if (activeDrawerTab === "indicators") {
      const iocSection = document.createElement("section");
      iocSection.className = "drawer-section";
      const iocHeading = document.createElement("h3");
      iocHeading.className = "drawer-section-title";
      iocHeading.textContent = `Extracted Indicators (${iocs.length})`;
      iocSection.append(iocHeading, buildIocListElement(iocs));
      body.appendChild(iocSection);
    } else if (activeDrawerTab === "evidence") {
      if (inspections.length > 0) {
        const phishSection = document.createElement("section");
        phishSection.className = "drawer-section";
        const phishHeading = document.createElement("h3");
        phishHeading.className = "drawer-section-title";
        phishHeading.textContent = `URL & Phishing Inspections (${inspections.length})`;
        phishSection.appendChild(phishHeading);

        for (const insp of inspections) {
          const subGrid = document.createElement("div");
          subGrid.className = "meta-grid";
          subGrid.append(
            createMetaItem("Original URL", insp.originalUrl, true),
            createMetaItem("Final URL", insp.finalUrl || insp.blockedReason || "—", true),
            createMetaItem("HTTP Status", insp.httpStatusCode ? String(insp.httpStatusCode) : "—", true),
            createMetaItem("TLS Issuer", insp.tlsIssuer || "—")
          );
          phishSection.appendChild(subGrid);

          if (insp.findings && insp.findings.length > 0) {
            const ul = document.createElement("ul");
            ul.className = "finding-list";
            for (const f of insp.findings) {
              const li = document.createElement("li");
              li.textContent = f;
              ul.appendChild(li);
            }
            phishSection.appendChild(ul);
          }
        }
        body.appendChild(phishSection);
      }

      if (artifacts.length > 0) {
        const artSection = document.createElement("section");
        artSection.className = "drawer-section";
        const artHeading = document.createElement("h3");
        artHeading.className = "drawer-section-title";
        artHeading.textContent = `Static Artifact Analyses (${artifacts.length})`;
        artSection.appendChild(artHeading);

        for (const art of artifacts) {
          const subGrid = document.createElement("div");
          subGrid.className = "meta-grid";
          subGrid.append(
            createMetaItem("Filename", art.fileName),
            createMetaItem("File Type & Size", `${art.detectedFileType} (${formatBytes(art.sizeBytes)})`),
            createMetaItem("SHA-256", art.sha256, true),
            createMetaItem("Shannon Entropy", `${Number(art.shannonEntropy || 0).toFixed(2)}${art.isHighEntropy ? " (High)" : ""}`, true)
          );
          artSection.appendChild(subGrid);

          const rules = art.matchedRules || [];
          if (rules.length > 0) {
            const ul = document.createElement("ul");
            ul.className = "finding-list";
            for (const rule of rules) {
              const li = document.createElement("li");
              li.textContent = `[${rule.ruleId}] ${rule.ruleName} (${rule.severity}): ${rule.description}`;
              ul.appendChild(li);
            }
            artSection.appendChild(ul);
          }
        }
        body.appendChild(artSection);
      }

      if (chambers.length > 0) {
        const chSection = document.createElement("section");
        chSection.className = "drawer-section";
        const chHeading = document.createElement("h3");
        chHeading.className = "drawer-section-title";
        chHeading.textContent = `Linked Detonation Chambers (${chambers.length})`;
        chSection.appendChild(chHeading);

        const list = document.createElement("div");
        list.className = "ioc-list";
        for (const ch of chambers) {
          const row = document.createElement("div");
          row.className = "ioc-row";
          const left = document.createElement("div");
          left.className = "ioc-row-left";
          left.appendChild(renderStatusBadge(ch.status));
          const idSpan = document.createElement("span");
          idSpan.className = "ioc-value";
          idSpan.textContent = `${ch.chamberId} · ${ch.browserProfile}`;
          left.appendChild(idSpan);
          row.appendChild(left);
          list.appendChild(row);
        }
        chSection.appendChild(list);
        body.appendChild(chSection);
      }

      if (!inspections.length && !artifacts.length && !chambers.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "No phishing inspections, artifact analyses, or detonation chambers are attached to this case yet.";
        body.appendChild(empty);
      }
    } else {
      const rawSection = document.createElement("section");
      rawSection.className = "drawer-section";
      const rawHeading = document.createElement("h3");
      rawHeading.className = "drawer-section-title";
      rawHeading.textContent = "Raw Case Record";
      rawSection.appendChild(rawHeading);

      const pre = document.createElement("pre");
      pre.className = "output";
      pre.textContent = JSON.stringify(caseData, null, 2);
      rawSection.appendChild(pre);
      body.appendChild(rawSection);
    }
  }

  async function openCaseDrawer(caseId) {
    if (!caseId) return;
    activeDrawerTab = "overview";
    setVisible("caseDrawerBackdrop", true);
    setVisible("caseDetailDrawer", true);

    const cached = cachedCases.find((c) => c.caseId === caseId);
    if (cached) {
      renderCaseDrawerContent(cached);
    } else {
      setText("caseDrawerTitle", caseId);
      setText("caseDrawerMeta", "Loading case details...");
      el("caseDrawerTabs")?.replaceChildren();
      const body = el("caseDrawerBody");
      if (body) {
        body.replaceChildren();
        const loading = document.createElement("p");
        loading.className = "muted";
        loading.textContent = "Fetching complete investigation telemetry...";
        body.appendChild(loading);
      }
    }

    try {
      const fresh = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}`);
      if (fresh) {
        renderCaseDrawerContent(fresh);
      }
    } catch (err) {
      if (!cached) {
        showToast(`Failed to load case ${caseId}: ${err.message}`, "danger");
        closeCaseDrawer();
      }
    }
  }

  // =========================================================================
  // GLOBAL COMMAND PALETTE (JIRA / ATLASSIAN ⌘K)
  // =========================================================================
  function buildCommandItems(query) {
    const q = (query || "").trim().toLowerCase();
    const groups = [];

    const navActions = [
      { label: "Overview & Quick Launch", sub: "Section", run: () => scrollToSection("quickStartHub"), allowed: true },
      { label: "Live Threat Intel Analyser", sub: "Section", run: () => scrollToSection("cyberbroCard"), allowed: hasPerm("enrich:cyberbro") },
      { label: "Phishing & Malware Triage", sub: "Section", run: () => scrollToSection("analystFormsGrid"), allowed: hasPerm("cases:create") || hasPerm("artifacts:analyze") },
      { label: "Detonation Chambers", sub: "Section", run: () => scrollToSection("chambersCard"), allowed: hasPerm("chambers:read") },
      { label: "Investigation Cases Queue", sub: "Section", run: () => scrollToSection("casesCard"), allowed: hasPerm("cases:read") },
      { label: "Audit Ledger", sub: "Section", run: () => scrollToSection("auditCard"), allowed: hasPerm("audit:read") },
      { label: "Access Control & RBAC Matrix", sub: "Admin", run: () => scrollToSection("rbacCard"), allowed: hasPerm("admin:rbac_read") }
    ].filter((a) => a.allowed);

    const quickActions = [
      { label: "Verify Audit Hash Chain", sub: "Action", run: () => loadAudit(true), allowed: hasPerm("audit:read") },
      { label: "Sync All Workspace Data", sub: "Action", run: () => syncAllWorkspace(true), allowed: true },
      { label: "Launch Isolated Firefox Chamber", sub: "Kasm Profile", run: () => quickLaunchBrowserProfile("Firefox"), allowed: hasPerm("chambers:launch") },
      { label: "Launch Isolated Chromium Chamber", sub: "Kasm Profile", run: () => quickLaunchBrowserProfile("Chromium"), allowed: hasPerm("chambers:launch") },
      { label: "Launch Isolated Tor Browser Chamber", sub: "Kasm Profile", run: () => quickLaunchBrowserProfile("TorBrowser"), allowed: hasPerm("chambers:launch") },
      { label: "Run Guided Demo Walkthrough", sub: "Action", run: () => { setVisible("demoBanner", true); updateDemoUi(1); scrollToSection("quickStartHub"); }, allowed: hasPerm("cases:create") || hasPerm("enrich:cyberbro") }
    ].filter((a) => a.allowed);

    const caseItems = cachedCases.slice(0, 12).map((c) => ({
      label: `${c.caseId}: ${c.title}`,
      sub: `${c.verdict} · ${c.riskScore}/100`,
      run: () => openCaseDrawer(c.caseId)
    }));

    const chamberItems = cachedChambers.slice(0, 8).map((ch) => ({
      label: `${ch.chamberId} (${ch.browserProfile})`,
      sub: ch.status,
      run: () => scrollToSection("chambersCard")
    }));

    const addGroup = (title, items) => {
      const matched = q
        ? items.filter((it) => `${it.label} ${it.sub}`.toLowerCase().includes(q))
        : items;
      if (matched.length) groups.push({ title, items: matched });
    };

    addGroup("Navigation", navActions);
    addGroup("Quick Actions", quickActions);
    addGroup("Investigation Cases", caseItems);
    addGroup("Detonation Chambers", chamberItems);
    return groups;
  }

  function renderCommandPalette(query) {
    const container = el("cmdResults");
    if (!container) return;
    container.replaceChildren();

    const groups = buildCommandItems(query);
    cmdItems = [];

    if (!groups.length) {
      const empty = document.createElement("div");
      empty.className = "cmd-group-label";
      empty.textContent = "No matching commands, cases, or chambers.";
      container.appendChild(empty);
      return;
    }

    for (const group of groups) {
      const label = document.createElement("div");
      label.className = "cmd-group-label";
      label.textContent = group.title;
      container.appendChild(label);

      for (const item of group.items) {
        const idx = cmdItems.length;
        cmdItems.push(item);

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = idx === cmdSelectedIndex ? "cmd-item is-selected" : "cmd-item";
        btn.setAttribute("role", "option");

        const titleSpan = document.createElement("span");
        titleSpan.textContent = item.label;

        const subSpan = document.createElement("span");
        subSpan.className = "cmd-item-sub";
        subSpan.textContent = item.sub;

        btn.append(titleSpan, subSpan);
        btn.addEventListener("click", () => {
          closeCommandPalette();
          item.run();
        });
        container.appendChild(btn);
      }
    }
  }

  function openCommandPalette() {
    if (!currentPrincipal) return;
    closeAccountPopover();
    cmdSelectedIndex = 0;
    setVisible("cmdBackdrop", true);
    setVisible("cmdModal", true);
    const input = el("cmdInput");
    if (input) {
      input.value = "";
      renderCommandPalette("");
      input.focus();
    }
  }

  function closeCommandPalette() {
    setVisible("cmdBackdrop", false);
    setVisible("cmdModal", false);
  }

  // =========================================================================
  // WORKSPACE STATE & AUTHENTICATION
  // =========================================================================
  function clearWorkspaceData() {
    currentPrincipal = null;
    cachedChambers = [];
    cachedCases = [];
    cachedAuditEntries = [];
    cachedChainHealth = null;
    cachedRbacMatrix = null;
    expandedAuditSeqs = new Set();
    demoStage = 0;
    lastAnalysisId = null;

    closeCaseDrawer();
    closeCommandPalette();
    closeAccountPopover();
    setVisible("standaloneChamberFormWrap", false);

    for (const tbodyId of ["casesBody", "chambersBody", "auditBody", "rbacMatrixBody"]) {
      const tbody = el(tbodyId);
      if (tbody) tbody.replaceChildren();
    }

    for (const outId of ["triageOutput", "sampleOutput", "triageSummaryCard", "sampleSummaryCard", "quickIntelSummary"]) {
      const out = el(outId);
      if (out) {
        out.replaceChildren();
        out.classList.add("hidden");
      }
    }

    setVisible("triageOutputPanel", false);
    setVisible("sampleOutputPanel", false);

    const frame = el("cyberbroFrame");
    if (frame) {
      frame.removeAttribute("src");
      frame.classList.add("hidden");
    }
    setVisible("cyberbroEmptyState", true);
    setVisible("demoBanner", false);

    for (const inputId of ["caseFilter", "auditFilter", "quickIntelInput", "rbacFilter"]) {
      const input = el(inputId);
      if (input) input.value = "";
    }

    for (const selectId of ["caseVerdictFilter", "chamberStatusFilter", "auditOutcomeFilter"]) {
      const sel = el(selectId);
      if (sel) sel.value = "all";
    }

    const launchNeko = el("launchNeko");
    if (launchNeko) launchNeko.checked = false;

    setText("rbacMetaSummary", "");
    setText("chainPill", "Audit Chain: Checking...");
    setText("chamberPill", "Active Lives: 0");
    setText("navChambersCount", "0");
    setText("navCasesCount", "0");
    setText("navAuditCount", "0");
    setText("auditHealthNote", "Immutable SHA-256 hash-chained operational audit ledger. Click any row to inspect chain linkage and metadata.");
    updateAccountPopover();
    updateKpiStrip();
    updateCaseFacetCounts();
  }

  function applyUnauthenticatedView(devBootstrapEnabled) {
    currentPermissions = new Set();
    clearWorkspaceData();

    setVisible("authGate", true);
    setVisible("socWorkspace", false);
    setVisible("sidebarToggleBtn", false);
    setVisible("cmdPaletteBtn", false);
    setVisible("chainPill", false);
    setVisible("chamberPill", false);
    setVisible("logoutBtn", false);
    setVisible("rbacCard", false);
    setVisible("navItemRbac", false);
    setVisible("adminQuarantineBar", false);
    setVisible("devAuthSection", Boolean(devBootstrapEnabled));

    const authPill = el("authPill");
    if (authPill) {
      authPill.textContent = "Sign in required";
      authPill.className = "topbar-account status-warn";
    }
  }

  function applyRolePermissions() {
    const canCreateCases = hasPerm("cases:create");
    const canEnrich = hasPerm("enrich:cyberbro");
    const canLaunchChambers = hasPerm("chambers:launch");
    const canQuarantineChambers = hasPerm("chambers:quarantine");
    const canAnalyzeArtifacts = hasPerm("artifacts:analyze");
    const canExportAudit = hasPerm("audit:export");
    const canReadRbac = hasPerm("admin:rbac_read");
    const showForms = canCreateCases || canAnalyzeArtifacts;

    setVisible("cyberbroCard", canEnrich);
    setVisible("navItemCyberbro", canEnrich);
    setVisible("quickLaunchIntelBtn", canEnrich);
    setVisible("quickLaunchUrlBtn", canCreateCases);
    setVisible("quickLaunchFileBtn", canAnalyzeArtifacts);
    setVisible("startDemoBtn", canCreateCases || canEnrich);

    setVisible("triageCard", canCreateCases);
    setVisible("launchNekoWrap", canLaunchChambers);
    setVisible("toggleLaunchChamberBtn", canLaunchChambers);
    setVisible("kasmLauncherShelf", canLaunchChambers);
    setVisible("adminQuarantineBar", canQuarantineChambers);
    if (!canLaunchChambers) {
      const launchNeko = el("launchNeko");
      if (launchNeko) launchNeko.checked = false;
      setVisible("standaloneChamberFormWrap", false);
    }

    setVisible("sampleCard", canAnalyzeArtifacts);
    setVisible("analystFormsGrid", showForms);
    setVisible("navItemTriage", showForms);
    setVisible("exportCefBtn", canExportAudit);
    setVisible("rbacCard", canReadRbac);
    setVisible("navItemRbac", canReadRbac);

    setActiveNav("quickStartHub");
    updateAccountPopover();
    updateKpiStrip();
  }

  function setActiveNav(targetId) {
    const links = document.querySelectorAll(".rail-link[data-nav-target]");
    links.forEach((link) => {
      if (link.getAttribute("data-nav-target") === targetId) {
        link.classList.add("is-active");
        link.setAttribute("aria-current", "page");
      } else {
        link.classList.remove("is-active");
        link.removeAttribute("aria-current");
      }
    });

    if (SECTION_BREADCRUMBS[targetId]) {
      setText("activeBreadcrumb", SECTION_BREADCRUMBS[targetId]);
    }
  }

  function updateDemoUi(stage) {
    demoStage = stage;
    const s1 = el("demoStep1");
    const s2 = el("demoStep2");
    const s3 = el("demoStep3");
    const nextBtn = el("demoNextBtn");

    [s1, s2, s3].forEach((node) => {
      if (node) node.className = "demo-step";
    });

    if (stage === 1) {
      s1?.classList.add("is-current");
      setText("demoStepTitle", "Step 1 of 3: Load & triage sample threat indicators");
      setText("demoStepDesc", "Populates a safe phishing URL, public IP, and CVE, then runs automated triage and threat intel enrichment.");
      if (nextBtn) nextBtn.textContent = "Run Step 1: Load & Triage Sample";
    } else if (stage === 2) {
      s1?.classList.add("is-done");
      s2?.classList.add("is-current");
      setText("demoStepTitle", "Step 2 of 3: Launch Live Threat Intel Preview");
      setText("demoStepDesc", "Opens the live interactive analyser directly inside NineLives so you can pivot across engines and graphs.");
      if (nextBtn) nextBtn.textContent = "Run Step 2: Open Live Preview";
    } else {
      s1?.classList.add("is-done");
      s2?.classList.add("is-done");
      s3?.classList.add("is-current");
      setText("demoStepTitle", "Step 3 of 3: Demo live. Explore Cases & Audit Log");
      setText("demoStepDesc", "Every lookup and session action is recorded in the Investigation Cases queue and hash-chained Audit Log below.");
      if (nextBtn) nextBtn.textContent = "Jump to Audit Log";
    }
  }

  async function loadHealth(authenticated) {
    if (!authenticated) return;
    try {
      const h = await apiFetch("/healthz");
      setText("chamberPill", `Active Lives: ${h.activeChambers}`);
    } catch {
      setText("chamberPill", "Health: Degraded");
    }
  }

  async function syncAllWorkspace(announce = false) {
    const loaders = [loadHealth(true)];
    if (hasPerm("cases:read")) loaders.push(loadCases());
    if (hasPerm("chambers:read")) loaders.push(loadChambers());
    if (hasPerm("audit:read")) loaders.push(loadAudit());
    if (hasPerm("admin:rbac_read")) loaders.push(loadRbacMatrix());
    await Promise.all(loaders);
    if (announce) showToast("Workspace synchronised.", "info");
  }

  async function loadAuthStatus() {
    try {
      const status = await apiFetch("/api/v1/auth/status");
      if (status && status.authenticated && status.principal) {
        currentPrincipal = status.principal;
        currentPermissions = new Set(status.permissions || []);

        const roles = (status.principal.roles || []).join(", ");
        const authPill = el("authPill");
        if (authPill) {
          authPill.textContent = `${status.principal.email} (${roles})`;
          authPill.className = "topbar-account status-ok";
        }

        setVisible("authGate", false);
        setVisible("socWorkspace", true);
        setVisible("sidebarToggleBtn", true);
        setVisible("cmdPaletteBtn", true);
        setVisible("chainPill", true);
        setVisible("chamberPill", true);
        setVisible("logoutBtn", true);

        applyRolePermissions();
        await syncAllWorkspace(false);
      } else {
        applyUnauthenticatedView(Boolean(status && status.devBootstrapEnabled));
      }
    } catch {
      applyUnauthenticatedView(false);
      setText("authError", "Unable to contact authentication service.");
    }
  }

  // =========================================================================
  // KASM-INSPIRED DETONATION CHAMBERS & LIVE TTL DISPLAY
  // =========================================================================
  async function quickLaunchBrowserProfile(profileName, triggerBtn = null) {
    if (!hasPerm("chambers:launch")) return;
    if (triggerBtn) triggerBtn.disabled = true;
    const prevText = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) triggerBtn.textContent = "Provisioning...";
    try {
      const created = await apiFetch("/api/v1/chambers/launch", {
        method: "POST",
        body: JSON.stringify({
          caseId: "CASE-CLEANROOM",
          targetUrl: null,
          browserProfile: profileName,
          ttlMinutes: 15
        })
      });
      showToast(`Isolated ${profileName} chamber ${created.chamberId} is ready.`, "ok");
      await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
      scrollToSection("chambersCard");
    } catch (err) {
      showToast(`Failed to launch ${profileName} chamber: ${err.message}`, "danger");
    } finally {
      if (triggerBtn) {
        triggerBtn.textContent = prevText;
        triggerBtn.disabled = false;
      }
    }
  }

  function renderChambersTable() {
    const tbody = el("chambersBody");
    if (!tbody) return;

    const statusFilter = el("chamberStatusFilter")?.value || "all";
    const visible = statusFilter === "all"
      ? cachedChambers
      : cachedChambers.filter((ch) => ch.status === statusFilter);

    tbody.replaceChildren();
    if (!visible.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "muted";
      td.textContent = cachedChambers.length
        ? "No detonation chambers match the selected status filter."
        : "No detonation chambers provisioned yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const canAccess = hasPerm("chambers:access");
    const canBurn = hasPerm("chambers:burn");
    const canQuarantine = hasPerm("chambers:quarantine");

    for (const ch of visible) {
      const tr = document.createElement("tr");

      const idTd = document.createElement("td");
      idTd.className = "mono";
      idTd.textContent = ch.chamberId;

      const profileTd = document.createElement("td");
      profileTd.textContent = ch.browserProfile;

      const targetTd = document.createElement("td");
      targetTd.className = "mono";
      targetTd.textContent = ch.targetUrl || ch.sampleSha256 || "clean-room";
      if (ch.status === "Quarantined" && ch.quarantineReason) {
        const qNote = document.createElement("span");
        qNote.className = "quarantine-note";
        qNote.textContent = `Quarantined: ${ch.quarantineReason}${ch.quarantinedBy ? ` (${ch.quarantinedBy})` : ""}`;
        targetTd.appendChild(qNote);
      }

      const statusTd = document.createElement("td");
      statusTd.appendChild(renderStatusBadge(ch.status));

      const udpTd = document.createElement("td");
      udpTd.className = "mono";
      udpTd.textContent = ch.allocatedUdpStart > 0
        ? `WebRTC ${ch.allocatedUdpStart}-${ch.allocatedUdpEnd}`
        : "KasmVNC (Kasm CE)";

      const expTd = document.createElement("td");
      expTd.className = "mono col-time";
      expTd.title = ch.expiresAtUtc || "";
      expTd.textContent = formatUtcTimestamp(ch.expiresAtUtc);
      if (ch.status === "Running" || ch.status === "Quarantined") {
        const sub = document.createElement("span");
        sub.className = "ttl-sub";
        sub.textContent = ch.status === "Quarantined"
          ? `Access locked · ${formatRemainingTtl(ch.expiresAtUtc)}`
          : formatRemainingTtl(ch.expiresAtUtc);
        expTd.appendChild(sub);
      }

      const actionTd = document.createElement("td");
      if (ch.status === "Running") {
        if (canAccess || canQuarantine || canBurn) {
          const btnWrap = document.createElement("div");
          btnWrap.className = "btn-group";

          if (canAccess) {
            const openBtn = document.createElement("button");
            openBtn.className = "btn btn-primary btn-sm";
            openBtn.type = "button";
            openBtn.dataset.testid = "open-chamber-btn";
            openBtn.textContent = "Open Chamber";
            openBtn.addEventListener("click", async () => {
              openBtn.disabled = true;
              const prevLabel = openBtn.textContent;
              openBtn.textContent = "Authorising...";
              try {
                const tok = await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/token`, {
                  method: "POST"
                });
                window.open(tok.accessUrl, "_blank", "noopener,noreferrer");
                showToast(`Ephemeral session token issued for ${ch.chamberId}.`, "ok");
                await loadAudit();
              } catch (err) {
                showToast(`Unable to authorise chamber: ${err.message}`, "danger");
              } finally {
                openBtn.textContent = prevLabel;
                openBtn.disabled = false;
              }
            });
            btnWrap.appendChild(openBtn);
          }

          if (canQuarantine) {
            const quarantineBtn = document.createElement("button");
            quarantineBtn.className = "btn btn-warn btn-sm";
            quarantineBtn.type = "button";
            quarantineBtn.dataset.testid = "quarantine-chamber-btn";
            quarantineBtn.textContent = "Quarantine";
            quarantineBtn.addEventListener("click", async () => {
              quarantineBtn.disabled = true;
              const prevLabel = quarantineBtn.textContent;
              quarantineBtn.textContent = "Quarantining...";
              const reason = (el("quarantineReasonInput")?.value || "").trim() || "Administrator quarantined workspace from SOC Console";
              try {
                await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/quarantine`, {
                  method: "POST",
                  body: JSON.stringify({ reason, terminateUpstreamSession: false })
                });
                showToast(`Workspace ${ch.chamberId} quarantined. Analyst access is locked.`, "warn");
                await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
              } catch (err) {
                showToast(`Failed to quarantine workspace: ${err.message}`, "danger");
                quarantineBtn.textContent = prevLabel;
                quarantineBtn.disabled = false;
              }
            });
            btnWrap.appendChild(quarantineBtn);
          }

          if (canBurn) {
            const burnBtn = document.createElement("button");
            burnBtn.className = "btn btn-danger btn-sm";
            burnBtn.type = "button";
            burnBtn.dataset.testid = "burn-chamber-btn";
            burnBtn.textContent = "Burn Life";
            burnBtn.addEventListener("click", async () => {
              burnBtn.disabled = true;
              const prevLabel = burnBtn.textContent;
              burnBtn.textContent = "Burning...";
              try {
                await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/burn`, {
                  method: "POST",
                  body: JSON.stringify({ reason: "Analyst burned life from SOC Console" })
                });
                showToast(`Chamber ${ch.chamberId} burned and disposed.`, "ok");
                await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
              } catch (err) {
                showToast(`Failed to burn chamber: ${err.message}`, "danger");
                burnBtn.textContent = prevLabel;
                burnBtn.disabled = false;
              }
            });
            btnWrap.appendChild(burnBtn);
          }

          actionTd.appendChild(btnWrap);
        } else {
          actionTd.className = "muted";
          actionTd.textContent = "Read-only";
        }
      } else if (ch.status === "Quarantined") {
        if (canQuarantine || canBurn) {
          const btnWrap = document.createElement("div");
          btnWrap.className = "btn-group";

          if (canQuarantine) {
            const releaseBtn = document.createElement("button");
            releaseBtn.className = "btn btn-secondary btn-sm";
            releaseBtn.type = "button";
            releaseBtn.dataset.testid = "release-chamber-btn";
            releaseBtn.textContent = "Release";
            releaseBtn.addEventListener("click", async () => {
              releaseBtn.disabled = true;
              const prevLabel = releaseBtn.textContent;
              releaseBtn.textContent = "Releasing...";
              try {
                await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/release`, {
                  method: "POST",
                  body: JSON.stringify({ reason: "Administrator released workspace from SOC Console" })
                });
                showToast(`Workspace ${ch.chamberId} released back to Running.`, "ok");
                await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
              } catch (err) {
                showToast(`Failed to release workspace: ${err.message}`, "danger");
                releaseBtn.textContent = prevLabel;
                releaseBtn.disabled = false;
              }
            });
            btnWrap.appendChild(releaseBtn);
          }

          if (canBurn) {
            const burnBtn = document.createElement("button");
            burnBtn.className = "btn btn-danger btn-sm";
            burnBtn.type = "button";
            burnBtn.dataset.testid = "burn-chamber-btn";
            burnBtn.textContent = "Burn Life";
            burnBtn.addEventListener("click", async () => {
              burnBtn.disabled = true;
              const prevLabel = burnBtn.textContent;
              burnBtn.textContent = "Burning...";
              try {
                await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/burn`, {
                  method: "POST",
                  body: JSON.stringify({ reason: "Administrator burned quarantined workspace" })
                });
                showToast(`Quarantined workspace ${ch.chamberId} burned and disposed.`, "ok");
                await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
              } catch (err) {
                showToast(`Failed to burn chamber: ${err.message}`, "danger");
                burnBtn.textContent = prevLabel;
                burnBtn.disabled = false;
              }
            });
            btnWrap.appendChild(burnBtn);
          }

          actionTd.appendChild(btnWrap);
        } else {
          actionTd.className = "muted";
          actionTd.textContent = "Quarantined (Admin Hold)";
        }
      } else {
        actionTd.className = "muted";
        actionTd.textContent = ch.burnReason || "Burned";
      }

      tr.append(idTd, profileTd, targetTd, statusTd, udpTd, expTd, actionTd);
      tbody.appendChild(tr);
    }
  }

  async function loadChambers() {
    try {
      cachedChambers = await apiFetch("/api/v1/chambers");
      setText("navChambersCount", String(cachedChambers.length));
      renderChambersTable();
      updateKpiStrip();
    } catch {
      // Unauthenticated or insufficient role
    }
  }

  // =========================================================================
  // INVESTIGATION CASES (FACET CHIPS + SENTINEL RISK METERS)
  // =========================================================================
  function updateCaseFacetCounts() {
    const counts = { all: cachedCases.length, Malicious: 0, Suspicious: 0, Benign: 0, Unknown: 0 };
    for (const c of cachedCases) {
      if (Object.prototype.hasOwnProperty.call(counts, c.verdict)) {
        counts[c.verdict]++;
      } else {
        counts.Unknown++;
      }
    }
    setText("facetAllCount", String(counts.all));
    setText("facetMaliciousCount", String(counts.Malicious));
    setText("facetSuspiciousCount", String(counts.Suspicious));
    setText("facetBenignCount", String(counts.Benign));
    setText("facetUnknownCount", String(counts.Unknown));
  }

  function syncVerdictFacetUi(value) {
    document.querySelectorAll(".facet-chip[data-verdict-facet]").forEach((btn) => {
      if (btn.getAttribute("data-verdict-facet") === value) {
        btn.classList.add("is-active");
      } else {
        btn.classList.remove("is-active");
      }
    });
  }

  function renderCasesTable() {
    const tbody = el("casesBody");
    if (!tbody) return;

    const filter = (el("caseFilter")?.value || "").trim().toLowerCase();
    const verdictFilter = el("caseVerdictFilter")?.value || "all";
    syncVerdictFacetUi(verdictFilter);

    const visible = cachedCases.filter((c) => {
      if (verdictFilter !== "all" && c.verdict !== verdictFilter) return false;
      if (!filter) return true;
      return `${c.caseId} ${c.title} ${c.source} ${c.verdict} ${c.createdBy || ""}`
        .toLowerCase()
        .includes(filter);
    });

    tbody.replaceChildren();
    if (!visible.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "muted";
      td.textContent = cachedCases.length
        ? "No investigation cases match the current filter."
        : "No investigation cases recorded yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const c of visible) {
      const tr = document.createElement("tr");
      tr.className = "is-clickable";
      tr.addEventListener("click", () => openCaseDrawer(c.caseId));

      const idTd = document.createElement("td");
      idTd.className = "mono";
      idTd.textContent = c.caseId;

      const titleTd = document.createElement("td");
      titleTd.textContent = c.title;

      const srcTd = document.createElement("td");
      srcTd.textContent = c.source;

      const verdictTd = document.createElement("td");
      verdictTd.appendChild(renderVerdictBadge(c.verdict));

      const riskTd = document.createElement("td");
      riskTd.appendChild(renderRiskMeter(c.riskScore));

      const iocTd = document.createElement("td");
      iocTd.className = "mono";
      iocTd.textContent = String((c.extractedIocs || []).length);

      const timeTd = document.createElement("td");
      timeTd.className = "mono col-time";
      timeTd.title = c.createdAtUtc || "";
      timeTd.textContent = formatUtcTimestamp(c.createdAtUtc);

      const actionTd = document.createElement("td");
      actionTd.className = "col-actions";
      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn btn-secondary btn-xs";
      inspectBtn.dataset.testid = "inspect-case-btn";
      inspectBtn.textContent = "Inspect";
      inspectBtn.addEventListener("click", (evt) => {
        evt.stopPropagation();
        openCaseDrawer(c.caseId);
      });
      actionTd.appendChild(inspectBtn);

      tr.append(idTd, titleTd, srcTd, verdictTd, riskTd, iocTd, timeTd, actionTd);
      tbody.appendChild(tr);
    }
  }

  async function loadCases() {
    try {
      cachedCases = await apiFetch("/api/v1/cases?limit=50");
      setText("navCasesCount", String(cachedCases.length));
      updateCaseFacetCounts();
      renderCasesTable();
      updateKpiStrip();
    } catch {
      // Ignored until signed in
    }
  }

  // =========================================================================
  // EXPANDABLE AUDIT LEDGER (DATADOG / ELASTIC SECURITY PATTERN)
  // =========================================================================
  function createAuditDetailCell(label, value) {
    const item = document.createElement("div");
    item.className = "audit-detail-item";
    const k = document.createElement("span");
    k.className = "audit-detail-key";
    k.textContent = label;
    const v = document.createElement("span");
    v.className = "audit-detail-val";
    v.textContent = value || "—";
    item.append(k, v);
    return item;
  }

  function renderAuditTable() {
    const tbody = el("auditBody");
    if (!tbody) return;

    const filter = (el("auditFilter")?.value || "").trim().toLowerCase();
    const outcomeFilter = el("auditOutcomeFilter")?.value || "all";

    const visible = cachedAuditEntries.filter((e) => {
      if (outcomeFilter !== "all" && e.outcome !== outcomeFilter) return false;
      if (!filter) return true;
      return `${e.actor} ${e.actorRole} ${e.action} ${e.resourceType} ${e.resourceId} ${e.outcome}`
        .toLowerCase()
        .includes(filter);
    });

    tbody.replaceChildren();
    if (!visible.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "muted";
      td.textContent = "No matching audit entries.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const entry of visible) {
      const tr = document.createElement("tr");
      tr.className = "is-clickable";
      tr.addEventListener("click", () => {
        if (expandedAuditSeqs.has(entry.sequenceId)) {
          expandedAuditSeqs.delete(entry.sequenceId);
        } else {
          expandedAuditSeqs.add(entry.sequenceId);
        }
        renderAuditTable();
      });

      const seqTd = document.createElement("td");
      seqTd.className = "mono";
      seqTd.textContent = String(entry.sequenceId);

      const timeTd = document.createElement("td");
      timeTd.className = "mono col-time";
      timeTd.title = entry.timestampUtc || "";
      timeTd.textContent = formatUtcTimestamp(entry.timestampUtc);

      const actorTd = document.createElement("td");
      actorTd.textContent = `${entry.actor} (${entry.actorRole})`;

      const actionTd = document.createElement("td");
      actionTd.className = "mono";
      actionTd.textContent = entry.action;

      const resTd = document.createElement("td");
      resTd.className = "mono col-resource";
      resTd.textContent = `${entry.resourceType}:${entry.resourceId}`;

      const outcomeTd = document.createElement("td");
      outcomeTd.appendChild(renderOutcomeBadge(entry.outcome));

      const hashTd = document.createElement("td");
      if (entry.entryHash) {
        const hashBtn = document.createElement("button");
        hashBtn.type = "button";
        hashBtn.className = "hash-btn";
        hashBtn.title = `Click to copy full SHA-256 hash: ${entry.entryHash}`;
        hashBtn.textContent = `${entry.entryHash.slice(0, 16)}...`;
        hashBtn.addEventListener("click", (evt) => {
          evt.stopPropagation();
          copyToClipboard(entry.entryHash, "Audit hash");
        });
        hashTd.appendChild(hashBtn);
      }

      tr.append(seqTd, timeTd, actorTd, actionTd, resTd, outcomeTd, hashTd);
      tbody.appendChild(tr);

      if (expandedAuditSeqs.has(entry.sequenceId)) {
        const detailTr = document.createElement("tr");
        detailTr.className = "audit-detail-row";
        const detailTd = document.createElement("td");
        detailTd.colSpan = 7;

        const grid = document.createElement("div");
        grid.className = "audit-detail-grid";
        grid.append(
          createAuditDetailCell("Auth Method", entry.authMethod),
          createAuditDetailCell("Source IP", entry.sourceIp),
          createAuditDetailCell("Entry ID", entry.entryId),
          createAuditDetailCell("Previous Hash", entry.previousHash),
          createAuditDetailCell("Entry Hash (SHA-256)", entry.entryHash),
          createAuditDetailCell("Event Metadata", entry.detailsJson)
        );
        detailTd.appendChild(grid);
        detailTr.appendChild(detailTd);
        tbody.appendChild(detailTr);
      }
    }
  }

  async function loadAudit(announceResult = false) {
    try {
      const data = await apiFetch("/api/v1/audit?limit=100");
      cachedAuditEntries = data.entries || [];
      cachedChainHealth = data.chainHealth || null;
      setText("navAuditCount", String(cachedAuditEntries.length));

      const chainPill = el("chainPill");
      if (chainPill) {
        if (cachedChainHealth && cachedChainHealth.isValid) {
          chainPill.textContent = `Audit Chain: Verified (${cachedChainHealth.totalEntries})`;
          chainPill.className = "topbar-meta status-ok";
          setText(
            "auditHealthNote",
            `SHA-256 hash chain verified across ${cachedChainHealth.totalEntries} ledger entries (${formatUtcTimestamp(cachedChainHealth.verifiedAtUtc)}). Click any row to inspect chain linkage.`
          );
          if (announceResult) {
            showToast(`Audit chain verified (${cachedChainHealth.totalEntries} entries intact).`, "ok");
          }
        } else {
          chainPill.textContent = "Audit Chain: TAMPER DETECTED";
          chainPill.className = "topbar-meta status-danger";
          setText("auditHealthNote", cachedChainHealth?.failureReason || "Audit chain integrity failure detected.");
          if (announceResult) {
            showToast("Audit chain integrity check failed!", "danger");
          }
        }
      }

      renderAuditTable();
      updateKpiStrip();
    } catch (err) {
      if (announceResult) {
        showToast(`Audit verification failed: ${err.message}`, "danger");
      }
    }
  }

  // =========================================================================
  // RBAC MATRIX WITH SEARCH FILTER (OKTA / ENTRA ADMIN CENTER)
  // =========================================================================
  function renderRbacMatrix() {
    const tbody = el("rbacMatrixBody");
    if (!tbody || !cachedRbacMatrix) return;

    const filter = (el("rbacFilter")?.value || "").trim().toLowerCase();
    const roles = (cachedRbacMatrix.roles || []).filter((roleDef) => {
      if (!filter) return true;
      return `${roleDef.role} ${roleDef.entraAppRoleValue} ${roleDef.description} ${(roleDef.permissions || []).join(" ")}`
        .toLowerCase()
        .includes(filter);
    });

    tbody.replaceChildren();
    if (!roles.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "No roles or permissions match the current filter.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const roleDef of roles) {
      const tr = document.createElement("tr");

      const roleTd = document.createElement("td");
      roleTd.className = "mono";
      roleTd.textContent = roleDef.role;

      const appRoleTd = document.createElement("td");
      appRoleTd.className = "mono";
      appRoleTd.textContent = roleDef.entraAppRoleValue;

      const descTd = document.createElement("td");
      descTd.textContent = roleDef.description;

      const permsTd = document.createElement("td");
      const permList = document.createElement("div");
      permList.className = "perm-list";
      for (const perm of roleDef.permissions || []) {
        const chip = document.createElement("span");
        chip.className = "perm-chip";
        chip.textContent = perm;
        permList.appendChild(chip);
      }
      permsTd.appendChild(permList);

      tr.append(roleTd, appRoleTd, descTd, permsTd);
      tbody.appendChild(tr);
    }
  }

  async function loadRbacMatrix() {
    if (!hasPerm("admin:rbac_read")) return;
    try {
      cachedRbacMatrix = await apiFetch("/api/v1/rbac/matrix");
      const mappedCount = Object.keys(cachedRbacMatrix.groupToRoleMap || {}).length;
      setText(
        "rbacMetaSummary",
        `RequireMappedRole: ${cachedRbacMatrix.requireMappedRole ? "true (fail-closed)" : "false"} · DefaultRole: ${cachedRbacMatrix.defaultRole} · AppRolePrefix: ${cachedRbacMatrix.appRolePrefix} · Mapped Groups: ${mappedCount}`
      );
      renderRbacMatrix();
    } catch {
      // Non-PlatformAdmin users never fetch or render RBAC matrix
    }
  }

  // =========================================================================
  // EVENT WIRING
  // =========================================================================
  el("sidebarToggleBtn")?.addEventListener("click", () => {
    const shell = el("socWorkspace");
    const btn = el("sidebarToggleBtn");
    if (!shell || !btn) return;
    const collapsed = shell.classList.toggle("is-sidebar-collapsed");
    btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
  });

  el("authPill")?.addEventListener("click", () => {
    if (!currentPrincipal) return;
    const pop = el("accountPopover");
    if (!pop) return;
    const isHidden = pop.classList.contains("hidden");
    setVisible("accountPopover", isHidden);
    el("authPill")?.setAttribute("aria-expanded", isHidden ? "true" : "false");
  });

  document.addEventListener("click", (evt) => {
    const wrap = el("authPill")?.closest(".account-menu-wrap");
    if (wrap && !wrap.contains(evt.target)) {
      closeAccountPopover();
    }
  });

  el("cmdPaletteBtn")?.addEventListener("click", openCommandPalette);
  el("cmdBackdrop")?.addEventListener("click", closeCommandPalette);
  el("cmdInput")?.addEventListener("input", (evt) => {
    cmdSelectedIndex = 0;
    renderCommandPalette(evt.target.value);
  });

  document.addEventListener("keydown", (evt) => {
    if ((evt.metaKey || evt.ctrlKey) && evt.key.toLowerCase() === "k") {
      if (currentPrincipal) {
        evt.preventDefault();
        const isOpen = !el("cmdModal")?.classList.contains("hidden");
        if (isOpen) closeCommandPalette();
        else openCommandPalette();
      }
      return;
    }

    if (evt.key === "Escape") {
      closeCommandPalette();
      closeCaseDrawer();
      closeAccountPopover();
      return;
    }

    if (!el("cmdModal")?.classList.contains("hidden") && cmdItems.length > 0) {
      if (evt.key === "ArrowDown") {
        evt.preventDefault();
        cmdSelectedIndex = (cmdSelectedIndex + 1) % cmdItems.length;
        renderCommandPalette(el("cmdInput")?.value || "");
      } else if (evt.key === "ArrowUp") {
        evt.preventDefault();
        cmdSelectedIndex = (cmdSelectedIndex - 1 + cmdItems.length) % cmdItems.length;
        renderCommandPalette(el("cmdInput")?.value || "");
      } else if (evt.key === "Enter") {
        evt.preventDefault();
        const chosen = cmdItems[cmdSelectedIndex];
        if (chosen) {
          closeCommandPalette();
          chosen.run();
        }
      }
    }
  });

  document.querySelectorAll(".rail-link[data-nav-target]").forEach((link) => {
    link.addEventListener("click", () => {
      const targetId = link.getAttribute("data-nav-target");
      if (targetId) setActiveNav(targetId);
    });
  });

  document.querySelectorAll("[data-quick-launch-profile]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const profile = btn.getAttribute("data-quick-launch-profile");
      if (profile) quickLaunchBrowserProfile(profile, btn);
    });
  });

  document.querySelectorAll("[data-sample-ioc]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const val = chip.getAttribute("data-sample-ioc") || "";
      const input = el("quickIntelInput");
      if (input) {
        input.value = val;
        input.focus();
      }
    });
  });

  document.querySelectorAll(".facet-chip[data-verdict-facet]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const val = chip.getAttribute("data-verdict-facet") || "all";
      const sel = el("caseVerdictFilter");
      if (sel) sel.value = val;
      renderCasesTable();
    });
  });

  el("caseDrawerCloseBtn")?.addEventListener("click", closeCaseDrawer);
  el("caseDrawerBackdrop")?.addEventListener("click", closeCaseDrawer);

  el("refreshAllBtn")?.addEventListener("click", () => syncAllWorkspace(true));

  el("quickLaunchIntelBtn")?.addEventListener("click", () => {
    openLivePreview("/cyberbro");
    scrollToSection("cyberbroCard");
    el("quickIntelInput")?.focus();
  });

  el("quickLaunchUrlBtn")?.addEventListener("click", () => {
    scrollToSection("analystFormsGrid");
    el("caseTitle")?.focus();
  });

  el("quickLaunchFileBtn")?.addEventListener("click", () => {
    scrollToSection("sampleCard");
    el("sampleFile")?.focus();
  });

  el("quickLaunchChamberBtn")?.addEventListener("click", () => {
    scrollToSection("chambersCard");
  });

  el("cyberbroLiveBtn")?.addEventListener("click", () => openLivePreview("/cyberbro"));
  el("cyberbroEmptyLaunchBtn")?.addEventListener("click", () => openLivePreview("/cyberbro"));
  el("cyberbroHistoryBtn")?.addEventListener("click", () => openLivePreview("/history"));

  el("toggleLaunchChamberBtn")?.addEventListener("click", () => {
    const wrap = el("standaloneChamberFormWrap");
    if (!wrap) return;
    const isHidden = wrap.classList.contains("hidden");
    setVisible("standaloneChamberFormWrap", isHidden);
    if (isHidden) el("standaloneCaseId")?.focus();
  });

  el("cancelStandaloneChamberBtn")?.addEventListener("click", () => {
    setVisible("standaloneChamberFormWrap", false);
  });

  el("standaloneChamberForm")?.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const btn = el("standaloneLaunchBtn");
    const caseId = (el("standaloneCaseId")?.value || "").trim() || "CASE-ADHOC";
    const targetUrl = (el("standaloneTargetUrl")?.value || "").trim() || null;
    const browserProfile = el("standaloneProfile")?.value || "Firefox";
    const ttlMinutes = Number(el("standaloneTtl")?.value) || 15;

    if (btn) btn.disabled = true;
    try {
      const created = await apiFetch("/api/v1/chambers/launch", {
        method: "POST",
        body: JSON.stringify({ caseId, targetUrl, browserProfile, ttlMinutes })
      });
      showToast(`Chamber ${created.chamberId} provisioned (${created.browserProfile}).`, "ok");
      setVisible("standaloneChamberFormWrap", false);
      if (el("standaloneTargetUrl")) el("standaloneTargetUrl").value = "";
      await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
    } catch (err) {
      showToast(`Chamber provisioning failed: ${err.message}`, "danger");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  el("startDemoBtn")?.addEventListener("click", () => {
    setVisible("demoBanner", true);
    updateDemoUi(1);
    scrollToSection("quickStartHub");
  });

  el("closeDemoBtn")?.addEventListener("click", () => {
    setVisible("demoBanner", false);
  });

  el("demoOpenLiveBtn")?.addEventListener("click", () => {
    openLivePreview(lastAnalysisId ? `/results/${encodeURIComponent(lastAnalysisId)}` : "/cyberbro");
    updateDemoUi(3);
    scrollToSection("cyberbroCard");
  });

  el("demoNextBtn")?.addEventListener("click", async () => {
    if (demoStage === 1) {
      if (hasPerm("cases:create")) {
        el("caseTitle").value = "Demo: Suspected Credential Phishing Alert";
        el("targetUrl").value = "";
        el("rawInput").value = "Observed indicator hxxps://login-microsoft-verify[.]xyz/oauth?session=demo from 1.1.1.1 referencing CVE-2026-1337";
        el("runPhishing").checked = false;
        el("runCyberbro").checked = true;
        el("launchNeko").checked = false;
        el("caseForm").requestSubmit();
      } else if (hasPerm("enrich:cyberbro")) {
        el("quickIntelInput").value = "1.1.1.1";
        el("quickIntelForm").requestSubmit();
      }
      updateDemoUi(2);
    } else if (demoStage === 2) {
      openLivePreview(lastAnalysisId ? `/results/${encodeURIComponent(lastAnalysisId)}` : "/cyberbro");
      updateDemoUi(3);
      scrollToSection("cyberbroCard");
    } else {
      scrollToSection("auditCard");
    }
  });

  el("quickIntelForm")?.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const rawText = (el("quickIntelInput")?.value || "").trim();
    if (!rawText) return;

    const btn = el("quickIntelSubmitBtn");
    const summary = el("quickIntelSummary");
    btn.disabled = true;
    summary.classList.remove("hidden");
    summary.textContent = "Querying threat intelligence engines...";

    try {
      const report = await apiFetch("/api/v1/enrich/cyberbro", {
        method: "POST",
        body: JSON.stringify({ rawText })
      });

      lastAnalysisId = report.analysisId || null;
      const verdict = report.maliciousEngineCount > 0
        ? "Malicious"
        : report.suspiciousEngineCount > 0
          ? "Suspicious"
          : report.completed
            ? "Benign"
            : "Unknown";

      renderSummaryCard("quickIntelSummary", {
        verdict,
        iocCount: (report.submittedIndicators || []).length,
        analysisId: report.analysisId || null,
        extraText: report.completed
          ? `${report.maliciousEngineCount} malicious · ${report.suspiciousEngineCount} suspicious`
          : (report.errorMessage || "Live preview ready")
      });

      openLivePreview(report.analysisId ? `/results/${encodeURIComponent(report.analysisId)}` : "/cyberbro");
      await loadAudit();
    } catch (err) {
      summary.textContent = `Error: ${err.message}`;
      showToast(`Threat intel lookup failed: ${err.message}`, "danger");
    } finally {
      btn.disabled = false;
    }
  });

  el("copyTriageJsonBtn")?.addEventListener("click", () => {
    copyToClipboard(el("triageOutput")?.textContent || "", "Case JSON");
  });

  el("copySampleJsonBtn")?.addEventListener("click", () => {
    copyToClipboard(el("sampleOutput")?.textContent || "", "Artifact JSON");
  });

  el("caseFilter")?.addEventListener("input", renderCasesTable);
  el("caseVerdictFilter")?.addEventListener("change", renderCasesTable);
  el("chamberStatusFilter")?.addEventListener("change", renderChambersTable);
  el("auditFilter")?.addEventListener("input", renderAuditTable);
  el("auditOutcomeFilter")?.addEventListener("change", renderAuditTable);
  el("rbacFilter")?.addEventListener("input", renderRbacMatrix);

  el("devLoginBtn").addEventListener("click", async () => {
    setText("authError", "");
    const btn = el("devLoginBtn");
    btn.disabled = true;
    try {
      await apiFetch("/api/v1/auth/dev-login", {
        method: "POST",
        body: JSON.stringify({
          email: el("devEmail").value,
          displayName: el("devEmail").value,
          roles: [el("devRole").value]
        })
      });
      await loadAuthStatus();
    } catch (err) {
      setText("authError", `Login failed: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  el("logoutBtn").addEventListener("click", async () => {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
    } catch {
      // Proceed to clear local UI state even if session already expired
    } finally {
      applyUnauthenticatedView(false);
      await loadAuthStatus();
    }
  });

  el("caseForm").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const out = el("triageOutput");
    const submitBtn = el("runTriageBtn");
    setVisible("triageOutputPanel", true);
    out.classList.remove("hidden");
    out.textContent = "Running triage...";
    if (submitBtn) submitBtn.disabled = true;

    try {
      const result = await apiFetch("/api/v1/cases", {
        method: "POST",
        body: JSON.stringify({
          title: el("caseTitle").value,
          targetUrl: el("targetUrl").value || null,
          rawInput: el("rawInput").value || null,
          runPhishingInspection: el("runPhishing").checked,
          runCyberbro: el("runCyberbro").checked,
          launchDetonationChamber: hasPerm("chambers:launch") && el("launchNeko").checked,
          browserProfile: el("browserProfile").value,
          chamberTtlMinutes: Number(el("chamberTtl").value) || 15
        })
      });

      if (result.cyberbroReport && result.cyberbroReport.analysisId) {
        lastAnalysisId = result.cyberbroReport.analysisId;
      }

      renderSummaryCard("triageSummaryCard", {
        verdict: result.verdict,
        riskScore: result.riskScore,
        iocCount: (result.extractedIocs || []).length,
        analysisId: result.cyberbroReport ? result.cyberbroReport.analysisId : null,
        caseId: result.caseId,
        extraText: `Case ${result.caseId}`
      });

      out.textContent = JSON.stringify(result, null, 2);
      showToast(`Case ${result.caseId} created (${result.verdict}).`, "ok");
      await Promise.all([loadCases(), loadChambers(), loadHealth(true), loadAudit()]);
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
      showToast(`Triage failed: ${err.message}`, "danger");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  el("sampleForm").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const out = el("sampleOutput");
    const fileInput = el("sampleFile");
    const submitBtn = el("analyzeArtifactBtn");
    if (!fileInput.files || !fileInput.files[0]) return;

    const file = fileInput.files[0];
    if (file.size > MAX_SAMPLE_BYTES) {
      showToast("Artifact exceeds the 25 MiB analysis size limit.", "danger");
      return;
    }

    setVisible("sampleOutputPanel", true);
    out.classList.remove("hidden");
    out.textContent = "Hashing & analysing artefact...";
    if (submitBtn) submitBtn.disabled = true;

    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      const contentBase64 = uint8ArrayToBase64(bytes);

      const result = await apiFetch("/api/v1/artifacts/analyze", {
        method: "POST",
        body: JSON.stringify({
          fileName: file.name,
          contentBase64,
          runCyberbroHashLookup: el("sampleCyberbro").checked
        })
      });

      renderSummaryCard("sampleSummaryCard", {
        verdict: result.verdict,
        riskScore: result.riskScore,
        iocCount: (result.carvedIocs || []).length,
        extraText: `${result.detectedFileType} · Entropy ${Number(result.shannonEntropy || 0).toFixed(2)} · ${(result.matchedRules || []).length} rule match(es)`
      });

      out.textContent = JSON.stringify(result, null, 2);
      showToast(`Artefact ${file.name} analysed (${result.verdict}).`, "ok");
      await Promise.all([loadCases(), loadAudit()]);
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
      showToast(`Artifact analysis failed: ${err.message}`, "danger");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  el("refreshChambersBtn")?.addEventListener("click", async () => {
    await loadChambers();
    showToast("Detonation chambers refreshed.", "info");
  });

  el("quarantineAllBtn")?.addEventListener("click", async () => {
    if (!hasPerm("chambers:quarantine")) return;
    const running = cachedChambers.filter((c) => c.status === "Running");
    if (!running.length) return;
    const btn = el("quarantineAllBtn");
    const reason = (el("quarantineReasonInput")?.value || "").trim() || "Bulk administrator quarantine from SOC Console";
    if (btn) btn.disabled = true;
    try {
      await Promise.all(
        running.map((ch) =>
          apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/quarantine`, {
            method: "POST",
            body: JSON.stringify({ reason, terminateUpstreamSession: false })
          })
        )
      );
      showToast(`Quarantined ${running.length} active workspace${running.length === 1 ? "" : "s"}.`, "warn");
      await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
    } catch (err) {
      showToast(`Bulk quarantine failed: ${err.message}`, "danger");
    } finally {
      if (btn) btn.disabled = false;
      updateKpiStrip();
    }
  });

  el("refreshCasesBtn")?.addEventListener("click", async () => {
    await loadCases();
    showToast("Investigation cases refreshed.", "info");
  });

  el("verifyAuditBtn")?.addEventListener("click", () => loadAudit(true));

  loadAuthStatus();
})();
