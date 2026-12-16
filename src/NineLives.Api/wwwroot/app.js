(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  let currentPermissions = new Set();
  let currentUserEmail = "analyst";
  let cachedCases = [];
  let cachedAuditEntries = [];
  let activeTab = "investigate";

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

  function switchTab(tabName) {
    activeTab = tabName;
    document.querySelectorAll(".tab-btn[data-tab]").forEach((btn) => {
      if (btn.getAttribute("data-tab") === tabName) btn.classList.add("is-active");
      else btn.classList.remove("is-active");
    });

    document.querySelectorAll(".tab-panel[data-panel]").forEach((panel) => {
      if (panel.getAttribute("data-panel") === tabName) panel.classList.remove("hidden");
      else panel.classList.add("hidden");
    });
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

    if (response.status === 401 && url !== "/api/v1/auth/status" && url !== "/api/v1/auth/dev-login") {
      applyUnauthenticatedView(false);
      setText("authError", "Your session expired. Sign in with SSO to continue.");
      throw new Error("Session expired");
    }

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
    else if (status === "Burned") span.classList.add("pill-warn");
    else if (status === "Failed") span.classList.add("pill-danger");
    return span;
  }

  function openLivePreview(path, statusNote) {
    if (!hasPerm("enrich:cyberbro")) return;
    const frame = el("cyberbroFrame");
    const empty = el("cyberbroEmptyState");
    if (!frame || !empty) return;
    frame.src = path;
    empty.classList.add("hidden");
    frame.classList.remove("hidden");
    if (statusNote) setText("cyberbroStatusText", statusNote);
  }

  function extractFirstUrl(text) {
    const match = (text || "").match(/https?:\/\/[^\s"'<>]+/i);
    return match ? match[0] : null;
  }

  function renderCaseVerdict(result) {
    const stage = el("triageSummaryCard");
    if (!stage) return;
    stage.replaceChildren();

    const topRow = document.createElement("div");
    topRow.className = "result-top-row";

    const meta = document.createElement("div");
    meta.className = "verdict-meta";
    meta.appendChild(renderVerdictBadge(result.verdict));

    const riskBadge = document.createElement("span");
    riskBadge.className = "badge";
    riskBadge.textContent = `Risk ${result.riskScore}/100`;
    meta.appendChild(riskBadge);

    const iocCount = (result.extractedIocs || []).length;
    const iocBadge = document.createElement("span");
    iocBadge.className = "badge";
    iocBadge.textContent = `${iocCount} IoC${iocCount === 1 ? "" : "s"}`;
    meta.appendChild(iocBadge);

    const caseLabel = document.createElement("span");
    caseLabel.className = "mono muted";
    caseLabel.textContent = result.caseId;
    meta.appendChild(caseLabel);

    const actions = document.createElement("div");
    actions.className = "btn-group";

    const analysisId = result.cyberbroReport && result.cyberbroReport.analysisId
      ? result.cyberbroReport.analysisId
      : null;

    if (analysisId && hasPerm("enrich:cyberbro")) {
      const reportBtn = document.createElement("button");
      reportBtn.type = "button";
      reportBtn.className = "btn btn-secondary btn-sm";
      reportBtn.textContent = "Reload Live Report";
      reportBtn.addEventListener("click", () => {
        openLivePreview(`/results/${encodeURIComponent(analysisId)}`, `Live report for ${result.caseId}`);
      });
      actions.appendChild(reportBtn);
    }

    const firstUrl = (result.extractedIocs || []).find((i) => i.type === "Url")?.value || null;
    const existingChamber = (result.chambers || []).find((ch) => ch.status === "Running");

    if (existingChamber && hasPerm("chambers:access")) {
      const openChBtn = document.createElement("button");
      openChBtn.type = "button";
      openChBtn.className = "btn btn-ember btn-sm";
      openChBtn.textContent = "Open Isolated Browser";
      openChBtn.addEventListener("click", () => openChamberWindow(existingChamber.chamberId, openChBtn));
      actions.appendChild(openChBtn);
    } else if (hasPerm("chambers:launch")) {
      const launchBtn = document.createElement("button");
      launchBtn.type = "button";
      launchBtn.className = "btn btn-ember btn-sm";
      launchBtn.dataset.testid = "inline-launch-chamber-btn";
      launchBtn.textContent = "Open Isolated Browser";
      launchBtn.addEventListener("click", async () => {
        launchBtn.disabled = true;
        launchBtn.textContent = "Launching...";
        try {
          const chamber = await apiFetch("/api/v1/chambers/launch", {
            method: "POST",
            body: JSON.stringify({
              caseId: result.caseId,
              targetUrl: firstUrl,
              browserProfile: el("browserProfile")?.value || "Firefox",
              ttlMinutes: Number(el("chamberTtl")?.value) || 15
            })
          });
          await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
          switchTab("chambers");
          launchBtn.textContent = `Launched ${chamber.chamberId}`;
        } catch (err) {
          launchBtn.textContent = `Launch failed: ${err.message}`;
          launchBtn.disabled = false;
        }
      });
      actions.appendChild(launchBtn);
    }

    topRow.append(meta, actions);
    stage.appendChild(topRow);

    const findings = (result.phishingInspections || [])
      .flatMap((p) => p.findings || [])
      .filter((f) => !String(f).startsWith("SSRF Guard blocked"))
      .slice(0, 4);

    if (findings.length > 0) {
      const findingRow = document.createElement("div");
      findingRow.className = "ioc-chips";
      for (const finding of findings) {
        const chip = document.createElement("span");
        chip.className = "badge pill-warn";
        chip.textContent = finding;
        findingRow.appendChild(chip);
      }
      stage.appendChild(findingRow);
    }

    if (iocCount > 0) {
      const chips = document.createElement("div");
      chips.className = "ioc-chips";
      for (const ioc of (result.extractedIocs || []).slice(0, 8)) {
        const chip = document.createElement("span");
        chip.className = "perm-chip";
        chip.textContent = `${ioc.type}: ${ioc.defangedValue}`;
        chips.appendChild(chip);
      }
      stage.appendChild(chips);
    }

    stage.classList.remove("hidden");
  }

  function renderSampleVerdict(result) {
    const stage = el("sampleSummaryCard");
    if (!stage) return;
    stage.replaceChildren();

    const topRow = document.createElement("div");
    topRow.className = "result-top-row";

    const meta = document.createElement("div");
    meta.className = "verdict-meta";
    meta.appendChild(renderVerdictBadge(result.verdict));

    const riskBadge = document.createElement("span");
    riskBadge.className = "badge";
    riskBadge.textContent = `Risk ${result.riskScore}/100`;
    meta.appendChild(riskBadge);

    const info = document.createElement("span");
    info.className = "muted mono";
    info.textContent = `${result.detectedFileType} · Entropy ${Number(result.shannonEntropy || 0).toFixed(2)} · SHA-256 ${String(result.sha256 || "").slice(0, 16)}...`;
    meta.appendChild(info);

    topRow.appendChild(meta);
    stage.appendChild(topRow);

    if ((result.matchedRules || []).length > 0) {
      const chips = document.createElement("div");
      chips.className = "ioc-chips";
      for (const rule of result.matchedRules) {
        const chip = document.createElement("span");
        chip.className = "badge pill-danger";
        chip.textContent = `${rule.ruleId}: ${rule.ruleName}`;
        chips.appendChild(chip);
      }
      stage.appendChild(chips);
    }

    stage.classList.remove("hidden");
  }

  async function openChamberWindow(chamberId, buttonEl) {
    if (buttonEl) buttonEl.disabled = true;
    try {
      const tok = await apiFetch(`/api/v1/chambers/${encodeURIComponent(chamberId)}/token`, {
        method: "POST"
      });
      if (tok && tok.roomPassword) {
        try {
          await fetch(`/chambers/${encodeURIComponent(chamberId)}/api/login`, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              username: currentUserEmail || "analyst",
              password: tok.roomPassword
            })
          });
        } catch {
          // Chamber container may still be booting; user can connect directly in the opened tab
        }
      }
      window.open(tok.cleanAccessUrl || tok.accessUrl, "_blank", "noopener,noreferrer");
      await loadAudit();
    } finally {
      if (buttonEl) buttonEl.disabled = false;
    }
  }

  function clearWorkspaceData() {
    cachedCases = [];
    cachedAuditEntries = [];

    for (const tbodyId of ["casesBody", "chambersBody", "auditBody", "rbacMatrixBody"]) {
      const tbody = el(tbodyId);
      if (tbody) tbody.replaceChildren();
    }

    for (const outId of ["triageOutput", "sampleOutput", "triageSummaryCard", "sampleSummaryCard"]) {
      const out = el(outId);
      if (out) {
        out.replaceChildren();
        out.classList.add("hidden");
      }
    }

    setVisible("triageRawDetails", false);
    setVisible("sampleRawDetails", false);

    const frame = el("cyberbroFrame");
    if (frame) {
      frame.removeAttribute("src");
      frame.classList.add("hidden");
    }
    setVisible("cyberbroEmptyState", true);
    setText("cyberbroStatusText", "Interactive multi-engine analysis preview.");

    for (const inputId of ["investigateInput", "caseTitle", "caseFilter", "auditFilter"]) {
      const input = el(inputId);
      if (input) input.value = "";
    }

    const launchNeko = el("launchNeko");
    if (launchNeko) launchNeko.checked = false;

    setText("rbacMetaSummary", "");
    setText("chainPill", "Audit Chain: Checking...");
    setText("chamberPill", "Active Lives: 0");
    setText("navChambersCount", "0");
    setText("navCasesCount", "0");
  }

  function applyUnauthenticatedView(devBootstrapEnabled) {
    currentPermissions = new Set();
    clearWorkspaceData();

    setVisible("authGate", true);
    setVisible("socWorkspace", false);
    setVisible("primaryTabs", false);
    setVisible("chainPill", false);
    setVisible("chamberPill", false);
    setVisible("logoutBtn", false);
    setVisible("rbacCard", false);
    setVisible("tabAccess", false);
    setVisible("devAuthSection", Boolean(devBootstrapEnabled));

    const authPill = el("authPill");
    if (authPill) {
      authPill.textContent = "Sign in required";
      authPill.className = "pill pill-warn";
    }
  }

  function applyRolePermissions() {
    const canCreateCases = hasPerm("cases:create");
    const canEnrich = hasPerm("enrich:cyberbro");
    const canLaunchChambers = hasPerm("chambers:launch");
    const canAnalyzeArtifacts = hasPerm("artifacts:analyze");
    const canExportAudit = hasPerm("audit:export");
    const canReadRbac = hasPerm("admin:rbac_read");
    const canInvestigate = canCreateCases || canEnrich;

    setVisible("tabInvestigate", canInvestigate);
    setVisible("triageCard", canCreateCases);
    setVisible("cyberbroCard", canEnrich);
    setVisible("launchNekoWrap", canLaunchChambers);
    if (!canLaunchChambers) {
      const launchNeko = el("launchNeko");
      if (launchNeko) launchNeko.checked = false;
    }

    setVisible("tabScan", canAnalyzeArtifacts);
    setVisible("sampleCard", canAnalyzeArtifacts);
    setVisible("launchQuickChamberBtn", canLaunchChambers);
    setVisible("exportCefBtn", canExportAudit);
    setVisible("tabAccess", canReadRbac);
    setVisible("rbacCard", canReadRbac);

    if (canInvestigate) {
      switchTab("investigate");
    } else {
      switchTab("history");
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

  async function loadAuthStatus() {
    try {
      const status = await apiFetch("/api/v1/auth/status");
      if (status && status.authenticated && status.principal) {
        currentPermissions = new Set(status.permissions || []);
        currentUserEmail = status.principal.email || "analyst";

        const roles = (status.principal.roles || []).join(", ");
        const authPill = el("authPill");
        if (authPill) {
          authPill.textContent = `${status.principal.email} (${roles})`;
          authPill.className = "pill pill-ok";
        }

        setVisible("authGate", false);
        setVisible("socWorkspace", true);
        setVisible("primaryTabs", true);
        setVisible("chainPill", true);
        setVisible("chamberPill", true);
        setVisible("logoutBtn", true);

        applyRolePermissions();

        const loaders = [loadHealth(true)];
        if (hasPerm("cases:read")) loaders.push(loadCases());
        if (hasPerm("chambers:read")) loaders.push(loadChambers());
        if (hasPerm("audit:read")) loaders.push(loadAudit());
        if (hasPerm("admin:rbac_read")) loaders.push(loadRbacMatrix());
        await Promise.all(loaders);
      } else {
        applyUnauthenticatedView(Boolean(status && status.devBootstrapEnabled));
      }
    } catch {
      applyUnauthenticatedView(false);
      setText("authError", "Unable to contact authentication service.");
    }
  }

  async function loadChambers() {
    const tbody = el("chambersBody");
    if (!tbody) return;
    try {
      const chambers = await apiFetch("/api/v1/chambers");
      setText("navChambersCount", String(chambers.length));
      tbody.replaceChildren();
      if (!chambers.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "muted";
        td.textContent = "No detonation chambers provisioned yet.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      const canAccess = hasPerm("chambers:access");
      const canBurn = hasPerm("chambers:burn");

      for (const ch of chambers) {
        const tr = document.createElement("tr");

        const idTd = document.createElement("td");
        idTd.className = "mono";
        idTd.textContent = ch.chamberId;

        const profileTd = document.createElement("td");
        profileTd.textContent = ch.browserProfile;

        const targetTd = document.createElement("td");
        targetTd.textContent = ch.targetUrl || ch.sampleSha256 || "clean-room";

        const statusTd = document.createElement("td");
        statusTd.appendChild(renderStatusBadge(ch.status));

        const expTd = document.createElement("td");
        expTd.className = "mono";
        expTd.textContent = ch.expiresAtUtc;

        const actionTd = document.createElement("td");
        if (ch.status === "Running") {
          if (canAccess || canBurn) {
            const btnWrap = document.createElement("div");
            btnWrap.className = "btn-group";

            if (canAccess) {
              const openBtn = document.createElement("button");
              openBtn.className = "btn btn-primary btn-sm";
              openBtn.type = "button";
              openBtn.dataset.testid = "open-chamber-btn";
              openBtn.textContent = "Open Chamber";
              openBtn.addEventListener("click", () => openChamberWindow(ch.chamberId, openBtn));
              btnWrap.appendChild(openBtn);
            }

            if (canBurn) {
              const burnBtn = document.createElement("button");
              burnBtn.className = "btn btn-danger btn-sm";
              burnBtn.type = "button";
              burnBtn.dataset.testid = "burn-chamber-btn";
              burnBtn.textContent = "Burn Life";
              burnBtn.addEventListener("click", async () => {
                burnBtn.disabled = true;
                try {
                  await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/burn`, {
                    method: "POST",
                    body: JSON.stringify({ reason: "Analyst burned life from console" })
                  });
                  await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
                } finally {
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
        } else {
          actionTd.className = "muted";
          actionTd.textContent = ch.burnReason || "Burned";
        }

        tr.append(idTd, profileTd, targetTd, statusTd, expTd, actionTd);
        tbody.appendChild(tr);
      }
    } catch {
      // Unauthenticated or insufficient role
    }
  }

  function renderCasesTable() {
    const tbody = el("casesBody");
    if (!tbody) return;
    const filter = (el("caseFilter")?.value || "").trim().toLowerCase();
    const visible = filter
      ? cachedCases.filter((c) =>
          `${c.caseId} ${c.title} ${c.source} ${c.verdict}`.toLowerCase().includes(filter)
        )
      : cachedCases;

    tbody.replaceChildren();
    if (!visible.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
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
      riskTd.className = "mono";
      riskTd.textContent = `${c.riskScore}/100`;

      const iocTd = document.createElement("td");
      iocTd.className = "mono";
      iocTd.textContent = String((c.extractedIocs || []).length);

      const timeTd = document.createElement("td");
      timeTd.className = "mono";
      timeTd.textContent = c.createdAtUtc;

      tr.append(idTd, titleTd, srcTd, verdictTd, riskTd, iocTd, timeTd);
      tbody.appendChild(tr);
    }
  }

  async function loadCases() {
    try {
      cachedCases = await apiFetch("/api/v1/cases?limit=25");
      setText("navCasesCount", String(cachedCases.length));
      renderCasesTable();
    } catch {
      // Ignored until signed in
    }
  }

  function renderAuditTable() {
    const tbody = el("auditBody");
    if (!tbody) return;
    const filter = (el("auditFilter")?.value || "").trim().toLowerCase();
    const visible = filter
      ? cachedAuditEntries.filter((e) =>
          `${e.actor} ${e.actorRole} ${e.action} ${e.resourceType} ${e.resourceId} ${e.outcome}`
            .toLowerCase()
            .includes(filter)
        )
      : cachedAuditEntries;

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
      const vals = [
        String(entry.sequenceId),
        entry.timestampUtc,
        `${entry.actor} (${entry.actorRole})`,
        entry.action,
        `${entry.resourceType}:${entry.resourceId}`,
        entry.outcome,
        entry.entryHash ? `${entry.entryHash.slice(0, 16)}...` : ""
      ];
      vals.forEach((v, idx) => {
        const td = document.createElement("td");
        if (idx === 0 || idx === 1 || idx === 6) td.className = "mono";
        td.textContent = v;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  }

  async function loadAudit() {
    try {
      const data = await apiFetch("/api/v1/audit?limit=50");
      cachedAuditEntries = data.entries || [];

      const chainPill = el("chainPill");
      if (chainPill) {
        if (data.chainHealth && data.chainHealth.isValid) {
          chainPill.textContent = `Audit Chain: Verified (${data.chainHealth.totalEntries})`;
          chainPill.className = "pill pill-ok";
        } else {
          chainPill.textContent = "Audit Chain: TAMPER DETECTED";
          chainPill.className = "pill pill-danger";
        }
      }

      renderAuditTable();
    } catch {
      // Ignored if unauthorized
    }
  }

  async function loadRbacMatrix() {
    const tbody = el("rbacMatrixBody");
    if (!tbody || !hasPerm("admin:rbac_read")) return;
    try {
      const matrix = await apiFetch("/api/v1/rbac/matrix");
      const mappedCount = Object.keys(matrix.groupToRoleMap || {}).length;
      setText(
        "rbacMetaSummary",
        `RequireMappedRole: ${matrix.requireMappedRole ? "true (fail-closed)" : "false"} · DefaultRole: ${matrix.defaultRole} · AppRolePrefix: ${matrix.appRolePrefix} · Mapped Groups: ${mappedCount}`
      );

      tbody.replaceChildren();
      for (const roleDef of matrix.roles || []) {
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
    } catch {
      // Non-PlatformAdmin users never fetch or render RBAC matrix
    }
  }

  async function runInvestigation({ rawInput, title, runPhishingInspection, forcePhishingInspection = false }) {
    const submitBtn = el("investigateSubmitBtn");
    const demoBtn = el("phishingDemoBtn");
    const out = el("triageOutput");
    const rawDetails = el("triageRawDetails");

    submitBtn.disabled = true;
    if (demoBtn) demoBtn.disabled = true;
    setText("cyberbroStatusText", "Analyzing indicators and loading live report...");

    try {
      const candidateUrl = runPhishingInspection ? extractFirstUrl(rawInput) : null;
      const effectiveTitle = (title || "").trim() || `Investigation: ${rawInput.slice(0, 56)}`;

      const result = await apiFetch("/api/v1/cases", {
        method: "POST",
        body: JSON.stringify({
          title: effectiveTitle,
          targetUrl: candidateUrl,
          rawInput,
          runPhishingInspection: Boolean(forcePhishingInspection || (runPhishingInspection && candidateUrl)),
          runCyberbro: hasPerm("enrich:cyberbro"),
          launchDetonationChamber: hasPerm("chambers:launch") && Boolean(el("launchNeko")?.checked),
          browserProfile: el("browserProfile")?.value || "Firefox",
          chamberTtlMinutes: Number(el("chamberTtl")?.value) || 15
        })
      });

      renderCaseVerdict(result);
      out.textContent = JSON.stringify(result, null, 2);
      out.classList.remove("hidden");
      rawDetails.classList.remove("hidden");

      const analysisId = result.cyberbroReport && result.cyberbroReport.analysisId
        ? result.cyberbroReport.analysisId
        : null;

      if (hasPerm("enrich:cyberbro")) {
        openLivePreview(
          analysisId ? `/results/${encodeURIComponent(analysisId)}` : "/cyberbro",
          analysisId ? `Live report for ${result.caseId}` : "Live analyzer ready"
        );
      }

      await Promise.all([loadCases(), loadChambers(), loadHealth(true), loadAudit()]);
    } catch (err) {
      const stage = el("triageSummaryCard");
      stage.replaceChildren();
      const errP = document.createElement("p");
      errP.className = "error-text";
      errP.textContent = `Analysis failed: ${err.message}`;
      stage.appendChild(errP);
      stage.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      if (demoBtn) demoBtn.disabled = false;
    }
  }

  // Primary tab clicks
  document.querySelectorAll(".tab-btn[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      if (target) switchTab(target);
    });
  });

  // 1-Click Phishing Demo (Client-Ready!)
  el("phishingDemoBtn")?.addEventListener("click", async () => {
    const demoInput = "hxxps://login-microsoft-verify[.]xyz/oauth?session=demo 1.1.1.1 CVE-2026-1337";
    el("investigateInput").value = demoInput;
    el("caseTitle").value = "Demo: Suspected Credential Phishing Alert";
    await runInvestigation({
      rawInput: demoInput,
      title: "Demo: Suspected Credential Phishing Alert",
      runPhishingInspection: true,
      forcePhishingInspection: true
    });
  });

  el("caseForm")?.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const rawInput = (el("investigateInput")?.value || "").trim();
    if (!rawInput) return;
    await runInvestigation({
      rawInput,
      title: el("caseTitle")?.value || "",
      runPhishingInspection: true
    });
  });

  el("cyberbroLiveBtn")?.addEventListener("click", () => openLivePreview("/cyberbro", "Interactive analyzer"));
  el("cyberbroEmptyLaunchBtn")?.addEventListener("click", () => openLivePreview("/cyberbro", "Interactive analyzer"));
  el("cyberbroHistoryBtn")?.addEventListener("click", () => openLivePreview("/history", "Analysis history"));

  el("launchQuickChamberBtn")?.addEventListener("click", async () => {
    const btn = el("launchQuickChamberBtn");
    btn.disabled = true;
    try {
      const c = await apiFetch("/api/v1/cases", {
        method: "POST",
        body: JSON.stringify({
          title: "Clean Isolated Browser Session",
          rawInput: "Manual clean-room browser detonation session",
          runPhishingInspection: false,
          runCyberbro: false,
          launchDetonationChamber: true,
          browserProfile: "Firefox",
          chamberTtlMinutes: 15
        })
      });
      await Promise.all([loadChambers(), loadCases(), loadHealth(true), loadAudit()]);
      if (c && c.chambers && c.chambers[0]) {
        btn.textContent = "New Isolated Browser";
      }
    } finally {
      btn.disabled = false;
    }
  });

  el("sampleForm")?.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const out = el("sampleOutput");
    const rawDetails = el("sampleRawDetails");
    const fileInput = el("sampleFile");
    if (!fileInput.files || !fileInput.files[0]) return;

    const btn = el("sampleSubmitBtn");
    btn.disabled = true;
    try {
      const file = fileInput.files[0];
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      let binary = "";
      for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
      const contentBase64 = btoa(binary);

      const result = await apiFetch("/api/v1/artifacts/analyze", {
        method: "POST",
        body: JSON.stringify({
          fileName: file.name,
          contentBase64,
          runCyberbroHashLookup: el("sampleCyberbro").checked
        })
      });

      renderSampleVerdict(result);
      out.textContent = JSON.stringify(result, null, 2);
      out.classList.remove("hidden");
      rawDetails.classList.remove("hidden");
      await Promise.all([loadCases(), loadAudit()]);
    } catch (err) {
      const stage = el("sampleSummaryCard");
      stage.replaceChildren();
      const errP = document.createElement("p");
      errP.className = "error-text";
      errP.textContent = `Scan failed: ${err.message}`;
      stage.appendChild(errP);
      stage.classList.remove("hidden");
    } finally {
      btn.disabled = false;
    }
  });

  el("caseFilter")?.addEventListener("input", renderCasesTable);
  el("auditFilter")?.addEventListener("input", renderAuditTable);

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
    } finally {
      applyUnauthenticatedView(false);
      await loadAuthStatus();
    }
  });

  el("refreshChambersBtn").addEventListener("click", loadChambers);
  el("refreshCasesBtn").addEventListener("click", loadCases);
  el("verifyAuditBtn").addEventListener("click", loadAudit);

  loadAuthStatus();
})();
