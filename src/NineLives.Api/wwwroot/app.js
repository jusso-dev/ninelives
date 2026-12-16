(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  let currentPermissions = new Set();
  let cachedCases = [];
  let cachedAuditEntries = [];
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
    else if (status === "Burned") span.classList.add("pill-warn");
    else if (status === "Failed") span.classList.add("pill-danger");
    return span;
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

  function renderSummaryCard(containerId, { verdict, riskScore, iocCount, analysisId, extraText }) {
    const card = el(containerId);
    if (!card) return;
    card.replaceChildren();

    const meta = document.createElement("div");
    meta.className = "verdict-meta";
    meta.appendChild(renderVerdictBadge(verdict));

    if (typeof riskScore === "number") {
      const scoreBadge = document.createElement("span");
      scoreBadge.className = "badge";
      scoreBadge.textContent = `Risk ${riskScore}/100`;
      meta.appendChild(scoreBadge);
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

    if (hasPerm("enrich:cyberbro")) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = analysisId ? "Open Report in Live Preview" : "Open Live Preview";
      btn.addEventListener("click", () => {
        openLivePreview(analysisId ? `/results/${encodeURIComponent(analysisId)}` : "/cyberbro");
        scrollToSection("cyberbroCard");
      });
      card.appendChild(btn);
    }

    card.classList.remove("hidden");
  }

  function clearWorkspaceData() {
    cachedCases = [];
    cachedAuditEntries = [];
    demoStage = 0;
    lastAnalysisId = null;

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

    const frame = el("cyberbroFrame");
    if (frame) {
      frame.removeAttribute("src");
      frame.classList.add("hidden");
    }
    setVisible("cyberbroEmptyState", true);
    setVisible("demoBanner", false);

    for (const inputId of ["caseFilter", "auditFilter", "quickIntelInput"]) {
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
    setText("navAuditCount", "0");
  }

  function applyUnauthenticatedView(devBootstrapEnabled) {
    currentPermissions = new Set();
    clearWorkspaceData();

    setVisible("authGate", true);
    setVisible("socWorkspace", false);
    setVisible("chainPill", false);
    setVisible("chamberPill", false);
    setVisible("logoutBtn", false);
    setVisible("rbacCard", false);
    setVisible("navItemRbac", false);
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
    const showForms = canCreateCases || canAnalyzeArtifacts;

    setVisible("cyberbroCard", canEnrich);
    setVisible("navItemCyberbro", canEnrich);
    setVisible("quickLaunchIntelBtn", canEnrich);
    setVisible("quickLaunchUrlBtn", canCreateCases);
    setVisible("quickLaunchFileBtn", canAnalyzeArtifacts);
    setVisible("startDemoBtn", canCreateCases || canEnrich);

    setVisible("triageCard", canCreateCases);
    setVisible("launchNekoWrap", canLaunchChambers);
    if (!canLaunchChambers) {
      const launchNeko = el("launchNeko");
      if (launchNeko) launchNeko.checked = false;
    }

    setVisible("sampleCard", canAnalyzeArtifacts);
    setVisible("analystFormsGrid", showForms);
    setVisible("navItemTriage", showForms);
    setVisible("exportCefBtn", canExportAudit);
    setVisible("rbacCard", canReadRbac);
    setVisible("navItemRbac", canReadRbac);

    setActiveNav("quickStartHub");
  }

  function setActiveNav(targetId) {
    const links = document.querySelectorAll(".rail-link[data-nav-target]");
    links.forEach((link) => {
      if (link.getAttribute("data-nav-target") === targetId) {
        link.classList.add("is-active");
      } else {
        link.classList.remove("is-active");
      }
    });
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
      setText("demoStepTitle", "Step 1 of 3 — Load & triage sample threat indicators");
      setText("demoStepDesc", "Populates a safe phishing URL, public IP, and CVE, then runs automated triage and threat intel enrichment.");
      if (nextBtn) nextBtn.textContent = "Run Step 1: Load & Triage Sample";
    } else if (stage === 2) {
      s1?.classList.add("is-done");
      s2?.classList.add("is-current");
      setText("demoStepTitle", "Step 2 of 3 — Launch Live Threat Intel Preview");
      setText("demoStepDesc", "Opens the live interactive analyzer directly inside NineLives so you can pivot across engines and graphs.");
      if (nextBtn) nextBtn.textContent = "Run Step 2: Open Live Preview";
    } else {
      s1?.classList.add("is-done");
      s2?.classList.add("is-done");
      s3?.classList.add("is-current");
      setText("demoStepTitle", "Step 3 of 3 — Demo live! Explore Cases & Audit Log");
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

  async function loadAuthStatus() {
    try {
      const status = await apiFetch("/api/v1/auth/status");
      if (status && status.authenticated && status.principal) {
        currentPermissions = new Set(status.permissions || []);

        const roles = (status.principal.roles || []).join(", ");
        const authPill = el("authPill");
        if (authPill) {
          authPill.textContent = `${status.principal.email} (${roles})`;
          authPill.className = "pill pill-ok";
        }

        setVisible("authGate", false);
        setVisible("socWorkspace", true);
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
        td.colSpan = 7;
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

        const udpTd = document.createElement("td");
        udpTd.className = "mono";
        udpTd.textContent = `${ch.allocatedUdpStart}-${ch.allocatedUdpEnd}`;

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
              openBtn.addEventListener("click", async () => {
                openBtn.disabled = true;
                try {
                  const tok = await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/token`, {
                    method: "POST"
                  });
                  window.open(tok.accessUrl, "_blank", "noopener,noreferrer");
                  await loadAudit();
                } finally {
                  openBtn.disabled = false;
                }
              });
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
                    body: JSON.stringify({ reason: "Analyst burned life from SOC Console" })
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

        tr.append(idTd, profileTd, targetTd, statusTd, udpTd, expTd, actionTd);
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
      setText("navAuditCount", String(cachedAuditEntries.length));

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

  // Quick-launch navigation & guided demo wiring
  document.querySelectorAll(".rail-link[data-nav-target]").forEach((link) => {
    link.addEventListener("click", () => {
      const targetId = link.getAttribute("data-nav-target");
      if (targetId) setActiveNav(targetId);
    });
  });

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

  el("caseForm").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const out = el("triageOutput");
    out.classList.remove("hidden");
    out.textContent = "Running triage...";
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
        extraText: `Case ${result.caseId}`
      });

      out.textContent = JSON.stringify(result, null, 2);
      await Promise.all([loadCases(), loadChambers(), loadHealth(true), loadAudit()]);
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    }
  });

  el("sampleForm").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const out = el("sampleOutput");
    const fileInput = el("sampleFile");
    if (!fileInput.files || !fileInput.files[0]) return;

    out.classList.remove("hidden");
    out.textContent = "Hashing & analyzing artifact...";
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

      renderSummaryCard("sampleSummaryCard", {
        verdict: result.verdict,
        riskScore: result.riskScore,
        iocCount: (result.carvedIocs || []).length,
        extraText: `${result.detectedFileType} · Entropy ${Number(result.shannonEntropy || 0).toFixed(2)} · ${(result.matchedRules || []).length} rule match(es)`
      });

      out.textContent = JSON.stringify(result, null, 2);
      await Promise.all([loadCases(), loadAudit()]);
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    }
  });

  el("refreshChambersBtn").addEventListener("click", loadChambers);
  el("refreshCasesBtn").addEventListener("click", loadCases);
  el("verifyAuditBtn").addEventListener("click", loadAudit);

  loadAuthStatus();
})();
