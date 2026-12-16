(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  let currentPermissions = new Set();
  let cachedCases = [];
  let cachedAuditEntries = [];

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

  function clearWorkspaceData() {
    cachedCases = [];
    cachedAuditEntries = [];

    for (const tbodyId of ["casesBody", "chambersBody", "auditBody", "rbacMatrixBody"]) {
      const tbody = el(tbodyId);
      if (tbody) tbody.replaceChildren();
    }

    for (const outId of ["triageOutput", "sampleOutput"]) {
      const out = el(outId);
      if (out) {
        out.textContent = "";
        out.classList.add("hidden");
      }
    }

    for (const inputId of ["caseFilter", "auditFilter"]) {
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
    const canLaunchChambers = hasPerm("chambers:launch");
    const canAnalyzeArtifacts = hasPerm("artifacts:analyze");
    const canExportAudit = hasPerm("audit:export");
    const canReadRbac = hasPerm("admin:rbac_read");
    const showForms = canCreateCases || canAnalyzeArtifacts;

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

    setActiveNav(showForms ? "analystFormsGrid" : "chambersCard");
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

  async function loadHealth(authenticated) {
    try {
      const h = await apiFetch("/healthz");
      setText("aotBadge", h.isNativeAot ? `${h.runtime} Native AOT` : `${h.runtime}`);
      if (authenticated) {
        setText("chamberPill", `Active Lives: ${h.activeChambers}`);
      }
    } catch {
      if (authenticated) {
        setText("chamberPill", "Health: Degraded");
      }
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
        await loadHealth(false);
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

  // Side-rail navigation activation
  document.querySelectorAll(".rail-link[data-nav-target]").forEach((link) => {
    link.addEventListener("click", () => {
      const targetId = link.getAttribute("data-nav-target");
      if (targetId) setActiveNav(targetId);
    });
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
    out.textContent = "Running SOAR triage...";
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
