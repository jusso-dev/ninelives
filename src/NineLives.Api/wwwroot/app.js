(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  let currentPermissions = new Set();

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

  function clearWorkspaceData() {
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

    const launchNeko = el("launchNeko");
    if (launchNeko) launchNeko.checked = false;

    setText("rbacMetaSummary", "");
    setText("chainPill", "Audit Chain: Checking...");
    setText("chamberPill", "Active Lives: 0");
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

    setVisible("triageCard", canCreateCases);
    setVisible("launchNekoWrap", canLaunchChambers);
    if (!canLaunchChambers) {
      const launchNeko = el("launchNeko");
      if (launchNeko) launchNeko.checked = false;
    }

    setVisible("sampleCard", canAnalyzeArtifacts);
    setVisible("analystFormsGrid", canCreateCases || canAnalyzeArtifacts);
    setVisible("exportCefBtn", canExportAudit);
    setVisible("rbacCard", canReadRbac);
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
        const cells = [
          ch.chamberId,
          ch.browserProfile,
          ch.targetUrl || ch.sampleSha256 || "clean-room",
          ch.status,
          `${ch.allocatedUdpStart}-${ch.allocatedUdpEnd}`,
          ch.expiresAtUtc
        ];
        cells.forEach((val, idx) => {
          const td = document.createElement("td");
          if (idx === 0 || idx === 4) td.className = "mono";
          td.textContent = val;
          tr.appendChild(td);
        });

        const actionTd = document.createElement("td");
        if (ch.status === "Running") {
          if (canAccess || canBurn) {
            const btnWrap = document.createElement("div");
            btnWrap.className = "btn-group";

            if (canAccess) {
              const openBtn = document.createElement("button");
              openBtn.className = "btn btn-primary";
              openBtn.type = "button";
              openBtn.dataset.testid = "open-chamber-btn";
              openBtn.textContent = "Open Chamber";
              openBtn.addEventListener("click", async () => {
                const tok = await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/token`, {
                  method: "POST"
                });
                window.open(tok.accessUrl, "_blank", "noopener,noreferrer");
                await loadAudit();
              });
              btnWrap.appendChild(openBtn);
            }

            if (canBurn) {
              const burnBtn = document.createElement("button");
              burnBtn.className = "btn btn-danger";
              burnBtn.type = "button";
              burnBtn.dataset.testid = "burn-chamber-btn";
              burnBtn.textContent = "Burn Life";
              burnBtn.addEventListener("click", async () => {
                await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/burn`, {
                  method: "POST",
                  body: JSON.stringify({ reason: "Analyst burned life from SOC Console" })
                });
                await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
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
        tr.appendChild(actionTd);
        tbody.appendChild(tr);
      }
    } catch {
      // Unauthenticated or insufficient role
    }
  }

  async function loadCases() {
    const tbody = el("casesBody");
    if (!tbody) return;
    try {
      const cases = await apiFetch("/api/v1/cases?limit=25");
      tbody.replaceChildren();
      if (!cases.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 7;
        td.className = "muted";
        td.textContent = "No investigation cases recorded yet.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      for (const c of cases) {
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
        iocTd.textContent = String((c.extractedIocs || []).length);

        const timeTd = document.createElement("td");
        timeTd.className = "mono";
        timeTd.textContent = c.createdAtUtc;

        tr.append(idTd, titleTd, srcTd, verdictTd, riskTd, iocTd, timeTd);
        tbody.appendChild(tr);
      }
    } catch {
      // Ignored until signed in
    }
  }

  async function loadAudit() {
    const tbody = el("auditBody");
    if (!tbody) return;
    try {
      const data = await apiFetch("/api/v1/audit?limit=50");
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

      tbody.replaceChildren();
      for (const entry of data.entries || []) {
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

  el("devLoginBtn").addEventListener("click", async () => {
    setText("authError", "");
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
