(() => {
  "use strict";

  const el = (id) => document.getElementById(id);

  function setText(id, value) {
    const node = el(id);
    if (node) node.textContent = value;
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

  async function loadHealth() {
    try {
      const h = await apiFetch("/healthz");
      setText("aotBadge", h.isNativeAot ? `${h.runtime} Native AOT` : `${h.runtime}`);
      setText("chamberPill", `Active Lives: ${h.activeChambers}`);
    } catch {
      setText("chamberPill", "Health: Degraded");
    }
  }

  async function loadAuthStatus() {
    try {
      const status = await apiFetch("/api/v1/auth/status");
      if (status.authenticated && status.principal) {
        const roles = (status.principal.roles || []).join(", ");
        setText("authPill", `${status.principal.email} (${roles})`);
        el("authPill").className = "pill pill-ok";
        el("devAuthCard").classList.add("hidden");
        el("samlLoginBtn").classList.add("hidden");
        el("logoutBtn").classList.remove("hidden");
        await Promise.all([loadCases(), loadChambers(), loadAudit()]);
      } else {
        setText("authPill", "Unauthenticated");
        el("authPill").className = "pill pill-warn";
        el("devAuthCard").classList.remove("hidden");
        el("samlLoginBtn").classList.remove("hidden");
        el("logoutBtn").classList.add("hidden");
      }
    } catch {
      setText("authPill", "Auth Status Error");
    }
  }

  async function loadChambers() {
    const tbody = el("chambersBody");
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
          const btnWrap = document.createElement("div");
          btnWrap.className = "btn-group";

          const openBtn = document.createElement("button");
          openBtn.className = "btn btn-primary";
          openBtn.type = "button";
          openBtn.textContent = "Open Chamber";
          openBtn.addEventListener("click", async () => {
            const tok = await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/token`, {
              method: "POST"
            });
            window.open(tok.accessUrl, "_blank", "noopener,noreferrer");
            await loadAudit();
          });

          const burnBtn = document.createElement("button");
          burnBtn.className = "btn btn-danger";
          burnBtn.type = "button";
          burnBtn.textContent = "Burn Life";
          burnBtn.addEventListener("click", async () => {
            await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/burn`, {
              method: "POST",
              body: JSON.stringify({ reason: "Analyst burned life from SOC Console" })
            });
            await Promise.all([loadChambers(), loadHealth(), loadAudit()]);
          });
          btnWrap.append(openBtn, burnBtn);
          actionTd.appendChild(btnWrap);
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
    try {
      const data = await apiFetch("/api/v1/audit?limit=50");
      const chainPill = el("chainPill");
      if (data.chainHealth && data.chainHealth.isValid) {
        chainPill.textContent = `Audit Chain: Verified (${data.chainHealth.totalEntries})`;
        chainPill.className = "pill pill-ok";
      } else {
        chainPill.textContent = "Audit Chain: TAMPER DETECTED";
        chainPill.className = "pill pill-danger";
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
      setText("chainPill", "Audit Chain: Sign in");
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
      await Promise.all([loadHealth(), loadAuthStatus()]);
    } catch (err) {
      setText("authError", `Login failed: ${err.message}`);
    }
  });

  el("logoutBtn").addEventListener("click", async () => {
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
    await loadAuthStatus();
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
          launchDetonationChamber: el("launchNeko").checked,
          browserProfile: el("browserProfile").value,
          chamberTtlMinutes: Number(el("chamberTtl").value) || 15
        })
      });
      out.textContent = JSON.stringify(result, null, 2);
      await Promise.all([loadCases(), loadChambers(), loadHealth(), loadAudit()]);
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

  loadHealth();
  loadAuthStatus();
})();
