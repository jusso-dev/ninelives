(() => {
  "use strict";

  const MAX_SAMPLE_BYTES = 25 * 1024 * 1024;
  // What the API takes for a chamber that belongs to no case
  const WITHOUT_CASE = "CASE-ADHOC";
  const CASE_PAGE_SIZE = 50;
  const MAX_CASES_SHOWN = 200;
  const AUDIT_PAGE_SIZE = 100;
  const MAX_AUDIT_SHOWN = 1000;
  const REFRESH_INTERVAL_MS = 30_000;
  const STATUS_LABELS = { Open: "Open", InProgress: "In progress", Closed: "Closed" };
  const CLASSIFICATION_LABELS = {
    TruePositive: "True positive",
    BenignPositive: "Benign positive (suspicious but expected)",
    FalsePositive: "False positive",
    Undetermined: "Undetermined"
  };
  const classificationName = (classification) => CLASSIFICATION_LABELS[classification].replace(/ \(.*/, "").toLowerCase();
  /** The history has the exact name of a classification. */
  const inWords = (summary) => summary
    .replace(/^Finished automated triage: Unknown, risk 0\/100$/, "Finished automated triage: Unknown, risk unavailable")
    .replace(/^Closed as (\w+)$/, (all, name) => (CLASSIFICATION_LABELS[name] ? `Closed as ${classificationName(name)}` : all));
  const el = (id) => document.getElementById(id);

  /** The workspaces, by the section that the menu and links from Sentinel name. */
  const WORKSPACES = {
    overview: { section: "overviewView", title: "Overview" },
    cases: { section: "casesCard", title: "Cases" },
    triage: { section: "analystFormsGrid", title: "Triage" },
    intel: { section: "cyberbroCard", title: "Threat intelligence" },
    chambers: { section: "chambersCard", title: "Detonation chambers" },
    reports: { section: "reportsCard", title: "Reports" },
    audit: { section: "auditCard", title: "Audit ledger" },
    access: { section: "rbacCard", title: "Access control" },
    system: { section: "systemCard", title: "System" }
  };

  const SOURCE_LABELS = { SampleUpload: "Email or file", Manual: "Entered by hand", MicrosoftSentinel: "Microsoft Sentinel" };
  const sourceLabel = (source) => SOURCE_LABELS[source] || source || "Entered by hand";
  // The server puts it in front of the subject. In a list, the subject is what differs, so the words are next to the ID.
  const REPORTED = "Reported email: ";
  // A person can write the same words into the title of a case, and those stay
  const isReported = (title, source = "SampleUpload") => source === "SampleUpload" && Boolean(title?.startsWith(REPORTED));
  const titleOf = (title, source) => (isReported(title, source) ? title.slice(REPORTED.length) || title : title);
  const originOf = (c) => (isReported(c.title, c.source) ? "Reported email" : sourceLabel(c.source));
  const browserName = (profile) => (profile === "TorBrowser" ? "Tor Browser" : profile);

  /** What happened, for people. The ledger itself shows the exact name, which searches and rules in Sentinel use. */
  const ACTION_LABELS = {
    "auth.dev_login": "Signed in", "saml.acs.authenticated": "Signed in", "saml.acs.rejected": "Was not let in", "saml.authn_request.issued": "Started to sign in", "auth.logout": "Signed out",
    "saml.slo.completed": "Signed out", "session.end": "Ended the sessions of", "auth.permission.denied": "Was refused", "auth.api_key.rejected": "Used a wrong API key",
    "case.create": "Created", "case.read": "Read case", "case.update": "Changed", "case.export": "Exported cases", "case.export.report": "Exported a report of", "case.export.stix": "Exported indicators of", "case.delete": "Deleted",
    "case.links.rechecked": "Re-checked links of", "case.personal_data.redacted": "Removed personal details from",
    "sample.analyze": "Analysed a file", "sample.reporter_muted": "Refused a muted reporter", "phishing.inspect": "Opened a link", "phishing.inspect.blocked_ssrf": "Did not open a link", "cyberbro.enrich": "Looked up indicators", "cyberbro.live_ui.open": "Opened threat intelligence", "cyberbro.live_ui.analyze": "Submitted indicators in threat intelligence", "cyberbro.live_ui.export": "Exported threat intelligence results",
    "chamber.launch": "Launched", "chamber.launch.blocked": "Did not launch a chamber", "chamber.launch.blocked_ssrf": "Did not launch a chamber", "chamber.access_token.issued": "Opened", "chamber.access_token.denied": "Was not let into", "chamber.authorize.denied": "Was not let into",
    "chamber.extend": "Gave more time to", "chamber.burn": "Burned", "chamber.end_confirmed": "Verified absence of", "chamber.quarantine": "Quarantined", "chamber.quarantine.released": "Released", "defender.hunt": "Searched Defender for", "defender.email.search": "Searched mailboxes for",
    "defender.email.remove": "Removed emails of", "defender.email.return": "Put back emails of", "defender.indicator.block": "Blocked indicators of", "defender.indicator.unblock": "Unblocked indicators of",
    "sentinel.incident.ingest": "Received an incident for", "sentinel.ingest.rejected": "Refused an incident", "sentinel.writeback": "Wrote back to Sentinel for", "audit.export": "Exported the ledger",
    "audit.chain.broken": "Found a changed ledger", "platform.startup": "NineLives started", "platform.backup": "Made a backup", "platform.restore": "Restored a backup",
    "notification.send": "Told Teams about", "notification.test": "Sent a test message to Teams"
  };

  const RESOURCE_LABELS = { InvestigationCase: "Case", InvestigationCases: "Cases", CaseIndicators: "Indicators", ReporterReply: "Reply draft", CampaignReplies: "Campaign replies", DetonationChamber: "Chamber", StaticArtifact: "File", SentinelIncident: "Incident", Url: "Link", ThreatIntel: "Threat intelligence", AuditLedger: "Ledger" };

  let currentPrincipal = null;
  let currentPermissions = new Set();
  let lastDevBootstrapEnabled = false;
  let linkedCaseIdOwner = null;
  let isSigningOut = false;
  let accountReload = null;
  let cachedChambers = [];
  let cachedCases = [];
  let caseQueue = { total: 0, verdictCounts: {} };
  let needsRecheckFilter = "";
  /** The selected cases of the queue, each as it was when somebody selected it. */
  const selectedCases = new Map();
  let casePageSize = CASE_PAGE_SIZE;
  let caseRequest = 0;
  let drawnCaseTable = "";
  let chamberRequest = 0;
  let systemRequest = 0;
  /** What somebody was asked about a chamber: { id, kind: "burn" or "quarantine", reason }. */
  let chamberQuestion = null;
  let chambersMovedAt = -Infinity;
  let casesMovedAt = -Infinity;
  let reportRequest = 0;
  let drawnReport = null;
  let loadedAt = {};
  let drawerRequest = 0;
  let drawerRow = -1;
  let wasCaseChanged = false;
  let knownPeople = new Set();
  let caseChanges = [];
  let cachedAuditEntries = [];
  let auditMatching = 0;
  let auditPageSize = AUDIT_PAGE_SIZE;
  let auditRequest = 0;
  let cachedChainHealth = null;
  let cachedRbacMatrix = null;
  let expandedAuditSeqs = new Set();
  let activeDrawerCase = null;
  let activeDrawerTab = "overview";
  let defenderEnabled = false;
  let cyberbroEnabled = true;
  let emailRemovalEnabled = false;
  let cmdItems = [];
  let cmdSelectedIndex = 0;
  let demoStage = 0;
  let lastAnalysisId = null;

  // Sentinel comments link to /cases/<id>. Kept here so the case still opens after a sign-in in between.
  const CASE_PATH = /^\/cases\/([\w-]+)$/;
  const MAX_CHANGES = 50;
  let linkedCaseId = CASE_PATH.exec(window.location.pathname)?.[1] ?? null;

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

  /** What scrolls in an open case: its content, or on a very low screen the case with its header. */
  const caseScrollers = () => [el("caseDrawerBody"), el("caseDrawerBody").parentElement];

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
    const units = ["KiB", "MiB", "GiB", "TiB"];
    const step = Math.min(Math.floor(Math.log2(bytes) / 10), units.length);
    const size = bytes / 1024 ** step;
    return `${size.toFixed(size >= 100 ? 0 : step === 1 ? 1 : 2)} ${units[step - 1]}`;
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
    toast.textContent = message;
    region.appendChild(toast);

    // What went wrong takes longer to read, and nothing else says it
    window.setTimeout(() => {
      toast.remove();
    }, ["warn", "danger"].includes(variant) ? 12000 : 4000);
  }

  /** For somebody who cannot see that the page has changed. Everybody else sees it. */
  function announce(message) {
    setText("announcer", "");
    window.setTimeout(() => setText("announcer", message), 50);
  }

  async function copyToClipboard(text, label = "Value", verify = null) {
    if (!text) return;
    const checked = verify?.();
    try {
      if (checked && navigator.clipboard?.write && typeof ClipboardItem === "function") {
        // Start the write during the click. Only release the text after the server check.
        const content = checked.then((current) => {
          if (!current) throw new Error("Reply changed");
          return new Blob([text], { type: "text/plain" });
        });
        // A denied write may reject before the browser consumes the promised data.
        content.catch(() => {});
        await navigator.clipboard.write([new ClipboardItem({ "text/plain": content })]);
      } else if (checked && !await checked) {
        return false;
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const helper = document.createElement("textarea");
        helper.value = text;
        helper.setAttribute("readonly", "readonly");
        helper.style.position = "fixed";
        helper.style.opacity = "0";
        document.body.appendChild(helper);
        helper.select();
        const copied = document.execCommand("copy");
        helper.remove();
        if (!copied) throw new Error("Copy failed");
      }
      showToast(`${label} copied to clipboard.`, "ok");
      return true;
    } catch {
      if (!checked || await checked) showToast(`Unable to copy ${label.toLowerCase()}.`, "warn");
      return false;
    }
  }

  let fieldErrors = 0;

  /** Browsers call an empty field wrong before anybody has written into it, and screen readers say so. */
  function makeRequired(control) {
    control.required = true;
    control.setAttribute("aria-invalid", "false");
  }
  const CASE_TABS = ["overview", "activity", "indicators", "evidence", "response", "raw"];
  let currentWorkspace = "overview";

  /** Shows one workspace and hides the others. */
  function showWorkspace(name) {
    const isNew = name !== currentWorkspace;
    currentWorkspace = name;
    for (const view of document.querySelectorAll(".view[data-view]")) view.toggleAttribute("data-inactive", view.dataset.view !== name);
    for (const control of document.querySelectorAll("[data-only-view]")) control.toggleAttribute("data-inactive", control.dataset.onlyView !== name);
    for (const link of document.querySelectorAll(".rail-link[data-nav-target]")) {
      const isCurrent = link.dataset.navTarget === WORKSPACES[name].section;
      link.classList.toggle("is-active", isCurrent);
      if (isCurrent) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
      // On a narrow screen the entries are in one line, of which some are out of view
      if (isCurrent) {
        const rail = link.closest(".rail-scroll");
        const [place, room] = [link.getBoundingClientRect(), rail.getBoundingClientRect()];
        rail.scrollLeft += place.left + place.width / 2 - room.left - room.width / 2;
      }
    }
    setText("workspaceTitle", WORKSPACES[name].title);
    document.title = `${WORKSPACES[name].title} - NineLives`;
    if (isNew) window.scrollTo(0, 0);
    if (name === "overview" && currentPrincipal) loadOverview();
    if (name === "reports" && currentPrincipal) loadReport();
  }

  function workspaceOf(sectionId) {
    const name = el(sectionId)?.closest(".view[data-view]")?.dataset.view;
    return name && !el(WORKSPACES[name].section).classList.contains("hidden") ? name : null;
  }

  /** The filters of a workspace, by their name in the address, with what they are when nobody has set them. */
  const FILTERS = {
    cases: { q: ["caseFilter", ""], status: ["caseStatusFilter", "active"], assignee: ["caseAssigneeFilter", "all"], verdict: ["caseVerdictFilter", "all"],
      sort: ["caseSort", ""], from: ["caseFrom", ""], to: ["caseTo", ""], group: ["caseGroupCampaigns", "true"] },
    reports: { period: ["reportPeriod", "30"], from: ["reportFrom", ""], to: ["reportTo", ""] },
    audit: { q: ["auditFilter", ""], actor: ["auditActor", ""], outcome: ["auditOutcomeFilter", "all"], from: ["auditFrom", ""], to: ["auditTo", ""] }
  };

  // Names of the API, which somebody can have put into a link
  const OTHER_NAMES = { assignedTo: "assignee", groupCampaigns: "group" };

  const readFilterValue = (control) => (control.type === "checkbox" ? String(control.checked) : control.value.trim());

  function addressOf(name) {
    if (name === "overview") return "/";
    const set = Object.entries(FILTERS[name] || {}).map(([key, [id, usual]]) => [key, readFilterValue(el(id)), usual]).filter(([, value, usual]) => value !== usual);
    if (name === "cases" && needsRecheckFilter) set.push(["needsRecheck", needsRecheckFilter, ""]);
    const query = new URLSearchParams(set.map(([key, value]) => [key, value])).toString();
    return `/#${WORKSPACES[name].section}${query ? `?${query}` : ""}`;
  }

  /** A view with its filters can be sent to a colleague, and survives a reload. */
  function rememberFilters() {
    if (!activeDrawerCase) window.history.replaceState(window.history.state, "", addressOf(currentWorkspace));
  }

  /** Returns the workspace of the address, after setting its filters. */
  function readAddress() {
    const [section, query] = window.location.hash.slice(1).split("?");
    const name = workspaceOf(section) || "overview";
    const values = new Map([...new URLSearchParams(query || "")].map(([key, value]) => [OTHER_NAMES[key] || key, value]));
    let isChanged = false;
    const ignored = new Set(values.keys());
    if (name === "cases") {
      const wantedRecheck = values.get("needsRecheck") || "";
      if (wantedRecheck === "" || wantedRecheck === "ics") {
        ignored.delete("needsRecheck");
        if (needsRecheckFilter !== wantedRecheck) {
          needsRecheckFilter = wantedRecheck;
          isChanged = true;
        }
      } else if (needsRecheckFilter !== "") {
        needsRecheckFilter = "";
        isChanged = true;
      }
    }
    for (const [key, [id, usual]] of Object.entries(FILTERS[name] || {})) {
      const control = el(id);
      const before = readFilterValue(control);
      const wanted = values.get(key) ?? usual;
      if (control.type === "checkbox") {
        if (wanted === "true" || wanted === "false") {
          control.checked = wanted === "true";
          ignored.delete(key);
        } else {
          control.checked = usual === "true";
        }
        isChanged ||= readFilterValue(control) !== before;
        continue;
      }
      if (key === "assignee" && wanted.includes("@")) addAssignee(wanted);
      control.value = wanted;
      // A select has no value when the address names one that does not exist
      if (control.value === wanted) ignored.delete(key);
      if (control.value === "" && usual) control.value = usual;
      isChanged ||= control.value !== before;
    }
    // Otherwise somebody would take all cases for those that the link was about
    if (FILTERS[name] && ignored.size) showToast(`This link has a filter that does not exist, so it was left out: ${[...ignored].join(", ")}.`, "warn");
    return { name, isChanged };
  }

  /** Opens the workspace that has this section, and scrolls to the section when it is not the whole workspace. */
  function scrollToSection(sectionId) {
    const name = workspaceOf(sectionId);
    if (!name) return;
    if (name !== currentWorkspace && !activeDrawerCase) window.history.pushState(null, "", addressOf(name));
    showWorkspace(name);
    if (sectionId !== WORKSPACES[name].section) el(sectionId).scrollIntoView({ block: "nearest" });
    keepPlace();
  }

  /** What somebody has chosen can be gone afterwards. Whoever is somewhere else by then stays there. */
  function keepPlace(fallbackId = "workspaceTitle") {
    window.setTimeout(() => {
      const focused = document.activeElement;
      if (!focused || focused === document.body || !focused.checkVisibility()) el(fallbackId).focus({ preventScroll: true });
    }, 0);
  }

  /** The address decides what is open, also after "Back" and for a link that somebody has sent. */
  function followAddress() {
    if (!currentPrincipal) return;
    const caseId = CASE_PATH.exec(window.location.pathname)?.[1];
    if (caseId) {
      if (activeDrawerCase?.caseId !== caseId) openCaseDrawer(caseId);
      return;
    }
    if (activeDrawerCase) closeCaseDrawer(true);
    const { name, isChanged } = readAddress();
    showWorkspace(name);
    if (isChanged && name === "cases") applyCaseFilters();
    if (isChanged && name === "audit") loadAudit();
    if (isChanged && name === "reports") loadReport();
    keepPlace();
  }

  /** "Failed to fetch" is what a browser says, and it tells nobody what to do. */
  const fetchOrExplain = (url, options) => fetch(url, options).catch(() => { throw new Error("NineLives does not answer. Check your connection and try again."); });

  async function apiFetch(url, options = {}) {
    // An activity response can start a reload before the same interaction reaches its button.
    if (accountReload) return accountReload;
    const person = currentPrincipal;
    const { headers: customHeaders, onSuccess, ...restOptions } = options;
    const response = await fetchOrExplain(url, {
      credentials: "same-origin",
      ...restOptions,
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "NineLives",
        ...(currentPrincipal && { "X-NineLives-Person": encodeURIComponent(currentPrincipal.email) }),
        ...(customHeaders || {})
      }
    });
    const text = await response.text();
    if (accountReload) return accountReload;
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
    if (response.status === 401 && person && currentPrincipal === person && !isSigningOut) {
      // Without this, an expired session leaves the console showing old data as if it were current.
      endExpiredSession();
    }
    if (json?.error === "SessionChanged" && currentPrincipal === person) {
      // Somebody has signed in with another account in another tab, and this page still shows the old name
      try { window.sessionStorage.setItem("ninelives:notice", json.message); } catch { /* The page shows the other name anyway */ }
      // Stop both queued requests and their continuations until the replacement document takes over.
      accountReload = new Promise(() => {});
      document.body.inert = true;
      currentPrincipal = null;
      window.location.reload();
      return accountReload;
    }
    if (!response.ok) {
      const error = new Error((json && (json.message || json.error)) || `HTTP ${response.status}`);
      error.status = response.status;
      error.code = json?.error;
      error.caseId = json?.caseId;
      throw error;
    }
    onSuccess?.(response);
    return json;
  }

  let accessTimer;
  let checkAt = Infinity;
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && Date.now() >= checkAt) checkSession();
  });
  let lastInteraction = -Infinity;

  // A second tab can move the idle deadline. Recheck without renewing it.
  function armSessionCheck(status) {
    clearTimeout(accessTimer);
    if (Number.isFinite(status.remainingSeconds)) {
      checkAt = Date.now() + status.remainingSeconds * 1000;
      accessTimer = setTimeout(checkSession, Math.max(100, status.remainingSeconds * 1000));
    }
  }

  async function checkSession(retry = true) {
    const due = checkAt;
    const person = currentPrincipal;
    if (!person || isSigningOut) return;
    try {
      const status = await apiFetch("/api/v1/auth/status", { signal: AbortSignal.timeout(5000) });
      if (currentPrincipal !== person || due !== checkAt) return;
      if (status.authenticated && status.principal?.sessionId === person.sessionId) {
        armSessionCheck(status);
        return;
      }
    } catch {
      if (currentPrincipal !== person || due !== checkAt) return;
      if (retry) {
        clearTimeout(accessTimer);
        accessTimer = setTimeout(() => checkSession(false), 1000);
        return;
      }
    }
    if (currentPrincipal === person) endExpiredSession();
  }

  function reportInteraction(event) {
    if (!event.isTrusted || !currentPrincipal?.idleMinutes || isSigningOut || document.hidden) return;
    const now = performance.now();
    if (now - lastInteraction < 10000) return;
    lastInteraction = now;
    const person = currentPrincipal;
    const sent = Date.now();
    apiFetch("/api/v1/auth/activity", {
      method: "POST",
      onSuccess: response => {
        const seconds = response.headers.get("X-NineLives-Session-Seconds");
        if (currentPrincipal === person && seconds !== null) {
          armSessionCheck({ remainingSeconds: Number(seconds) - (Date.now() - sent) / 1000 });
        }
      }
    }).catch(() => {
      if (currentPrincipal === person) showToast("Activity could not be recorded. Your session may end early.", "warn");
    });
  }

  for (const event of ["keydown", "pointerdown", "wheel"]) {
    document.addEventListener(event, reportInteraction, { capture: true, passive: true });
  }

  function endExpiredSession() {
    linkedCaseId = activeDrawerCase?.caseId ?? null;
    linkedCaseIdOwner = linkedCaseId && currentPrincipal?.email ? currentPrincipal.email.toLowerCase() : null;
    let hasDraft = false;
    try {
      if (linkedCaseId && currentPrincipal?.email) window.sessionStorage.setItem(`${draftPrefix()}returnCase`, linkedCaseId);
      hasDraft = Object.keys(window.sessionStorage).some((key) => key.startsWith(draftPrefix()) && !key.endsWith(":returnCase"));
    } catch { /* ignore storage restrictions */ }
    applyUnauthenticatedView(lastDevBootstrapEnabled);
    setText("authError", hasDraft
      ? "Your session has ended. Your unsaved text is kept in this tab. Sign in again to continue."
      : "Your session has ended. Sign in again to continue.");
  }

  // Unsent notes and findings survive a re-render, another tab of the case, and signing in again. They stay in this
  // browser tab only, and signing out removes them.
  const draftPrefix = () => `ninelives-draft:${currentPrincipal?.email}:`;

  /** A browser keeps about 5 MB for a site. A pasted log must not take the space of the notes, and half of it helps nobody. */
  const MAX_DRAFT_LENGTH = 500_000;
  let wasToldAboutDraft = false;

  function storeDraft(key, text) {
    try {
      if (text && text.length <= MAX_DRAFT_LENGTH) {
        window.sessionStorage.setItem(key, text);
        return;
      }
    } catch {
      // There is no space left, so an older version of the text must not stay either
    }
    window.sessionStorage.removeItem(key);
    if (text && !wasToldAboutDraft) showToast("This text is too long to be kept. It is lost when you reload the page.", "warn");
    wasToldAboutDraft ||= Boolean(text);
  }

  function keepDraft(caseId, control) {
    const key = `${draftPrefix()}${caseId}:${control.name}`;
    const draft = window.sessionStorage.getItem(key);
    if (draft) control.value = draft;
    control.addEventListener("input", () => storeDraft(key, control.value));
    return Boolean(draft);
  }

  function clearDrafts(caseId, ...names) {
    for (const name of names) window.sessionStorage.removeItem(`${draftPrefix()}${caseId}:${name}`);
  }

  function hasUnsavedDrafts() {
    if (!currentPrincipal) return false;
    const prefix = draftPrefix();
    return Object.keys(window.sessionStorage).some((key) => key.startsWith(prefix) && window.sessionStorage.getItem(key)?.trim());
  }

  // Warn before closing the tab or navigating away with unsaved notes/findings, since sessionStorage does not survive tab close.
  window.addEventListener("beforeunload", (event) => {
    if (!hasUnsavedDrafts()) return;
    event.preventDefault();
    event.returnValue = "";
  });

  // A report that somebody is still typing is kept like a note. It has no case yet.
  const NEW_CASE_FIELDS = ["caseTitle", "targetUrl", "rawInput"];
  const newCaseKey = (id) => `${draftPrefix()}new:${id}`;

  function keepNewCase() {
    for (const id of NEW_CASE_FIELDS) storeDraft(newCaseKey(id), el(id).value);
  }

  function restoreNewCase() {
    for (const id of NEW_CASE_FIELDS) el(id).value ||= window.sessionStorage.getItem(newCaseKey(id)) || "";
  }

  /** Several facts in one line. The space between them separates them, so that no character has to. */
  function createFacts(...facts) {
    const line = document.createElement("span");
    line.className = "facts";
    for (const fact of facts.filter(Boolean)) {
      const part = document.createElement("span");
      part.append(fact);
      line.appendChild(part);
    }
    return line;
  }

  const formatMinute = (timestamp) => formatUtcTimestamp(timestamp).replace(/:\d\d UTC$/, " UTC");

  function renderCaseStatusBadge(status) {
    const span = document.createElement("span");
    span.className = status === "Open" ? "muted" : "";
    span.textContent = STATUS_LABELS[status] || status;
    return span;
  }

  /** Only what is bad stands out. Everything else is a word. */
  function renderVerdictBadge(verdict) {
    const span = document.createElement("span");
    span.textContent = verdict || "Unknown";
    if (verdict === "Malicious") span.className = "badge pill-danger";
    else if (verdict === "Suspicious") span.className = "badge pill-warn";
    else span.className = verdict === "Benign" ? "" : "muted";
    return span;
  }

  function renderStatusBadge(status) {
    const span = document.createElement("span");
    span.textContent = status || "Unknown";
    span.className = { Quarantined: "badge pill-quarantine", Failed: "badge pill-danger", Burned: "muted" }[status] || "";
    return span;
  }

  function renderOutcomeBadge(outcome) {
    const span = document.createElement("span");
    span.textContent = outcome || "Unknown";
    if (outcome === "Denied" || outcome === "Failed") span.className = "badge pill-danger";
    else if (outcome === "Degraded" || outcome === "Partial") span.className = "badge pill-warn";
    else span.className = "muted";
    return span;
  }

  /** Without a verdict, a zero would read as safe. */
  function riskAvailable(score, verdict, available) {
    return typeof score === "number" && (available ?? (score > 0 || Boolean(verdict && verdict !== "Unknown")));
  }

  function historyRisk(entry) {
    return riskAvailable(entry.riskScore, entry.verdict, entry.riskScoreAvailable) ? `risk ${entry.riskScore}/100` : "risk unavailable";
  }

  function renderRiskScore(score, verdict, available) {
    const span = document.createElement("span");
    span.className = "risk-score";
    const isKnown = riskAvailable(score, verdict, available);
    span.textContent = isKnown ? `${Math.max(0, Math.min(100, Number(score) || 0))}/100` : "–";
    if (!isKnown) span.setAttribute("aria-label", "Risk not known");
    return span;
  }

  function updateAccountPopover() {
    if (!currentPrincipal) {
      setText("popoverDisplayName", "—");
      setText("popoverEmail", "—");
      setText("popoverAuthMethod", "—");
      setText("popoverSessionId", "—");
      setText("popoverRoles", "—");
      setText("popoverIdle", "—");
      setText("popoverExpires", "—");
      el("popoverPermissions")?.replaceChildren();
      return;
    }

    setText("popoverDisplayName", currentPrincipal.displayName || currentPrincipal.email);
    setText("popoverEmail", currentPrincipal.email || currentPrincipal.subject);
    setVisible("popoverEmail", Boolean(currentPrincipal.displayName) && currentPrincipal.displayName !== currentPrincipal.email);
    setText("popoverAuthMethod", currentPrincipal.authMethod || "Session");
    setText("popoverSessionId", currentPrincipal.sessionId || "—");
    setText("popoverRoles", (currentPrincipal.roles || []).join(", ") || "None");
    setText("popoverIdle", currentPrincipal.idleMinutes ? currentPrincipal.idleMinutes + " min" : "Off");
    setText("popoverExpires", formatMinute(currentPrincipal.expiresAtUtc).replace(" UTC", ""));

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

  function updateQuarantineControls() {
    el("quarantineAllBtn").disabled = !cachedChambers.some((c) => c.status === "Running");
    if (currentPrincipal) renderQuarantineAll();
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

  function renderCardMessage(containerId, text, isError = false) {
    const card = el(containerId);
    if (!card) return;
    const message = createParagraph(text, isError ? "response-notice response-notice-warn" : "muted");
    message.setAttribute("role", isError ? "alert" : "status");
    card.replaceChildren(message);
    card.classList.remove("hidden");
  }

  /** Unless somebody has gone on to something else while the checks were running. */
  function focusResult(containerId, submit) {
    if ([document.body, submit].includes(document.activeElement)) el(containerId).querySelector(".btn")?.focus({ preventScroll: true });
  }

  /** The outcome of an upload or a triage: the verdict, why, and the way to the case. */
  function renderCaseSummary(containerId, caseData, note) {
    renderSummaryCard(containerId, {
      verdict: caseData.verdict,
      riskScore: caseData.riskScore,
      riskScoreAvailable: caseData.riskScoreAvailable,
      iocCount: (caseData.extractedIocs || []).length,
      analysisId: caseData.cyberbroReport?.analysisId || null,
      caseId: caseData.caseId,
      extraText: note,
      reasons: caseData.explanation.reasons,
      gaps: caseData.explanation.notChecked,
      chambers: caseData.chambers || []
    });
    showSeenBefore(containerId, caseData.caseId);
  }

  let related = null;

  /** Three parts of a case need it when it is opened. */
  function findRelated(caseId) {
    const isFresh = 5000;
    if (related?.caseId !== caseId || performance.now() - related.at > isFresh) related = { caseId, at: performance.now(), answer: apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}/related`) };
    return related.answer;
  }

  /**
   * Whether the decision about the other case says something about this one. A true positive warns when it has the same file or
   * link. Anybody can copy those from a harmless email into a bad one, so a harmless decision needs the same content.
   */
  const countsForThis = (other) => (other.classification === "TruePositive"
    ? other.sharedFiles.length || other.hasSameEvidence || other.sharedIndicators.some((value) => /^https?:/i.test(value))
    : other.hasSameEvidence);

  /** An outsider writes the sender and the subject, and what follows the "?". That may warn an analyst, but never reassure. */
  const isLikeThreat = (other) => other.classification === "TruePositive" && !countsForThis(other) && (other.hasSameEmail || other.samePages.length);

  /** What a colleague has already found out about the same link or file counts for more than a verdict of the machine. */
  async function showSeenBefore(containerId, caseId) {
    if (!hasPerm("cases:read")) return;
    const card = el(containerId);
    card.dataset.caseId = caseId;
    const { cases } = await findRelated(caseId).catch(() => ({ cases: [] }));
    const confirmed = cases.filter((other) => other.classification === "TruePositive");
    const other = confirmed.find(countsForThis) || confirmed.find(isLikeThreat) || cases.find((c) => c.sharedFiles.length && (!c.classification || countsForThis(c))) || confirmed[0];
    const summary = card.querySelector(".verdict-meta");

    // The next result can be there already
    if (!other || !summary || card.dataset.caseId !== caseId) return;
    const text = other.classification === "TruePositive"
      ? (countsForThis(other) ? "Confirmed as a true positive before: "
        : isLikeThreat(other) ? `A true positive had ${other.hasSameEmail ? "the same sender and subject" : "a link to the same page"}: `
          : "A confirmed case has the same site or address: ")
      : `The same file is in another case${other.classification ? `, closed as ${classificationName(other.classification)}` : ""}: `;
    const notice = createParagraph("", "response-notice response-notice-warn seen-before");
    notice.dataset.testid = "seen-before";
    notice.append(text, createButton(titleOf(other.title), "btn-link", () => openCaseDrawer(other.caseId)));
    summary.after(notice);
  }

  function renderSummaryCard(containerId, { verdict, riskScore, riskScoreAvailable, iocCount, analysisId, caseId, extraText, reasons = [], gaps = [], chambers = [] }) {
    const shownReasons = 3;
    const shownGaps = 2;
    const card = el(containerId);
    if (!card) return;
    card.replaceChildren();

    const meta = document.createElement("div");
    meta.className = "verdict-meta";
    meta.appendChild(renderVerdictBadge(verdict));

    if (typeof riskScore === "number") {
      meta.appendChild(renderRiskScore(riskScore, verdict, riskScoreAvailable));
    }

    if (typeof iocCount === "number") {
      const iocBadge = document.createElement("span");
      iocBadge.className = "muted";
      iocBadge.textContent = pluralise(iocCount, "indicator");
      meta.appendChild(iocBadge);
    }

    if (extraText) {
      const note = document.createElement("span");
      note.className = "muted";
      note.textContent = extraText;
      meta.appendChild(note);
    }

    card.appendChild(meta);
    if (reasons.length) card.appendChild(buildReasonList(reasons.slice(0, shownReasons)));
    if (reasons.length > shownReasons) card.appendChild(createParagraph(`${pluralise(reasons.length - shownReasons, "more reason")} in the case.`, "cell-sub"));
    if (gaps.length) {
      const more = gaps.length > shownGaps ? ` And ${gaps.length - shownGaps} more in the case.` : "";
      const note = createParagraph(`Not checked: ${gaps.slice(0, shownGaps).join(" ")}${more}`, "cell-sub");
      note.dataset.testid = "summary-gaps";
      card.appendChild(note);
    }

    const actions = document.createElement("div");
    actions.className = "btn-group";
    // The browser runs already, and its time as well
    for (const ch of chambers.filter((c) => c.status === "Running")) {
      const open = hasPerm("chambers:access") && buildChamberActions(ch).find((button) => button.dataset.testid === "open-chamber-btn");
      if (open) actions.appendChild(open);
      meta.appendChild(Object.assign(document.createElement("span"), { className: "muted", textContent: `Chamber runs until ${formatMinute(ch.expiresAtUtc).slice(11)}` }));
    }

    if (caseId && hasPerm("cases:read")) {
      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn btn-secondary btn-sm";
      inspectBtn.textContent = "Open Case";
      inspectBtn.addEventListener("click", () => openCaseDrawer(caseId));
      actions.appendChild(inspectBtn);
    }

    // Without a report there is nothing about this case to preview
    if (hasPerm("enrich:cyberbro") && caseId && analysisId) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = "Show Threat Intelligence";
      btn.addEventListener("click", () => {
        openLivePreview(`/results/${encodeURIComponent(analysisId)}`);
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
  // Topmost first. While one is open, everything behind it is out of reach for the keyboard and screen readers too.
  const DIALOGS = [["cmdModal", "cmdBackdrop"], ["caseDetailDrawer", "caseDrawerBackdrop"]];
  const dialogOpeners = new Map();
  const isOpen = (id) => !el(id)?.classList.contains("hidden");

  function limitFocusToDialog() {
    const open = DIALOGS.find(([id]) => isOpen(id))?.[0];
    for (const id of ["topbar", "authGate", "socWorkspace", ...DIALOGS.map(([dialog]) => dialog)]) {
      const node = el(id);
      if (node) node.inert = Boolean(open) && id !== open;
    }
  }

  const FOCUSABLE_SELECTOR = 'a[href], button:not(:disabled), input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled), summary, [tabindex]:not([tabindex="-1"])';

  document.addEventListener("keydown", (evt) => {
    if (evt.key !== "Tab") return;
    const openId = DIALOGS.find(([id]) => isOpen(id))?.[0];
    if (!openId) return;
    const dialog = el(openId);
    if (!dialog) return;
    const focusables = [...dialog.querySelectorAll(FOCUSABLE_SELECTOR)].filter((node) =>
      node.tabIndex >= 0 &&
      node.getClientRects().length > 0 &&
      !node.closest(".hidden, [hidden], [inert]") &&
      window.getComputedStyle(node).visibility !== "hidden"
    );
    if (!focusables.length) {
      evt.preventDefault();
      dialog.focus();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (evt.shiftKey) {
      if (active === first || active === dialog || !dialog.contains(active)) {
        evt.preventDefault();
        last.focus();
      }
    } else if (active === last || !dialog.contains(active)) {
      evt.preventDefault();
      first.focus();
    }
  });

  function openDialog(id, backdropId, focusId) {
    if (!isOpen(id)) dialogOpeners.set(id, document.activeElement);
    setVisible(backdropId, true);
    setVisible(id, true);
    limitFocusToDialog();
    el(focusId)?.focus();
  }

  /** Returns the keyboard to where it was, or to the fallback when that has been drawn anew in the meantime. */
  function closeDialog(id, backdropId, fallback) {
    if (!isOpen(id)) return;
    setVisible(backdropId, false);
    setVisible(id, false);
    limitFocusToDialog();
    const opener = dialogOpeners.get(id);
    dialogOpeners.delete(id);
    const target = opener?.isConnected && opener !== document.body ? opener : fallback?.();
    target?.focus({ preventScroll: true });
  }

  function closeCaseDrawer(isAddressCurrent = false) {
    const caseId = activeDrawerCase?.caseId;
    closeDialog("caseDetailDrawer", "caseDrawerBackdrop", () => {
      if (currentWorkspace !== "cases") return el("workspaceTitle");
      // A case that was taken or closed here moves down the queue. Whoever works through it goes on with the next one.
      const rows = [...document.querySelectorAll("#casesBody [data-case-id]")];
      const at = rows.findIndex((btn) => btn.dataset.caseId === caseId);
      return at < 0 || (wasCaseChanged && drawerRow >= 0 && at > drawerRow) ? rows[Math.min(Math.max(drawerRow, 0), rows.length - 1)] : rows[at];
    });
    activeDrawerCase = null;
    drawerRequest++;
    if (isAddressCurrent !== true) showCaseInAddressBar(null);
  }

  /**
   * Makes the open case linkable, and "Back" leads to where it was opened. A closed case leaves its entry to the next one, so
   * that whoever works through a queue does not have to go back through all of it.
   */
  function showCaseInAddressBar(caseId) {
    if (!caseId) {
      window.history.replaceState({ isLeftOver: true }, "", addressOf(currentWorkspace));
    } else if (window.location.pathname !== `/cases/${encodeURIComponent(caseId)}`) {
      window.history[window.history.state?.isLeftOver ? "replaceState" : "pushState"](null, "", `/cases/${encodeURIComponent(caseId)}`);
    }
  }

  function createFactTable(rows) {
    const table = document.createElement("dl");
    table.className = "fact-table";
    for (const [name, value] of rows.filter(Boolean)) {
      table.append(
        Object.assign(document.createElement("dt"), { textContent: name }),
        Object.assign(document.createElement("dd"), { textContent: value })
      );
    }
    return table;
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

  const INDICATOR_LABELS = { Cve: "CVE", IpAddress: "IP address", Md5: "MD5", Sha1: "SHA-1", Sha256: "SHA-256", Url: "URL" };

  const ENGINE_LABELS = {
    abuseipdb: "AbuseIPDB", alienvault: "AlienVault OTX", bad_asn: "Bad ASN", criminalip: "Criminal IP", crowdstrike: "CrowdStrike",
    google_safe_browsing: "Google Safe Browsing", ipquery: "IPQuery", mde: "Microsoft Defender", misp: "MISP", opencti: "OpenCTI",
    phishtank: "PhishTank", rdap_whois: "WHOIS", reverse_dns: "Reverse DNS", rl_analyze: "ReversingLabs", shodan: "Shodan",
    threatfox: "ThreatFox", urlscan: "urlscan.io", virustotal: "VirusTotal"
  };

  function engineLabel(name) {
    return ENGINE_LABELS[name] || String(name || "").replace(/_/g, " ");
  }

  const INDICATORS_SHOWN = 100;
  const INDICATORS_IN_OVERVIEW = 5;
  let allIndicatorsShownFor = null;

  // What an analyst acts on comes first. A hash of the reported email itself helps nobody.
  const INDICATOR_ORDER = ["Url", "Domain", "IpAddress", "Email", "Cve", "Sha256", "Sha1", "Md5"];
  let indicatorOrder = null;

  /** Bad ones first, then by type. A check does not move a row: the order stays until the case is opened again. */
  function orderIndicators(caseData, iocs, checksOf) {
    if (indicatorOrder?.caseId === caseData.caseId && indicatorOrder.positions.length <= iocs.length) {
      // What a check has found since comes last
      for (let i = indicatorOrder.positions.length; i < iocs.length; i++) indicatorOrder.positions.push(i);
    } else {
      const verdicts = ["Malicious", "Suspicious"];
      const rank = (list, value) => (list.includes(value) ? list.indexOf(value) : list.length);
      const ranks = iocs.map((ioc) => [rank(verdicts, checksOf(ioc).verdict), rank(INDICATOR_ORDER, ioc.type)]);
      indicatorOrder = {
        caseId: caseData.caseId,
        positions: iocs.map((_, i) => i).sort((a, b) => ranks[a][0] - ranks[b][0] || ranks[a][1] - ranks[b][1] || a - b)
      };
    }
    return indicatorOrder.positions;
  }

  /** Finds what threat intelligence and the link inspections said about each indicator, strongest opinion first. */
  function indexChecks(caseData) {
    const key = (value) => String(value || "").toLowerCase();
    const answers = new Map();
    for (const result of caseData.cyberbroReport?.engineResults || []) {
      if (result.status === "no_answer") continue;
      const known = answers.get(key(result.indicator));
      if (known) known.push(result);
      else answers.set(key(result.indicator), [result]);
    }
    const inspections = new Map((caseData.phishingInspections || []).map((i) => [key(i.originalUrl), i]));
    return (ioc) => describeChecks(answers.get(key(ioc.value)) || [], inspections.get(key(ioc.value)));
  }

  function describeChecks(answers, inspection) {
    const order = ["Malicious", "Suspicious", "Benign"];
    const opinions = answers.filter((r) => order.includes(r.verdict)).sort((a, b) => order.indexOf(a.verdict) - order.indexOf(b.verdict));
    const parts = opinions.slice(0, 3).map((r) => `${engineLabel(r.engineName)}: ${r.summary || r.verdict}`);
    if (opinions.length > 3) parts.push(`${opinions.length - 3} more`);
    if (answers.length && !opinions.length) parts.push(`No opinion from ${pluralise(answers.length, "engine")}`);
    if (inspection) parts.unshift(`Link: ${inspection.verdict === "Unknown" ? "not assessed" : inspection.verdict}`);
    const verdict = order.find((v) => inspection?.verdict === v || opinions[0]?.verdict === v);
    return { verdict, text: parts.join(", ") };
  }

  /** Runs one more check for the open case, which keeps the result, and stays where the analyst is working. */
  async function runCaseCheck(caseData, button, path, request) {
    const label = button.textContent;
    button.disabled = true;
    button.textContent = "Checking…";
    try {
      const result = await apiFetch(path, { method: "POST", body: JSON.stringify({ ...request, caseId: caseData.caseId }) });
      const updated = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}`);
      showCheckResult(updated, button.id);
      if (result.completed === false) showToast(result.errorMessage || "The lookup did not finish.", "warn");
      else showToast(`${defang(request.rawText || request.url)}: ${result.verdict === "Unknown" ? "no opinion" : result.verdict}`, "ok");
      await loadCases();
    } catch (err) {
      showToast(`The check failed: ${err.message}`, "danger");
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  }

  /** Replaces only what the check changed, because the analyst may be filling in a form in the same view. */
  function showCheckResult(updated, buttonId) {
    if (activeDrawerCase?.caseId !== updated.caseId) return;
    activeDrawerCase = updated;
    if (activeDrawerTab === "evidence" || activeDrawerTab === "raw") {
      showUpdatedCase(updated);
      return;
    }
    renderCaseDrawerVerdict(updated);
    const focusedTab = document.activeElement?.closest("#caseDrawerTabs button")?.dataset.testid;
    renderCaseDrawerTabs(updated);
    if (focusedTab) el("caseDrawerTabs").querySelector(`[data-testid="${focusedTab}"]`)?.focus();

    const body = el("caseDrawerBody");
    body.querySelector("[data-testid=verdict-reasons]")?.replaceWith(buildVerdictSection(updated));
    const list = body.querySelector("[data-testid=ioc-list]");
    const wasInList = list?.contains(document.activeElement) || document.activeElement === document.body;
    list?.replaceWith(buildIocListElement(updated, updated.extractedIocs || [], "inOverview" in list.dataset));
    if (wasInList) el(buttonId)?.focus();
  }

  function showChamberForm(isShown) {
    setVisible("standaloneChamberFormWrap", isShown);
    const opener = el("toggleLaunchChamberBtn");
    opener.classList.toggle("btn-primary", !isShown);
    opener.classList.toggle("btn-secondary", isShown);
    opener.setAttribute("aria-expanded", String(isShown));
  }

  /** Fills in the form, so that the analyst still chooses the browser and the time. */
  function prepareChamber(caseId, url) {
    closeCaseDrawer();
    el("standaloneChamberForm").reset();
    el("standaloneCaseId").value = caseId === WITHOUT_CASE ? "" : caseId;
    el("standaloneTargetUrl").value = url;
    showChamberForm(true);
    scrollToSection("standaloneChamberFormWrap");
    el("standaloneLaunchBtn").focus({ preventScroll: true });
  }

  function buildIocListElement(caseData, iocs, inOverview = false) {
    if (!iocs.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No indicators were extracted for this case.";
      return empty;
    }

    const list = document.createElement("div");
    list.className = "ioc-list";
    list.dataset.testid = "ioc-list";
    const canUpdate = hasPerm("cases:update");
    const checksOf = indexChecks(caseData);
    const positions = orderIndicators(caseData, iocs, checksOf);
    // A proxy log can contain thousands, which would take the browser seconds to lay out on every change
    const shown = inOverview ? positions.slice(0, INDICATORS_IN_OVERVIEW) : allIndicatorsShownFor === caseData.caseId ? positions : positions.slice(0, INDICATORS_SHOWN);
    if (inOverview) list.dataset.inOverview = "";
    for (const index of shown) {
      const ioc = iocs[index];
      const row = document.createElement("div");
      row.className = "ioc-row";
      row.dataset.testid = "ioc-row";

      const rowActions = document.createElement("div");
      rowActions.className = "btn-group";

      const left = document.createElement("div");
      left.className = "ioc-row-left";
      const type = document.createElement("span");
      type.className = "ioc-type";
      type.textContent = INDICATOR_LABELS[ioc.type] || ioc.type;

      const val = document.createElement("span");
      val.className = "ioc-value";
      val.id = `iocValue-${index}`;
      val.textContent = ioc.defangedValue || ioc.value;
      const text = document.createElement("div");
      text.appendChild(val);
      const checks = checksOf(ioc);
      if (checks.text) {
        text.appendChild(createParagraph(checks.text, "cell-sub"));
      }
      const visits = ioc.type === "Url" ? (caseData.chambers || []).filter((ch) => ch.targetUrl === ioc.value).flatMap((ch) => ch.openedBy || []) : [];
      if (visits.length) text.appendChild(createParagraph(`Opened in a chamber by ${visits.map((o) => `${o.person} on ${formatMinute(o.atUtc)}`).join(", ")}.`, "cell-sub"));
      left.append(type, text);
      if (checks.verdict) rowActions.appendChild(renderVerdictBadge(checks.verdict));

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.id = `copyIoc-${index}`;
      copyBtn.className = "btn btn-ghost btn-xs";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", () => copyToClipboard(ioc.defangedValue || ioc.value, "Indicator"));
      rowActions.appendChild(copyBtn);

      const addCheck = (id, label, title, path, request) => {
        const button = document.createElement("button");
        button.type = "button";
        button.id = `${id}-${index}`;
        button.className = "btn btn-secondary btn-xs";
        button.textContent = label;
        button.title = title;
        button.addEventListener("click", () => runCaseCheck(caseData, button, path, request));
        rowActions.appendChild(button);
      };
      if (ioc.type === "Url" && canUpdate && hasPerm("inspect:url")) {
        addCheck("inspectIoc", "Inspect", "Follow the link from the server and add the result to this case", "/api/v1/inspect/url", { url: ioc.value });
      }
      if (ioc.type === "Url" && hasPerm("chambers:launch")) {
        const button = createButton("Open in Chamber", "btn-secondary btn-xs", () => prepareChamber(caseData.caseId, ioc.defangedValue || ioc.value), "open-isolated-btn");
        button.classList.remove("btn-sm");
        button.title = "Open the link in a disposable browser";
        rowActions.appendChild(button);
      }
      if (!["Cve", "Email"].includes(ioc.type) && canUpdate && cyberbroEnabled && hasPerm("enrich:cyberbro")) {
        addCheck("enrichIoc", "Enrich", "Ask the threat intelligence engines and add the answers to this case", "/api/v1/enrich/cyberbro", { rawText: ioc.value });
      }

      // Otherwise all of them are just called "Copy"
      for (const button of rowActions.querySelectorAll("button")) button.setAttribute("aria-describedby", val.id);
      row.append(left, rowActions);
      list.appendChild(row);
    }
    if (shown.length < iocs.length) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "btn btn-secondary btn-sm";
      button.textContent = `Show All ${iocs.length} Indicators`;
      button.addEventListener("click", () => {
        if (inOverview) {
          el("caseDrawerTabs").querySelector("[data-testid=drawer-tab-indicators]").click();
          for (const part of caseScrollers()) part.scrollTop = 0;
          return;
        }
        allIndicatorsShownFor = caseData.caseId;
        showUpdatedCase(caseData, `copyIoc-${positions[shown.length]}`);
      });
      list.appendChild(button);
    }
    return list;
  }

  // =========================================================================
  // CASE OWNERSHIP, CLOSING & TIMELINE
  // =========================================================================
  /** Tracks unsaved assignee/severity edits rejected by 409 per field so Add Note or saving one field never discards another. */
  const unsavedFieldConflicts = new Map();

  function describeFieldChange(fields) {
    const parts = [];
    if ("assignedTo" in fields) parts.push(`Assignee: ${fields.assignedTo || "Unassigned"}`);
    if ("severity" in fields) parts.push(`Severity: ${fields.severity}`);
    return parts.join(", ");
  }

  function recordFieldConflict(caseId, change, reason) {
    const existing = unsavedFieldConflicts.get(caseId)?.fields || {};
    const fields = { ...existing };
    if ("assignedTo" in change) fields.assignedTo = change.assignedTo;
    if ("severity" in change) fields.severity = change.severity;
    if (Object.keys(fields).length > 0) {
      unsavedFieldConflicts.set(caseId, { fields, reason });
    }
  }

  function clearSavedFieldConflicts(caseId, change) {
    const existing = unsavedFieldConflicts.get(caseId);
    if (!existing) return;
    const fields = { ...existing.fields };
    if ("assignedTo" in change) delete fields.assignedTo;
    if ("severity" in change) delete fields.severity;
    if (Object.keys(fields).length === 0) unsavedFieldConflicts.delete(caseId);
    else unsavedFieldConflicts.set(caseId, { fields, reason: existing.reason });
  }

  function detectConcurrentNoteChange(seen, updated) {
    const before = seen.activity || [];
    const after = updated.activity || [];
    if (seen.status === updated.status && after.length <= before.length + 1) return null;
    // Exclude the note just added (last entry) and look for colleague changes after what the analyst last saw
    const between = after.slice(before.length, Math.max(before.length, after.length - 1));
    const latest = between[between.length - 1];
    if (updated.status === "Closed" && seen.status !== "Closed" && updated.resolution) {
      const label = CLASSIFICATION_LABELS[updated.resolution.classification]?.toLowerCase() || updated.resolution.classification;
      return `Note added, but ${updated.resolution.closedBy} closed this case as ${label} while you were writing.`;
    }
    if (seen.status === "Closed" && updated.status !== "Closed") {
      const reopenedBy = [...between].reverse().find((a) => a.summary === "Reopened the case")?.actor || latest?.actor || "a colleague";
      return `Note added, but ${reopenedBy} reopened this case while you were writing.`;
    }
    if (latest) {
      return `Note added. Note that ${latest.actor} changed this case while you had it open (${defangText(inWords(latest.summary))}).`;
    }
    return "Note added. Check the updated case because it changed while you had it open.";
  }

  /**
   * Sends a change and re-renders the case, moving focus to `focusId`. When a colleague changed the case first, nothing
   * is saved and the current case is shown instead. `andThen` runs after the change and can have a message of its own.
   */
  async function updateCase(caseData, change, { message, focusId, errorNode, drafts = [], andThen = null }) {
    const caseUrl = `/api/v1/cases/${encodeURIComponent(caseData.caseId)}`;
    // A note only adds to the case, so it cannot conflict with anyone's work.
    const isNote = Object.keys(change).length === 1 && "comment" in change;
    // The analyst's own checks add activity while the form is open
    const seen = activeDrawerCase?.caseId === caseData.caseId ? activeDrawerCase : caseData;
    const body = isNote ? change : { ...change, expectedActivityCount: (seen.activity || []).length };
    try {
      const updated = await apiFetch(caseUrl, { method: "PATCH", body: JSON.stringify(body) });
      related = null;
      clearSavedFieldConflicts(caseData.caseId, change);
      clearDrafts(caseData.caseId, ...drafts);
      wasCaseChanged ||= activeDrawerCase?.caseId === updated.caseId;
      showUpdatedCase(updated, focusId);
      keepSelectionCurrent(updated);
      const more = andThen ? await andThen() : null;
      // What it says about the other reports of the same email is from before they were closed
      related = more ? null : related;
      if (more && activeDrawerCase === updated) showUpdatedCase(updated, focusId);
      const noteConflict = isNote ? detectConcurrentNoteChange(seen, updated) : null;
      if (more) showToast(more.message, more.tone || "ok");
      else if (noteConflict) showToast(noteConflict, "warn");
      else announce(message);
      await loadCases();
    } catch (err) {
      if (!currentPrincipal) return;
      if (err.status === 409) {
        if (!("status" in change) && ("assignedTo" in change || "severity" in change)) {
          recordFieldConflict(caseData.caseId, change, err.message);
        }
        showToast(err.message, "warn");
        const current = await apiFetch(caseUrl).catch(() => null);
        if (current) showUpdatedCase(current, "caseWorkHeading");
        loadCases();
      } else if (errorNode) {
        errorNode.textContent = err.message;
        errorNode.classList.remove("hidden");
      } else {
        showToast(`The case was not changed: ${err.message}`, "danger");
      }
    }
  }

  function createField(labelText, control) {
    const field = document.createElement("label");
    field.className = "field";
    const label = document.createElement("span");
    label.className = "field-label";
    label.textContent = labelText;
    field.append(label, control);
    return field;
  }

  /** Below the field that it is about, until somebody changes that. */
  function showFieldError(control, text) {
    const field = control.closest(".field") || control.parentElement;
    let error = field.querySelector(".error-text");
    if (!error) {
      error = Object.assign(document.createElement("span"), { className: "error-text", id: `error-${++fieldErrors}` });
      field.appendChild(error);
      control.setAttribute("aria-invalid", "true");
      // The error is inside the label, and must not become a part of the name
      const name = field.matches("label") && field.querySelector(".field-label");
      if (name) {
        name.id ||= `${error.id}-name`;
        control.setAttribute("aria-labelledby", name.id);
      }
      control.setAttribute("aria-describedby", [control.getAttribute("aria-describedby"), error.id].filter(Boolean).join(" "));
      const settle = (evt) => {
        if (evt?.type === "input" && !control.validity.valid) return;
        control.removeEventListener("input", settle);
        control.form?.removeEventListener("reset", settle);
        delete control.clearError;
        control.setAttribute("aria-invalid", "false");
        control.removeAttribute("aria-labelledby");
        const others = control.getAttribute("aria-describedby").split(" ").filter((id) => id !== error.id).join(" ");
        if (others) control.setAttribute("aria-describedby", others);
        else control.removeAttribute("aria-describedby");
        error.remove();
      };
      control.addEventListener("input", settle);
      control.form?.addEventListener("reset", settle);
      control.clearError = settle;
    }
    error.textContent = text;
  }

  function clearFieldErrors(form) {
    for (const control of form.elements) control.clearError?.();
  }

  /** In the words and the place of the console, and not in a bubble of the browser that is gone after a moment. */
  document.addEventListener("invalid", (evt) => {
    const control = evt.target;
    const field = control.closest(".field") || control.parentElement;
    evt.preventDefault();
    const name = field.querySelector(".field-label")?.firstChild.textContent.trim().toLowerCase();
    const { rangeUnderflow, rangeOverflow, badInput, valueMissing } = control.validity;
    showFieldError(control, rangeUnderflow || rangeOverflow || badInput ? `Enter a number from ${control.min} to ${control.max}.`
      : !valueMissing ? control.validationMessage
        : control.type === "file" ? "Choose a file."
          : control.tagName === "SELECT" ? `Choose a ${name}.` : "Fill in this field.");
    if (control.form?.querySelector(":invalid:not(fieldset)") === control) control.focus();
  }, true);

  function createSelect(name, options, selected) {
    const select = document.createElement("select");
    select.name = name;
    for (const [value, label] of options) {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = label;
      option.selected = value === selected;
      select.appendChild(option);
    }
    return select;
  }

  function createButton(label, variant, onClick, testId) {
    const button = document.createElement("button");
    button.type = onClick ? "button" : "submit";
    button.className = `btn ${variant} btn-sm`;
    button.textContent = label;
    if (testId) button.dataset.testid = testId;
    if (onClick) {
      button.addEventListener("click", async () => {
        button.disabled = true;
        try {
          await onClick();
        } finally {
          button.disabled = false;
        }
      });
    }
    return button;
  }

  function createErrorText() {
    const node = createParagraph("", "response-notice response-notice-danger hidden");
    node.setAttribute("role", "alert");
    return node;
  }

  /** A colleague can close a case while somebody writes. Without this, the text is only gone. */
  function buildUnsentFinding(caseData) {
    const finding = window.sessionStorage.getItem(`${draftPrefix()}${caseData.caseId}:finding`);
    if (!finding || !caseData.resolution) return [];
    const section = createDrawerSection("Your finding was not sent");
    section.dataset.testid = "unsent-finding";
    const actions = document.createElement("div");
    actions.className = "btn-group";
    const forget = () => clearDrafts(caseData.caseId, "classification", "finding");
    actions.append(
      createButton("Add as Note", "btn-secondary", () => updateCase(caseData, { comment: finding }, { message: "Note added.", focusId: "caseWorkHeading", drafts: ["classification", "finding"] })),
      createButton("Discard", "btn-secondary", () => { forget(); section.remove(); el("caseWorkHeading")?.focus(); })
    );
    section.append(createParagraph(`${caseData.resolution.closedBy} has closed the case while you were writing:`), createParagraph(finding, "activity-comment"), actions);
    return [section];
  }

  function formatPriorResolutionLine(entry) {
    const label = CLASSIFICATION_LABELS[entry.classification]?.toLowerCase() || entry.classification;
    const verdictText = entry.verdict
      ? ` (verdict ${entry.verdict}, ${historyRisk(entry)})`
      : "";
    const note = entry.comment ? ` — ${entry.comment}` : "";
    return `Closed as ${label} by ${entry.closedBy} on ${formatUtcTimestamp(entry.closedAtUtc)}${verdictText}${note}`;
  }

  function getPriorResolutions(caseData) {
    if (Array.isArray(caseData.priorResolutions) && caseData.priorResolutions.length > 0) {
      return caseData.priorResolutions;
    }
    const cur = caseData.resolution;
    const sameClose = (a, b) => a && b
      && a.classification === b.classification
      && String(a.closedBy || "").toLowerCase() === String(b.closedBy || "").toLowerCase()
      && Math.abs(Date.parse(a.closedAtUtc) - Date.parse(b.closedAtUtc)) <= 2000;
    const exactSame = (a, b) => a && b
      && a.closedAtUtc === b.closedAtUtc
      && a.classification === b.classification
      && String(a.closedBy || "").toLowerCase() === String(b.closedBy || "").toLowerCase()
      && (a.comment || "") === (b.comment || "");
    const closeEntries = [];
    if (Array.isArray(caseData.activity)) {
      for (const item of caseData.activity) {
        const match = /^Closed as (TruePositive|BenignPositive|FalsePositive|Undetermined)$/i.exec(item?.summary || "");
        if (!match) continue;
        closeEntries.push({
          classification: Object.keys(CLASSIFICATION_LABELS).find((k) => k.toLowerCase() === match[1].toLowerCase()) || match[1],
          comment: item.comment || "",
          closedBy: item.actor || "",
          closedAtUtc: item.atUtc
        });
      }
    }
    // Exclude at most ONE matching entry for the currently active resolution (newest matching close).
    let activeIndex = -1;
    if (cur) {
      for (let i = closeEntries.length - 1; i >= 0; i--) {
        if (sameClose(closeEntries[i], cur)) {
          activeIndex = i;
          break;
        }
      }
    }
    const reconstructed = [];
    let matchedFirst = false;
    for (let i = 0; i < closeEntries.length; i++) {
      if (i === activeIndex) continue;
      const candidate = closeEntries[i];
      if (!matchedFirst && sameClose(candidate, caseData.firstResolution)) {
        reconstructed.push(caseData.firstResolution);
        matchedFirst = true;
      } else {
        reconstructed.push(candidate);
      }
    }
    if (reconstructed.length > 0) {
      if (caseData.firstResolution && !exactSame(caseData.firstResolution, cur) && !reconstructed.some((r) => exactSame(r, caseData.firstResolution))) {
        reconstructed.unshift(caseData.firstResolution);
      }
      return reconstructed;
    }
    if (!caseData.firstResolution) return [];
    return !cur || !exactSame(caseData.firstResolution, cur) ? [caseData.firstResolution] : [];
  }

  function buildUnsavedFieldNotice(caseData) {
    const conflict = unsavedFieldConflicts.get(caseData.caseId);
    if (!conflict) return [];
    const summary = describeFieldChange(conflict.fields);
    if (!summary) return [];
    const notice = document.createElement("div");
    notice.className = "response-notice response-notice-warn";
    notice.dataset.testid = "unsaved-field-conflict";
    notice.setAttribute("role", "alert");
    const text = createParagraph(`Your edit was not saved (${summary}): ${conflict.reason}`);
    const dismiss = createButton("Dismiss", "btn-secondary", () => {
      unsavedFieldConflicts.delete(caseData.caseId);
      notice.remove();
    });
    notice.append(text, dismiss);
    return [notice];
  }

  function buildCaseWorkSections(caseData) {
    const sections = [];
    const prior = getPriorResolutions(caseData);
    if (caseData.resolution) {
      const { classification, comment, closedBy, closedAtUtc, verdict, riskScore, maliciousIndicators: named, areIndicatorsFromChecks: byChecks } = caseData.resolution;
      const section = createDrawerSection("Resolution", "caseResolutionHeading");
      section.dataset.testid = "case-resolution";
      section.append(
        createParagraph(`Closed as ${CLASSIFICATION_LABELS[classification].toLowerCase()}`, "resolution"),
        createParagraph(comment, "activity-comment"),
        createParagraph(`${closedBy}, ${formatUtcTimestamp(closedAtUtc)}`, "cell-sub")
      );
      if (named) {
        const heading = Object.assign(document.createElement("h4"), { className: "drawer-subheading", textContent: byChecks ? "Malicious, as the checks have found" : "Malicious" });
        const list = document.createElement("ul");
        list.className = "finding-list";
        list.dataset.testid = "named-indicators";
        list.append(...named.map((value) => Object.assign(document.createElement("li"), { className: "mono", textContent: defang(value) })));
        section.append(...(named.length ? [heading, list] : [createParagraph(byChecks ? "The checks have found no malicious indicator, and nobody has named one." : "None of the indicators was named as malicious.", "cell-sub")]));
      }
      if (verdict && (verdict !== caseData.verdict || riskScore !== caseData.riskScore)) {
        section.append(createParagraph(`The verdict was ${verdict} then, ${historyRisk(caseData.resolution)}. Evidence has been added since.`, "response-notice response-notice-warn"));
      }
      if (prior.length === 1) {
        const heading = caseData.reopenCount > 0 ? "Earlier decision before reopening" : "Earlier decision";
        const detail = formatPriorResolutionLine(prior[0]);
        section.append(createParagraph(
          `${heading}: ${detail.charAt(0).toLowerCase()}${detail.slice(1)}`,
          "response-notice response-notice-warn"
        ));
      } else if (prior.length > 1) {
        const box = document.createElement("div");
        box.className = "response-notice response-notice-warn";
        box.dataset.testid = "case-prior-resolutions";
        const heading = createParagraph(caseData.reopenCount > 0 ? "Earlier decisions before reopening:" : "Earlier decisions:");
        const list = document.createElement("ol");
        list.className = "finding-list";
        list.append(...prior.map((entry) => Object.assign(document.createElement("li"), { textContent: formatPriorResolutionLine(entry) })));
        box.append(heading, list);
        section.append(box);
      }
      sections.push(section);
    } else if (prior.length > 0) {
      const section = createDrawerSection(prior.length === 1 ? "Earlier decision" : "Earlier decisions", "caseEarlierResolutionHeading");
      section.dataset.testid = "case-earlier-resolution";
      if (prior.length === 1) {
        const first = prior[0];
        const label = CLASSIFICATION_LABELS[first.classification]?.toLowerCase() || first.classification;
        const verdictText = first.verdict
          ? ` · verdict ${first.verdict}, ${historyRisk(first)}`
          : "";
        section.append(
          createParagraph(`First closed as ${label} before reopening`, "resolution"),
          createParagraph(first.comment || "", "activity-comment"),
          createParagraph(`${first.closedBy}, ${formatUtcTimestamp(first.closedAtUtc)}${verdictText}`, "cell-sub")
        );
      } else {
        const list = document.createElement("ol");
        list.className = "finding-list";
        list.dataset.testid = "case-prior-resolutions";
        list.append(...prior.map((entry) => Object.assign(document.createElement("li"), { textContent: formatPriorResolutionLine(entry) })));
        section.append(list);
      }
      sections.push(section);
    }
    if (!hasPerm("cases:update")) return sections;

    const section = createDrawerSection("Work on this case", "caseWorkHeading");
    section.dataset.testid = "case-work";
    const bar = document.createElement("div");
    bar.className = "btn-group";
    const takeIt = { status: "InProgress", assignedTo: currentPrincipal.email };
    const focusId = "caseWorkHeading";
    if (caseData.status === "Closed") {
      bar.appendChild(createButton(
        "Reopen Case",
        "btn-secondary",
        () => updateCase(caseData, takeIt, { message: "Case reopened and assigned to you.", focusId }),
        "case-reopen-btn"
      ));
      section.append(...buildUnsavedFieldNotice(caseData), bar);
      return [...sections, ...buildUnsentFinding(caseData), section];
    }

    const owner = caseData.assignedTo || "";
    const mine = owner.toLowerCase() === currentPrincipal.email.toLowerCase();
    const isWorking = mine && caseData.status !== "Open";
    if (!isWorking) {
      bar.appendChild(createButton(
        owner && !mine ? `Take Over from ${owner}` : mine ? "Start Work" : "Take Case",
        owner && !mine ? "btn-secondary" : "btn-primary",
        () => updateCase(caseData, takeIt, { message: "The case is yours.", focusId }),
        "case-take-btn"
      ));
    } else {
      bar.appendChild(createButton(
        "Return to Queue",
        "btn-secondary",
        () => updateCase(caseData, { status: "Open", assignedTo: "" }, { message: "Case returned to the queue.", focusId }),
        "case-return-btn"
      ));
    }
    const host = document.createElement("div");
    const showCloseForm = () => host.replaceChildren(buildCloseForm(caseData, () => {
      clearDrafts(caseData.caseId, "classification", "finding", "malicious");
      host.replaceChildren(bar);
      openClose.focus();
    }));
    const openClose = createButton("Close Case", isWorking ? "btn-primary" : "btn-secondary", () => {
      showCloseForm();
      host.querySelector("select").focus();
    }, "case-close-btn");
    if (isWorking) bar.prepend(openClose);
    else bar.appendChild(openClose);
    host.appendChild(bar);
    if (window.sessionStorage.getItem(`${draftPrefix()}${caseData.caseId}:finding`)
      || window.sessionStorage.getItem(`${draftPrefix()}${caseData.caseId}:classification`)) showCloseForm();

    section.append(...buildUnsavedFieldNotice(caseData), host, buildCaseFieldsForm(caseData));
    return [...sections, section];
  }

  /** Offers the colleagues who have signed in or worked on a case. */
  async function loadKnownPeople(isAgain = false) {
    if (knownPeople.size && !isAgain) return;
    const people = await apiFetch("/api/v1/cases/people").catch(() => []);
    knownPeople = new Set(people.map((person) => person.toLowerCase()));
    el("knownPeople").replaceChildren(...people.map((person) => Object.assign(document.createElement("option"), { value: person })));
  }

  /** Nobody would find a case in their list whose assignee has a typing error. */
  async function isKnownPerson(person) {
    const isKnown = () => !knownPeople.size || knownPeople.has(person.toLowerCase());
    // Somebody can have signed in for the first time since the list was loaded
    if (!isKnown()) await loadKnownPeople(true);
    return isKnown();
  }

  const unknownPersonText = (person) => `Nobody called ${person} has signed in to NineLives. Check the spelling, or go on anyway.`;

  function buildCaseFieldsForm(caseData) {
    const form = document.createElement("form");
    form.className = "case-controls";
    const assignee = document.createElement("input");
    assignee.type = "text";
    assignee.name = "assignee";
    assignee.maxLength = 254;
    assignee.autocomplete = "off";
    assignee.placeholder = "Unassigned";
    assignee.value = caseData.assignedTo || "";
    assignee.setAttribute("list", "knownPeople");
    loadKnownPeople();
    const unknown = createParagraph("", "response-notice response-notice-warn hidden");
    unknown.setAttribute("role", "alert");
    unknown.dataset.testid = "unknown-assignee";
    const severities = ["High", "Medium", "Low", "Informational"];
    if (caseData.severity && !severities.includes(caseData.severity)) severities.unshift(caseData.severity);
    const severity = createSelect("severity", severities.map((s) => [s, s]), caseData.severity);
    const save = createButton("Save", "btn-secondary", null, "case-save-btn");
    // The first click of two can ask a question, and the second one must not answer it
    save.addEventListener("click", (evt) => { if (evt.detail > 1) evt.preventDefault(); });
    const changes = () => ({
      ...(assignee.value.trim() !== (caseData.assignedTo || "") && { assignedTo: assignee.value.trim() }),
      ...(severity.value !== caseData.severity && { severity: severity.value })
    });
    const refresh = () => {
      save.disabled = Object.keys(changes()).length === 0;
      save.textContent = "Save";
      unknown.classList.add("hidden");
    };
    form.addEventListener("input", refresh);
    refresh();
    form.append(createField("Assignee", assignee), createField("Severity", severity), save, unknown);
    form.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      if (save.disabled) return;
      const { assignedTo } = changes();
      save.disabled = true;
      if (assignedTo && unknown.classList.contains("hidden") && !(await isKnownPerson(assignedTo))) {
        unknown.textContent = unknownPersonText(assignedTo);
        unknown.classList.remove("hidden");
        save.textContent = "Save Anyway";
        save.disabled = false;
        assignee.focus();
        return;
      }
      await updateCase(caseData, changes(), { message: "Case updated.", focusId: "caseWorkHeading" });
      refresh();
    });
    return form;
  }

  function buildCloseForm(caseData, cancel) {
    const form = document.createElement("form");
    form.className = "inline-form-drawer block-form";
    form.dataset.testid = "case-close-form";

    const classification = createSelect(
      "classification",
      [["", "Choose a classification"], ...Object.entries(CLASSIFICATION_LABELS)],
      ""
    );
    makeRequired(classification);
    const comment = document.createElement("textarea");
    comment.name = "finding";
    comment.rows = 3;
    comment.maxLength = 4000;
    makeRequired(comment);

    const harmlessNote = createParagraph(
      `NineLives will not publish or export this case's indicators.${(caseData.sentinelSync?.publishedIndicators || []).length ? " Write the case back to Sentinel afterwards to withdraw those that it has already received." : ""}`,
      "cell-sub hidden"
    );
    // A mistake that is blocked for everybody goes on costing something after the case is closed
    const blocks = (caseData.defenderBlocks || []).filter(isActiveBlock);
    const unblock = document.createElement("input");
    unblock.type = "checkbox";
    const blockNote = document.createElement(canRemoveBlocks() ? "label" : "p");
    blockNote.className = canRemoveBlocks() ? "checkbox hidden" : "response-notice response-notice-warn hidden";
    blockNote.dataset.testid = "close-unblock";
    const blocked = `${blocks.slice(0, 3).map((block) => defang(block.value)).join(", ")}${blocks.length > 3 ? ` and ${blocks.length - 3} more` : ""}`;
    if (canRemoveBlocks()) blockNote.append(unblock, ` Also remove the block of ${blocked} on every device`);
    else blockNote.textContent = `Still blocked on every device: ${blocked}. Ask a colleague with the role PlatformAdmin to remove it under Response.`;

    const removedEmails = (caseData.emailCopies?.copies || []).filter(isRemovedEmail);
    const putBack = document.createElement("input");
    putBack.type = "checkbox";
    const emailNote = document.createElement(canRemoveEmails() ? "label" : "p");
    emailNote.className = canRemoveEmails() ? "checkbox hidden" : "response-notice response-notice-warn hidden";
    emailNote.dataset.testid = "close-put-back";
    if (canRemoveEmails()) emailNote.append(putBack, ` Also put ${pluralise(removedEmails.length, "removed email")} back into ${countMailboxes(removedEmails)}`);
    else emailNote.textContent = `Still removed from ${countMailboxes(removedEmails)}: ${pluralise(removedEmails.length, "email")}. Ask a colleague with the role PlatformAdmin to put them back under Response.`;

    keepDraft(caseData.caseId, classification);
    keepDraft(caseData.caseId, comment);
    const refreshNote = () => {
      const isHarmless = ["FalsePositive", "BenignPositive"].includes(classification.value);
      harmlessNote.classList.toggle("hidden", !isHarmless);
      blockNote.classList.toggle("hidden", !isHarmless || !blocks.length);
      emailNote.classList.toggle("hidden", !isHarmless || !removedEmails.length);
    };
    classification.addEventListener("change", refreshNote);
    refreshNote();

    const same = buildSameEmailChoice(caseData);
    const submit = createButton("Close Case", "btn-primary", null, "case-close-confirm-btn");
    // Whoever closes it before the question is there would not know that there was one
    const bad = buildMaliciousChoice(caseData, classification, (isBusy) => { submit.disabled = isBusy; });
    const errorText = createErrorText();
    const bar = document.createElement("div");
    bar.className = "btn-group";
    bar.append(submit, createButton("Cancel", "btn-secondary", cancel));
    form.append(
      buildEarlierOutcomes(caseData),
      createField("Classification", classification),
      harmlessNote,
      blockNote,
      emailNote,
      createField("What did you find?", comment),
      bad.section,
      same.section,
      errorText,
      bar
    );
    form.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      submit.disabled = true;
      const named = bad.chosen();
      const change = { status: "Closed", classification: classification.value, comment: comment.value, ...(named && { maliciousIndicators: named }) };
      const others = same.chosen();
      const removes = unblock.checked && !blockNote.classList.contains("hidden");
      const returns = putBack.checked && !emailNote.classList.contains("hidden");
      await updateCase(caseData, change, {
        message: "Case closed.",
        focusId: "caseResolutionHeading",
        errorNode: errorText,
        drafts: ["classification", "finding", "malicious"],
        andThen: !others.length && !removes && !returns ? null : async () => {
          const results = [others.length ? await closeTogether(caseData.caseId, others, change) : { message: "Case closed." }];
          if (removes) results.push(await removeBlocks(caseData.caseId, blocks, change.comment));
          if (returns) results.push(await moveEmails(caseData.caseId, removedEmails, change.comment, true));
          return results.every(Boolean) ? { message: results.map((result) => result.message).join(" "), tone: results.find((result) => result.tone)?.tone } : null;
        }
      });
      submit.disabled = false;
    });
    return form;
  }

  /**
   * Which indicators other systems hear of. An email that imitates a brand has its genuine links as well, and only a person can
   * tell them apart when nothing answered the checks.
   */
  function buildMaliciousChoice(caseData, classification, onBusy) {
    const shown = 8;
    const key = `${draftPrefix()}${caseData.caseId}:malicious`;
    const section = document.createElement("fieldset");
    section.className = "block-options hidden";
    section.dataset.testid = "malicious-choice";
    let isLoaded = false;
    const boxes = () => [...section.querySelectorAll("input:checked")].flatMap((box) => box.value.split(" "));
    const refresh = async () => {
      section.classList.toggle("hidden", classification.value !== "TruePositive");
      if (classification.value !== "TruePositive" || isLoaded) return;
      isLoaded = true;
      const legend = Object.assign(document.createElement("legend"), { className: "field-label", textContent: "Which of these are malicious?" });
      section.replaceChildren(legend, createParagraph("Loading the indicators…", "cell-sub"));
      let answer;
      onBusy(true);
      try {
        answer = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/indicators`);
      } catch {
        isLoaded = false;
        section.replaceChildren(legend, createParagraph("The indicators could not be loaded. Those that a check found malicious are published.", "cell-sub"));
        return;
      } finally {
        onBusy(false);
      }
      const order = (i) => INDICATOR_ORDER.indexOf(i.type) * 10 + (i.hasEvidence ? 0 : 1);
      const files = (caseData.artifactAnalyses || []).map((file) => ({ file, hashes: [file.sha256, file.sha1, file.md5].filter(Boolean).map((hash) => hash.toLowerCase()) }));
      const fileOf = (i) => (/^(?:Sha|Md5)/.test(i.type) ? files.find(({ hashes }) => hashes.includes(i.value.toLowerCase())) : null);
      // Three hashes of a file are one thing to decide about. Nobody will see the file of an email again, because each copy differs.
      const choices = [];
      for (const indicator of answer.indicators.filter((i) => !i.refusal && !fileOf(i)?.file.email).sort((a, b) => order(a) - order(b))) {
        const file = fileOf(indicator)?.file;
        const same = file && choices.find((choice) => choice.file === file);
        if (same) same.values.push(indicator.value);
        else choices.push({ file, values: [indicator.value], type: file ? "File" : INDICATOR_LABELS[indicator.type] || indicator.type, name: file ? file.fileName : indicator.defangedValue || indicator.value, note: file ? indicator.value : "", hasEvidence: indicator.hasEvidence });
      }
      const refused = answer.indicators.filter((i) => i.refusal && !["Email", "Cve"].includes(i.type));
      const never = refused.length ? [createParagraph(`Never published: ${refused.slice(0, 5).map((i) => `${i.defangedValue || i.value} (${i.refusal})`).join(", ")}${refused.length > 5 ? ` and ${refused.length - 5} more` : ""}.`, "cell-sub")] : [];
      if (!choices.length) {
        section.replaceChildren(legend, createParagraph("This case has no indicator that can be published.", "cell-sub"), ...never);
        return;
      }
      const draft = JSON.parse(window.sessionStorage.getItem(key) || "null");
      const rows = choices.map((choice) => {
        const label = document.createElement("label");
        label.className = "block-option";
        const box = Object.assign(document.createElement("input"), { type: "checkbox", value: choice.values.join(" "), checked: draft ? choice.values.some((value) => draft.includes(value)) : choice.hasEvidence });
        const text = document.createElement("span");
        text.appendChild(Object.assign(document.createElement("span"), { className: choice.file ? "" : "ioc-value", textContent: choice.name }));
        if (choice.note) text.appendChild(createCellNote(choice.note));
        if (choice.hasEvidence) text.appendChild(createCellNote("Found malicious by a check"));
        label.append(box, Object.assign(document.createElement("span"), { className: "ioc-type", textContent: choice.type }), text);
        return label;
      });
      const nothing = createParagraph("Nothing is ticked, so exports, Sentinel and the block list get nothing from this case.", "response-notice response-notice-warn");
      nothing.setAttribute("role", "status");
      const refreshNotice = () => nothing.classList.toggle("hidden", boxes().length > 0);
      section.addEventListener("change", refreshNotice);
      // Nothing that is ticked may be out of sight
      const visible = Math.max(shown, rows.findLastIndex((row) => row.querySelector("input").checked) + 1);
      rows.slice(visible).forEach((row) => row.classList.add("hidden"));
      const more = createButton(`Show All ${rows.length} Indicators`, "btn-secondary", () => {
        rows.forEach((row) => row.classList.remove("hidden"));
        more.remove();
        rows[visible]?.querySelector("input").focus();
      });
      section.replaceChildren(
        legend,
        createParagraph("What you tick goes to exports, Sentinel and the block list. Leave out links to the real brand.", "cell-sub"),
        ...rows,
        ...(rows.length > visible ? [more] : []),
        ...never,
        nothing
      );
      refreshNotice();
    };
    section.addEventListener("change", () => storeDraft(key, JSON.stringify(boxes())));
    classification.addEventListener("change", refresh);
    refresh();
    // Without the list, nobody has decided anything, and the evidence counts
    return { section, chosen: () => (classification.value === "TruePositive" && section.querySelector("input") ? boxes() : null) };
  }

  /** In a campaign, many people report the same email. Each report is a case, and one finding can be enough for all of them. */
  function buildSameEmailChoice(caseData) {
    const section = document.createElement("div");
    section.className = "same-email hidden";
    section.dataset.testid = "same-email";
    section.setAttribute("aria-live", "polite");
    const choice = document.createElement("input");
    choice.type = "checkbox";
    let cases = [];
    apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/same-email`).then((found) => {
      cases = found.cases;
      const moreIdentical = Number(found.moreIdentical || 0);
      const totalIdentical = cases.length + moreIdentical;
      const differ = found.others ? `${pluralise(found.others, "more open report")} ${found.others === 1 ? "has" : "have"} this subject but ${found.others === 1 ? "differs" : "differ"}, or somebody has worked on ${found.others === 1 ? "it" : "them"}. Check ${found.others === 1 ? "it" : "them"} in the queue.` : "";
      if (cases.length) {
        const label = document.createElement("label");
        label.className = "checkbox";
        const closeText = moreIdentical > 0
          ? ` Also close ${cases.length} of ${totalIdentical} other open reports of this email (${moreIdentical} more remain for the next batch)`
          : ` Also close ${pluralise(cases.length, "other open report")} of this email`;
        label.append(choice, closeText);
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        summary.textContent = cases.length === 1 ? "Show the report" : moreIdentical > 0 ? `Show the first ${cases.length} reports` : `Show the ${cases.length} reports`;
        const list = document.createElement("ul");
        list.className = "related-list";
        for (const other of cases) {
          const item = document.createElement("li");
          item.append(createButton(other.reporter || other.caseId, "btn-link", () => openCaseDrawer(other.caseId)), createCellNote(`${other.caseId}, ${formatUtcTimestamp(other.createdAtUtc)}`));
          list.appendChild(item);
        }
        details.append(summary, list);
        section.append(label, details);
      }
      if (differ) section.appendChild(createParagraph(differ, "cell-sub"));
      section.classList.toggle("hidden", !cases.length && !differ);
    }).catch(() => {
      section.replaceChildren(createParagraph("Other reports of this email could not be looked up.", "cell-sub"));
      section.classList.remove("hidden");
    });
    return { section, chosen: () => (choice.checked ? cases : []) };
  }

  /** One that somebody has changed in the meantime stays open. */
  async function closeTogether(caseId, others, change) {
    const maxComment = 4000;
    const ending = `\n\nClosed together with ${caseId}, which has the same email.`;
    const comment = change.comment.slice(0, maxComment - ending.length) + ending;
    try {
      const result = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}/same-email/close`, {
        method: "POST",
        body: JSON.stringify({ classification: change.classification, comment, cases: others.map(({ caseId: id, activityCount }) => ({ caseId: id, activityCount })) })
      });
      return describeClosed(result, others, 1);
    } catch (err) {
      return currentPrincipal ? { message: `The case is closed. Check the other reports in the queue, because closing them failed: ${err.message}`, tone: "warn" } : null;
    }
  }

  function buildActivitySections(caseData) {
    const sections = [];
    if (hasPerm("cases:update")) {
      const section = createDrawerSection("Add a note");
      const form = document.createElement("form");
      form.className = "block-form";
      form.dataset.testid = "case-note-form";
      const note = document.createElement("textarea");
      note.name = "note";
      note.rows = 3;
      note.maxLength = 4000;
      makeRequired(note);
      note.setAttribute("aria-label", "Note");
      const noteField = document.createElement("div");
      noteField.className = "field";
      const forEver = createParagraph("It stays in the audit ledger for ever, also when the case is deleted.", "cell-sub");
      forEver.id = "noteForEver";
      note.setAttribute("aria-describedby", forEver.id);
      noteField.append(note, forEver);
      keepDraft(caseData.caseId, note);
      const errorText = createErrorText();
      const bar = document.createElement("div");
      bar.className = "btn-group";
      const submit = createButton("Add Note", "btn-primary", null, "case-note-btn");
      bar.appendChild(submit);
      form.append(noteField, errorText, bar);
      form.addEventListener("submit", async (evt) => {
        evt.preventDefault();
        submit.disabled = true;
        await updateCase(
          caseData,
          { comment: note.value },
          { message: "Note added.", focusId: "caseTimelineHeading", errorNode: errorText, drafts: ["note"] }
        );
        submit.disabled = false;
      });
      section.appendChild(form);
      sections.push(section);
    }

    const activity = [...(caseData.activity || [])].reverse();
    const timeline = createDrawerSection("Timeline", "caseTimelineHeading");
    const list = document.createElement("ol");
    list.className = "activity-list";
    list.dataset.testid = "case-activity";
    for (const entry of activity) {
      const item = document.createElement("li");
      const isNote = entry.comment && entry.summary === "Added a note";
      const summary = document.createElement("strong");
      summary.textContent = defangText(inWords(entry.summary));
      const byline = document.createElement("span");
      byline.className = "cell-sub";
      byline.textContent = `${entry.actor}, ${formatUtcTimestamp(entry.atUtc)}`;
      if (isNote) item.append(createParagraph(defangText(entry.comment), "activity-comment activity-note"), byline);
      else item.append(summary, byline);
      if (entry.comment && !isNote) item.appendChild(createParagraph(defangText(entry.comment), "activity-comment"));
      list.appendChild(item);
    }
    const created = document.createElement("li");
    const createdTitle = document.createElement("strong");
    createdTitle.textContent = "Case created";
    const createdBy = document.createElement("span");
    createdBy.className = "cell-sub";
    createdBy.textContent = `${caseData.createdBy}, ${formatUtcTimestamp(caseData.createdAtUtc)}`;
    created.append(createdTitle, createdBy);
    list.appendChild(created);
    timeline.appendChild(list);
    if (hasPerm("audit:read")) {
      const bar = document.createElement("div");
      bar.className = "btn-group";
      bar.appendChild(createButton("Show in Audit Ledger", "btn-secondary", () => {
        closeCaseDrawer();
        openLedger(caseData.caseId);
      }, "case-ledger-btn"));
      timeline.appendChild(bar);
    }
    sections.push(timeline);
    return sections;
  }

  // =========================================================================
  // ATT&CK TECHNIQUES, DEFENDER EXPOSURE & TENANT-WIDE BLOCKING
  // =========================================================================
  function createDrawerSection(title, headingId) {
    const section = document.createElement("section");
    section.className = "drawer-section";
    const heading = document.createElement("h3");
    if (headingId) {
      heading.id = headingId;
      heading.tabIndex = -1;
    }
    heading.className = "drawer-section-title";
    heading.textContent = title;
    section.appendChild(heading);
    return section;
  }

  function createParagraph(text, className = "muted") {
    const p = document.createElement("p");
    p.className = className;
    p.textContent = text;
    return p;
  }

  function pluralise(count, singular, plural = `${singular}s`) {
    return `${count} ${count === 1 ? singular : plural}`;
  }

  function defang(value) {
    return String(value || "").replace(/^http/i, "hxxp").replace(/^mailto:/i, "mailto[:]").replace(/\./g, "[.]");
  }

  /** The same for every address in a longer text, which is otherwise shown as it is. Chat programs also know links without "https://". */
  function defangText(text) {
    return text.replace(/\b(?:(?:https?|ftp):\/\/|mailto:)[^\s<>"']+|(?<![\w@.-])(?:www\.[\w.-]+|(?:[\w-]{1,63}\.){1,126}[a-z]{2,24}(?=\/|\?|:\d)|(?:\d{1,3}\.){3}\d{1,3}(?=\/|\?|:\d))[^\s<>"']*/gi, defang);
  }

  /** The sender of an email decides how long a link in it is. Both ends say the most about it. */
  function shorten(text, start = 90, end = 25) {
    return text.length <= start + end + 1 ? text : `${text.slice(0, start)}…${text.slice(-end)}`;
  }

  /** Of a long list of recipients, the part that somebody has searched for. */
  function fromMatch(text) {
    const typed = el("caseFilter").value.trim().toLowerCase();
    const at = Math.max(text.toLowerCase().indexOf(typed), text.toLowerCase().indexOf(defang(typed)));
    return at < 60 ? text : `…${text.slice(at)}`;
  }

  const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"];

  /** What speaks against one file, strongest first. For a whole case, the server says it. */
  function explainFile(artifact) {
    const reasons = [
      ...(artifact.matchedRules || []).map((rule) => ({
        severity: rule.severity,
        text: rule.description,
        detail: (rule.matchedIndicators || []).join(", "),
        ruleId: `${rule.ruleId} ${rule.ruleName}`
      })),
      ...(artifact.reasons || []).map((reason) => ({
        severity: reason.points >= 25 ? "High" : reason.points >= 15 ? "Medium" : "Low",
        text: reason.text,
        detail: ""
      }))
    ];
    const rank = (reason) => (SEVERITY_ORDER.indexOf(reason.severity) + SEVERITY_ORDER.length + 1) % (SEVERITY_ORDER.length + 1);
    return reasons.sort((a, b) => rank(a) - rank(b));
  }

  /** An incident is stored before its checks, which end after about a minute. A restart can leave one behind without them. */
  function isBeingChecked({ triagedAtUtc, source, createdAtUtc }) {
    const longestCheck = 5 * 60 * 1000;
    return !triagedAtUtc && source === "MicrosoftSentinel" && Date.now() - Date.parse(createdAtUtc) < longestCheck;
  }

  function buildReasonList(reasons) {
    const list = document.createElement("ul");
    list.className = "reason-list";
    for (const reason of reasons) {
      const item = document.createElement("li");
      const severity = document.createElement("span");
      severity.className = `badge ${{ Critical: "pill-danger", High: "pill-danger", Medium: "pill-warn" }[reason.severity] || ""}`;
      severity.textContent = reason.severity;
      const text = document.createElement("div");
      const main = document.createElement("span");
      main.textContent = reason.text;
      const detail = document.createElement("span");
      detail.className = "cell-sub";
      detail.textContent = reason.detail;
      if (reason.ruleId) detail.title = reason.ruleId;
      text.append(main, detail);
      item.append(severity, text);
      list.appendChild(item);
    }
    return list;
  }

  function buildVerdictSection(caseData) {
    const shown = 6;
    const section = createDrawerSection("Why this verdict");
    section.dataset.testid = "verdict-reasons";
    const { reasons, notChecked: gaps } = caseData.explanation;
    if (reasons.length) section.appendChild(buildReasonList(reasons.slice(0, shown)));
    else section.appendChild(createParagraph({
      Unknown: "Unknown is not an all-clear — nothing that was checked allows a verdict. Read Not checked before closing as harmless.",
      Benign: "Nothing that was checked speaks against this case."
    }[caseData.verdict] || "The findings are listed under Evidence."));
    if (reasons.length > shown) section.appendChild(createParagraph(`${reasons.length - shown} more under Evidence.`));

    // A report only brings the email that somebody has reported, and that one is what matters
    const emails = (caseData.artifactAnalyses || []).filter((artifact) => artifact.email);
    const report = emails[0]?.email.isReport ? emails[0] : null;
    const email = ((report && emails.find((artifact) => artifact.containedIn === report.fileName)) || emails[0])?.email;
    if (email) {
      section.appendChild(createFactTable([
        ["From", email.from || "No sender"],
        ["Replies go to", email.replyTo || "The sender"],
        ["Sender checks", describeSenderChecks(email)],
        report && email !== report.email && ["Reported by", `${report.email.from || "Somebody"}${report.email.isFromColleague ? "" : " (unverified sender)"}`]
      ]));
    }

    if (gaps.length) {
      const heading = document.createElement("h4");
      heading.className = "drawer-subheading";
      heading.textContent = "Not checked";
      const list = document.createElement("ul");
      list.className = "finding-list";
      list.dataset.testid = "verdict-gaps";
      list.append(...gaps.map((gap) => Object.assign(document.createElement("li"), { textContent: gap })));
      section.append(heading, list);
    }

    const hasHttpUrl = (caseData.extractedIocs || []).some((ioc) => ioc.type === "Url" && /^https?:\/\//i.test(ioc.value || ""));
    if (hasHttpUrl && hasPerm("inspect:url") && hasPerm("cases:update")) {
      const actions = document.createElement("div");
      actions.className = "btn-group";
      const recheckBtn = createButton("Re-check Links", "btn-secondary", async () => {
        recheckBtn.disabled = true;
        recheckBtn.textContent = "Checking Links…";
        try {
          const updated = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/recheck-links`, { method: "POST" });
          wasCaseChanged = true;
          showUpdatedCase(updated, "caseDrawerTitle");
          const closedHarmlessNowBad = updated.status === "Closed" &&
            ["FalsePositive", "BenignPositive"].includes(updated.resolution?.classification) &&
            (updated.verdict === "Malicious" || updated.verdict === "Suspicious");
          showToast(
            closedHarmlessNowBad
              ? `Links re-checked: ${updated.verdict}. This case was closed as harmless — review and reopen if needed.`
              : `Links re-checked: ${updated.verdict}.`,
            updated.verdict === "Malicious" || updated.verdict === "Suspicious" ? "warn" : "ok"
          );
          await Promise.all([loadCases(), loadAudit(), ...(currentWorkspace === "overview" ? [loadOverview()] : [])]);
        } catch (err) {
          recheckBtn.disabled = false;
          recheckBtn.textContent = "Re-check Links";
          showToast(`Links were not re-checked. ${err.message}`, "danger");
        }
      }, "recheck-links-btn");
      actions.appendChild(recheckBtn);
      section.appendChild(actions);
    }
    return section;
  }

  /** What a colleague left for whoever goes on with the case. */
  function buildReporterMessage(caseData) {
    const reporter = caseData.reporter;
    if (!reporter?.message) return [];
    const section = createDrawerSection("Message of the reporter");
    section.dataset.testid = "reporter-message";
    section.append(
      createParagraph(defangText(reporter.message), "response-notice response-notice-warn activity-comment"),
      createParagraph(`${reporter.name}${reporter.isConfirmed ? "" : " (unverified sender)"}`, "cell-sub")
    );
    return [section];
  }

  function confirmPersonalDataRedaction(section, caseData) {
    section.querySelector("form")?.remove();
    const form = document.createElement("form");
    form.className = "inline-form-drawer block-form";
    form.dataset.testid = "redact-personal-data-form";
    const field = document.createElement("label");
    field.className = "field";
    const label = Object.assign(document.createElement("span"), { className: "field-label", textContent: "Reason (do not include a person's name)" });
    const reason = Object.assign(document.createElement("input"), { type: "text", name: "reason", required: true, maxLength: 500, placeholder: "Privacy request reference" });
    field.append(label, reason);
    const actions = document.createElement("div");
    actions.className = "btn-group";
    const submit = createButton("Remove Personal Details", "btn-warn");
    actions.append(submit, createButton("Cancel", "btn-secondary", () => {
      form.remove();
      section.querySelector("[data-testid=redact-personal-data-btn]")?.focus();
    }));
    form.append(
      createParagraph("Removes the case title, uploaded file names, reporter's name and message, email headers and body preview, email-address indicators, pasted text, Defender exposure sightings, and non-removed or expired mailbox copies. Does not change sibling cases in the same campaign, earlier exported reports, or backups. Keeps threat indicators (including links, which may contain tracking parameters), file hashes, verdicts, running chambers, active Defender blocks, 30-day actively removed mailbox references, and analyst notes/decisions. Before telling anyone their data is completely gone: the immutable audit ledger (and copies in Sentinel or backups) still keeps original uploaded file names, original manual or Sentinel case titles, earlier analyst notes and closing comments, removed-email recipients, and the reason entered below.", ""),
      field,
      actions
    );
    form.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      submit.disabled = true;
      try {
        const updated = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/redact-personal-data`, {
          method: "POST",
          body: JSON.stringify({ reason: reason.value })
        });
        wasCaseChanged = true;
        showUpdatedCase(updated, "caseDrawerTitle");
        const lastNote = (updated.activity || []).at(-1)?.comment || "";
        const siblingMatch = lastNote.match(/(\d+) other cases? in the same campaign/);
        if (siblingMatch) {
          const n = Number(siblingMatch[1]);
          showToast(`Personal details removed from ${caseData.caseId}. ${pluralise(n, "other case")} in the same campaign still ${n === 1 ? "keeps its" : "keep their"} own copies — search Cases (All statuses) to review them.`, "warn");
        } else {
          showToast(`Personal details removed from ${caseData.caseId}.`, "ok");
        }
        await Promise.all([loadCases(), loadAudit(), ...(currentWorkspace === "overview" ? [loadOverview()] : [])]);
      } catch (err) {
        submit.disabled = false;
        showToast(`Personal details were not removed. ${err.message}`, "danger");
      }
    });
    section.appendChild(form);
    form.scrollIntoView({ block: "center" });
    reason.focus({ preventScroll: true });
  }

  function confirmDeletion(section, caseData) {
    section.querySelector("form")?.remove();
    const form = document.createElement("form");
    form.className = "inline-form-drawer block-form";
    form.dataset.testid = "delete-case-form";
    const field = document.createElement("label");
    field.className = "field";
    const label = Object.assign(document.createElement("span"), { className: "field-label", textContent: "Reason" });
    const reason = Object.assign(document.createElement("input"), { type: "text", name: "reason", required: true, maxLength: 500 });
    field.append(label, reason);
    const actions = document.createElement("div");
    actions.className = "btn-group";
    const submit = createButton("Delete for Good", "btn-danger-solid");
    actions.append(submit, createButton("Cancel", "btn-secondary", () => {
      form.remove();
      section.querySelector("[data-testid=delete-case-btn]").focus();
    }));
    form.append(createParagraph("The case, its evidence, its notes and its chambers are deleted. Nobody can bring them back except from a backup. Before telling anyone their data is completely gone: the immutable audit ledger (and copies in Sentinel or backups) still keeps who did what, original uploaded file names, original manual or Sentinel case titles, earlier notes and closing comments, removed-email recipients, and the reason entered below.", ""), field, actions);
    form.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      submit.disabled = true;
      try {
        await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/delete`, { method: "POST", body: JSON.stringify({ reason: reason.value }) });
        closeCaseDrawer();
        showToast(`${caseData.caseId} is deleted.`, "ok");
        await Promise.all([loadCases(), loadAudit(), ...(currentWorkspace === "overview" ? [loadOverview()] : [])]);
      } catch (err) {
        submit.disabled = false;
        showToast(`The case was not deleted. ${err.message}`, "danger");
      }
    });
    section.appendChild(form);
    form.scrollIntoView({ block: "center" });
    reason.focus({ preventScroll: true });
  }

  /** People who hear nothing stop reporting. The draft comes from the server, and nothing is sent from here. */
  function buildReplySection(caseData) {
    if (!caseData.reporter && !(caseData.artifactAnalyses || []).some((artifact) => artifact.email)) return [];
    const section = createDrawerSection("Reply to the reporter", "caseReplyHeading");
    section.dataset.testid = "reporter-reply";
    if (caseData.reporterAnswer) section.appendChild(createParagraph(describeAnswer(caseData.reporterAnswer)));
    section.appendChild(createParagraph("Drafts stay in this tab. Check sent mail with the previous shift. Send in your email app, then mark the reply answered. NineLives sends nothing. An answer before closing is an acknowledgement only.", "cell-sub"));
    if (caseData.reporterAnswer && hasPerm("cases:update")) {
      section.appendChild(createButton("Undo Answered", "btn-secondary", () =>
        updateCase(caseData, { isReporterAnswered: false }, { message: "Answer mark removed. Sent mail is unchanged.", focusId: "caseReplyHeading" })));
    }
    const start = createButton("Draft Reply", "btn-secondary", async () => {
      try {
        const reply = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/reply`);
        start.parentElement.replaceWith(...createReply(caseData, reply));
        const message = section.querySelector("textarea");
        message.setSelectionRange(0, 0);
        message.focus();
      } catch (err) {
        showToast(`The reply could not be written: ${err.message}`, "danger");
      }
    });
    const actions = document.createElement("div");
    actions.className = "btn-group";
    actions.appendChild(start);
    section.appendChild(actions);

    const others = document.createElement("section");
    others.className = "drawer-section campaign-replies hidden";
    others.dataset.testid = "campaign-replies";
    loadCampaignReplies(caseData.caseId, others);
    return [section, others];
  }

  /** Shows every other reporter in the same campaign so closing reports together still leaves each person an answer. */
  async function loadCampaignReplies(caseId, container, focusHeading = false) {
    try {
      const found = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}/same-email/replies`);
      if (!container.isConnected) return;
      if (!found?.reporters?.length) {
        container.replaceChildren();
        container.classList.add("hidden");
        return;
      }
      renderCampaignReplies(caseId, container, found);
      container.classList.remove("hidden");
      if (focusHeading) container.querySelector("h3")?.focus({ preventScroll: true });
    } catch {
      // A failed refresh must not leave the previous batch available for bulk actions.
      if (focusHeading && container.isConnected) {
        container.replaceChildren(createParagraph("Campaign replies could not be refreshed. Close and reopen the drawer to try again.", "response-notice response-notice-warn"));
      }
    }
  }

  async function markCampaignReply(item) {
    await apiFetch(`/api/v1/cases/${encodeURIComponent(item.caseId)}`, {
      method: "PATCH",
      body: JSON.stringify({ isReporterAnswered: true, expectedActivityCount: item.activityCount })
    });
    clearDrafts(item.caseId, `reply:${item.reply.text}`);
  }

  function renderCampaignReplies(caseId, container, { reporters, total: totalCount, unansweredTotal, parentClassification: decision }) {
    const waiting = reporters.filter((r) => !r.reply?.answered);
    const totalWaiting = unansweredTotal ?? waiting.length;
    const decisions = new Set([decision, ...reporters.map((r) => r.classification)].filter(Boolean));
    const verifiedWaiting = waiting.filter((r) => decision && r.classification === decision && r.reply?.to);
    const uniqueVerifiedAddresses = [...new Map(verifiedWaiting.map((r) => [r.reply.to.toLowerCase(), r.reply.to])).values()];
    const heading = document.createElement("h3");
    heading.className = "drawer-section-title";
    heading.tabIndex = -1;
    heading.textContent = totalCount > reporters.length
      ? `Other reporters of this campaign (showing ${reporters.length} of ${totalCount})`
      : `Other reporters of this campaign (${reporters.length})`;
    const summary = createParagraph(
      totalWaiting > waiting.length
        ? `${pluralise(totalWaiting, "other reporter")} still need an answer (showing the first ${waiting.length} waiting). Mark these answered to load the next batch. Each reply keeps its own case number and leaves out unverified addresses.`
        : waiting.length
          ? `${pluralise(waiting.length, "other reporter")} shown still ${waiting.length === 1 ? "needs" : "need"} an answer. Each reply keeps its own case number and leaves out unverified addresses.`
          : "Every other reporter in this campaign has been marked as answered.",
      "cell-sub"
    );

    const bulkBar = document.createElement("div");
    bulkBar.className = "btn-group";
    const notices = [];
    if (decisions.size > 1) {
      notices.push(createParagraph("Different decisions in this campaign. Compare the evidence before replying. Open each disputed case to correct it.", "response-notice response-notice-warn"));
    }
    if (verifiedWaiting.length) {
      notices.push(createParagraph(`Bulk actions apply only to verified, unanswered reports shown below closed as ${classificationName(decision)}, like this case. Use Bcc and leave out individual details.`, "cell-sub"));
      // Compare cases as well as addresses. Two reports can share one mailbox.
      async function sameRecipients() {
        try {
          const latest = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}/same-email/replies`);
          if (!container.isConnected || !bulkBar.isConnected) return false;
          const eligible = new Map(latest.reporters
            .filter((r) => !r.reply?.answered && r.classification === decision && r.reply?.to)
            .map((r) => [r.caseId, r.reply.to]));
          if (latest.parentClassification === decision && eligible.size === verifiedWaiting.length &&
              verifiedWaiting.every((r) => eligible.get(r.caseId) === r.reply.to)) return true;
          showToast("Campaign replies changed. Check the updated list and sent mail before continuing.", "warn");
          await loadCampaignReplies(caseId, container, true);
        } catch {
          showToast("Could not check the recipients. Close and reopen the drawer, then try again.", "warn");
        }
        return false;
      }
      bulkBar.appendChild(createButton(`Copy ${pluralise(uniqueVerifiedAddresses.length, "Verified Address", "Verified Addresses")}`, "btn-secondary", async () => {
        await copyToClipboard(uniqueVerifiedAddresses.join("; "), "Verified reporter addresses", sameRecipients);
      }, "copy-campaign-addresses-btn"));
      if (hasPerm("cases:update")) {
        const markAll = createButton(`Mark ${verifiedWaiting.length} Verified Answered`, "btn-secondary", async () => {
          markAll.disabled = true;
          if (!await sameRecipients()) {
            markAll.disabled = false;
            return;
          }
          let marked = 0;
          for (const item of verifiedWaiting) {
            if (!currentPrincipal || !container.isConnected) break;
            try {
              await markCampaignReply(item);
              marked++;
            } catch { /* Continue marking the rest */ }
          }
          if (!currentPrincipal) return;
          const left = verifiedWaiting.length - marked;
          showToast(`Marked ${pluralise(marked, "reporter")} as answered.${left ? ` ${left} could not be marked. Check their current decisions.` : ""}`, left ? "warn" : "ok");
          await loadCampaignReplies(caseId, container, true);
          await loadCases();
        }, "mark-all-campaign-answered-btn");
        bulkBar.appendChild(markAll);
      }
    }

    const list = document.createElement("ul");
    list.className = "campaign-replies-list";
    for (const item of reporters) {
      const li = document.createElement("li");
      li.className = "campaign-replies-item";
      li.dataset.campaignReplyCase = item.caseId;
      const head = document.createElement("div");
      head.className = "campaign-replies-head";
      const who = document.createElement("div");
      const labelId = `campaign-reply-who-${item.caseId}`;
      const openBtn = createButton(item.reporter || item.caseId, "btn-link", () => openCaseDrawer(item.caseId));
      openBtn.id = labelId;
      const state = item.reply?.answered ? describeAnswer(item.reply.answered) : "Not answered yet";
      const outcome = item.classification ? CLASSIFICATION_LABELS[item.classification] : STATUS_LABELS[item.status];
      who.append(openBtn, createCellNote(`${item.caseId} · ${outcome} · ${state}`));
      const draftHolder = document.createElement("div");
      draftHolder.className = "campaign-replies-draft hidden";
      const draftBtn = createButton("Draft Reply", "btn-secondary", () => {
        if (!draftHolder.classList.contains("hidden")) {
          draftHolder.classList.add("hidden");
          draftBtn.setAttribute("aria-expanded", "false");
          return;
        }
        const mark = async (button) => {
          button.disabled = true;
          try {
            await markCampaignReply(item);
            showToast(`${item.caseId} marked as answered.`, "ok");
          } catch (err) {
            showToast(`Could not mark as answered: ${err.message}`, "danger");
            button.disabled = false;
            if (err.status !== 409) return;
          }
          await loadCampaignReplies(caseId, container, true);
          await loadCases();
        };
        const member = { caseId: item.caseId, reporter: item.reporter && { name: item.reporter }, reporterAnswer: item.reply.answered };
        draftHolder.replaceChildren(...createReply(member, item.reply, mark));
        draftHolder.classList.remove("hidden");
        draftBtn.setAttribute("aria-expanded", "true");
        draftHolder.querySelector("textarea")?.focus();
      });
      draftBtn.setAttribute("aria-expanded", "false");
      draftBtn.setAttribute("aria-describedby", labelId);
      head.append(who, draftBtn);
      li.append(head, draftHolder);
      list.appendChild(li);
    }

    container.replaceChildren(heading, summary, ...notices, ...(bulkBar.children.length ? [bulkBar] : []), list);
  }

  const describeAnswer = ({ by, atUtc }) => `Answered by ${by}, ${formatUtcTimestamp(atUtc)}`;

  function createReply(caseData, { to, subject, text, answered }, markMember = null) {
    const field = document.createElement("label");
    field.className = "field";
    const label = document.createElement("span");
    label.className = "field-label";
    label.textContent = to ? `To ${to}` : "Text";
    const message = document.createElement("textarea");
    message.rows = markMember ? 7 : 11;
    message.value = text;
    // What somebody has changed belongs to this reply. Another outcome needs another one.
    message.name = `reply:${text}`;
    const others = `${draftPrefix()}${caseData.caseId}:reply:`;
    for (const key of Object.keys(window.sessionStorage)) {
      if (key.startsWith(others) && key !== others + text) window.sessionStorage.removeItem(key);
    }
    keepDraft(caseData.caseId, message);
    field.append(label, message);

    const open = document.createElement("a");
    open.className = "btn btn-secondary btn-sm";
    open.textContent = "Open in Email App";
    const address = () => {
      open.href = `mailto:${encodeURIComponent(to || "")}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(message.value.replace(/\r?\n/g, "\r\n"))}`;
    };
    address();
    message.addEventListener("input", address);
    // The activity-count guard on Mark as Answered runs too late to prevent a duplicate email.
    async function stillCurrent() {
      try {
        const latest = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/reply`);
        if (!actions.isConnected || !message.isConnected) return false;
        if (latest.answered?.atUtc === answered?.atUtc && latest.answered?.by === answered?.by &&
            latest.to === to && latest.subject === subject && latest.text === text) return true;
        const explanation = latest.answered ? describeAnswer(latest.answered) : "This reply has changed";
        actions.replaceChildren(createParagraph(`${explanation}. Check sent mail. Close and reopen the drawer before replying.`, "response-notice response-notice-warn"));
        actions.firstChild.tabIndex = -1;
        actions.firstChild.focus();
      } catch {
        showToast("Could not check the reply. Close and reopen the drawer, then try again.", "warn");
      }
      return false;
    }
    open.addEventListener("click", async (event) => {
      event.preventDefault();
      if (await stillCurrent()) window.location.href = open.href;
    });
    const actions = document.createElement("div");
    actions.className = "btn-group";
    actions.append(createButton("Copy Reply", "btn-secondary", async () => {
      const copied = message.value;
      if (await copyToClipboard(copied, "Reply", stillCurrent) && message.isConnected && message.value === copied) clearDrafts(caseData.caseId, message.name);
    }), open);
    if (!answered && hasPerm("cases:update")) {
      const mark = createButton("Mark as Answered", "btn-secondary", () => markMember
        ? markMember(mark)
        : updateCase(caseData, { isReporterAnswered: true }, { message: "The case says that you have answered.", focusId: "caseReplyHeading", drafts: [message.name] }));
      actions.append(mark);
    }
    const warning = caseData.reporter && !to ? [createParagraph(`The sender of the report is unverified, so the address is left out: ${caseData.reporter.name}`, "response-notice response-notice-warn")] : [];
    // The case can have been open for a while
    if (answered && answered.atUtc !== caseData.reporterAnswer?.atUtc) warning.unshift(createParagraph(`${describeAnswer(answered)}. That was while you had the case open.`, "response-notice response-notice-warn"));
    return [...warning, field, actions];
  }

  function buildLatestNote(caseData) {
    // Why somebody has quarantined a chamber must not hide what a colleague has left for the next one
    const entry = [...(caseData.activity || [])].reverse().find((e) => e.comment && !/ an isolated |^The isolated browser /.test(e.summary));
    if (!entry || caseData.status === "Closed") return [];
    const section = createDrawerSection("Latest note");
    section.dataset.testid = "latest-note";
    const facts = createFacts(entry.summary !== "Added a note" && defangText(inWords(entry.summary)), entry.actor, formatMinute(entry.atUtc));
    facts.classList.add("cell-sub");
    section.append(createParagraph(defangText(entry.comment), "activity-comment"), facts);
    return [section];
  }

  function createRelatedItem(other) {
    const maxFinding = 200;
    const item = document.createElement("li");
    const isOther = other.classification && !countsForThis(other) && other.classification !== "TruePositive";
    const state = other.classification ? `closed as ${classificationName(other.classification)}${isOther ? ", but with other content" : ""}` : (STATUS_LABELS[other.status] || other.status).toLowerCase();
    const more = other.sharedCount - other.sharedFiles.length - other.sharedIndicators.length;
    const shared = [
      ...(other.sharedFiles.length ? [`Same file: ${other.sharedFiles.join(", ")}`] : []),
      ...(other.hasSameEmail ? ["Same sender and subject, which can be forged"] : []),
      ...(other.samePages.length ? [`Same page: ${other.samePages.slice(0, 1).map((value) => shorten(defang(value)))}`] : []),
      ...(other.sharedIndicators.length ? [`In both: ${other.sharedIndicators.map((value) => shorten(defang(value))).join(", ")}`] : []),
      ...(more > 0 ? [`${more} more`] : [])
    ];
    item.append(createButton(titleOf(other.title), "btn-link", () => openCaseDrawer(other.caseId)), createCellNote(`${other.caseId}, ${state}. ${shared.join(". ")}`));
    if (other.finding && !isOther) item.append(createCellNote(`\u201C${defangText(other.finding.length > maxFinding ? `${other.finding.slice(0, maxFinding)}…` : other.finding)}\u201D`));
    return item;
  }

  function createRelatedList(cases) {
    const list = document.createElement("ul");
    list.className = "related-list";
    list.append(...cases.map(createRelatedItem));
    return list;
  }

  /** Whether the same file, link or address was in another case, and what became of it. Empty until the answer is there. */
  function buildRelatedSection(caseData) {
    const section = createDrawerSection("Seen before");
    section.dataset.testid = "related-cases";
    section.classList.add("hidden");
    findRelated(caseData.caseId).then(({ cases, total }) => {
      if (!total) return;
      const shown = 5;
      section.appendChild(createRelatedList(cases.slice(0, shown)));
      if (total > shown) section.appendChild(createParagraph(`${pluralise(total - shown, "more case")}. Search the queue for one of the indicators to see them.`));
      section.classList.remove("hidden");
    }).catch(() => { /* The case itself is complete without it */ });
    return section;
  }

  /** Two people should not come to two conclusions about the same email without knowing. Empty when nobody has closed one yet. */
  function buildEarlierOutcomes(caseData) {
    const section = document.createElement("div");
    section.className = "block-form hidden";
    section.dataset.testid = "earlier-outcomes";
    findRelated(caseData.caseId).then(({ cases }) => {
      const closed = cases.filter((other) => other.classification && countsForThis(other));
      const similar = cases.filter(isLikeThreat);
      if (!closed.length && !similar.length) return;
      const byOutcome = Object.keys(CLASSIFICATION_LABELS).map((name) => closed.filter((other) => other.classification === name)).filter((group) => group.length);
      const counts = byOutcome.map((group) => `${group.length} as ${classificationName(group[0].classification)}`);
      const parts = [
        closed.length && `Already closed with the same content: ${counts.join(", ")}.`,
        similar.length && `${pluralise(similar.length, "true positive")} had a similar link, or the same sender and subject.`
      ];
      section.append(createParagraph(parts.filter(Boolean).join(" ")), createRelatedList([...byOutcome.map(([first]) => first), ...similar.slice(0, 1)]));
      section.classList.remove("hidden");
    }).catch(() => { /* The form works without it */ });
    return section;
  }

  /** A titled block of evidence: the verdict and the reasons first, technical details after them. */
  function buildEvidenceItem(title, verdict, content, facts) {
    const item = document.createElement("article");
    item.className = "evidence-item";
    const head = document.createElement("div");
    head.className = "evidence-head";
    const heading = document.createElement("h4");
    heading.textContent = title;
    head.append(heading, renderVerdictBadge(verdict));
    const grid = document.createElement("div");
    grid.className = "meta-grid";
    grid.append(...facts.filter(([, value]) => value).map(([key, value, isMono]) => createMetaItem(key, value, isMono)));
    item.append(head, ...content, grid);
    return item;
  }

  function buildFindings(findings) {
    const list = document.createElement("ul");
    list.className = "finding-list";
    list.append(...findings.map((finding) => Object.assign(document.createElement("li"), { textContent: finding })));
    return list;
  }

  function buildArtifactEvidence(artifact) {
    const rules = explainFile(artifact);
    // The rest repeats what is shown here anyway
    const reasons = new Set((artifact.reasons || []).map((reason) => reason.text));
    const other = (artifact.findings || []).filter((finding) => !reasons.has(finding) && !/^\[\w+\] Rule |^Email from |^Attachment /.test(finding));
    const email = artifact.email;
    return buildEvidenceItem(
      artifact.containedIn ? `${artifact.fileName} (${/^https?:/i.test(artifact.containedIn) ? `from ${defang(artifact.containedIn)}` : `in ${artifact.containedIn}`})` : artifact.fileName,
      artifact.verdict,
      [...(rules.length ? [buildReasonList(rules)] : []), ...(other.length ? [buildFindings(other)] : []), ...buildEmailText(email)],
      [
        ...(email ? [
          ["From", email.from], ["To", email.recipients], ["Subject", email.subject], ["Replies go to", email.replyTo || "The sender"],
          ["Sender checks", describeSenderChecks(email)]
        ] : []),
        ["Type and size", `${artifact.detectedFileType} (${formatBytes(artifact.sizeBytes)})`],
        ["Entropy", artifact.isHighEntropy ? `${Number(artifact.shannonEntropy).toFixed(2)} (High)` : "", true],
        ["SHA-256", artifact.sha256, true]
      ]);
  }

  function describeSenderChecks(email) {
    return `${email.authentication || "None recorded"}${email.hasUnprovenChecks ? " (whoever attached the email can have written them)" : ""}`;
  }

  /** What the reader of the email saw, plus any hidden text stripped by CSS/HTML hiding rules. */
  function buildEmailText(email) {
    const blocks = [];
    if (email?.text) {
      const details = document.createElement("details");
      details.className = "email-text";
      const summary = document.createElement("summary");
      summary.textContent = "Text of the email";
      const text = document.createElement("pre");
      text.className = "email-text-body";
      text.textContent = defangText(email.text);
      details.append(summary, text);
      blocks.push(details);
    }
    if (email?.hiddenText) {
      const hiddenDetails = document.createElement("details");
      hiddenDetails.className = "email-text email-hidden-text";
      const hiddenSummary = document.createElement("summary");
      hiddenSummary.textContent = `Hidden text removed from preview (${email.hiddenText.length} chars — untrusted sender text)`;
      const hiddenText = document.createElement("pre");
      hiddenText.className = "email-text-body";
      hiddenText.textContent = defangText(email.hiddenText);
      hiddenDetails.append(hiddenSummary, hiddenText);
      blocks.push(hiddenDetails);
    }
    return blocks;
  }

  function buildLinkEvidence(inspection) {
    const moved = inspection.finalUrl && inspection.finalUrl !== inspection.originalUrl;
    return buildEvidenceItem(
      defang(inspection.originalUrl),
      inspection.verdict,
      [...(inspection.findings?.length ? [buildFindings(inspection.findings)] : [])],
      [
        ["Leads to", moved ? defang(inspection.finalUrl) : "", true],
        ["Blocked", inspection.blockedReason],
        ["HTTP status", inspection.httpStatusCode ? String(inspection.httpStatusCode) : "", true],
        ["Certificate from", inspection.tlsIssuer]
      ]);
  }

  function buildAttackSection(techniques) {
    const section = createDrawerSection(`MITRE ATT&CK techniques (${techniques.length})`);
    const list = document.createElement("ul");
    list.className = "technique-list";
    list.dataset.testid = "attack-techniques";
    for (const technique of techniques) {
      const item = document.createElement("li");
      const link = document.createElement("a");
      link.className = "technique-id";
      link.href = `https://attack.mitre.org/techniques/${technique.id.replace(".", "/")}`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = technique.id;
      const text = document.createElement("div");
      const name = document.createElement("strong");
      name.textContent = technique.name;
      const evidence = document.createElement("span");
      evidence.className = "technique-evidence";
      evidence.textContent = (technique.evidence || []).join("; ");
      text.append(name, evidence);
      item.append(link, text);
      list.appendChild(item);
    }
    section.appendChild(list);
    return section;
  }

  /** Re-renders the open case. `focusId` names the result to move keyboard and screen-reader focus to. */
  function showUpdatedCase(updated, focusId) {
    if (!activeDrawerCase || activeDrawerCase.caseId !== updated.caseId) return;
    const scrolled = caseScrollers().map((part) => part.scrollTop);
    renderCaseDrawerContent(updated);
    caseScrollers().forEach((part, i) => { part.scrollTop = scrolled[i]; });
    if (focusId) el(focusId)?.focus();
  }

  function shortenIndicator(value) {
    const text = defang(value);
    return /^[a-f0-9]{32,64}$/i.test(text) ? `${text.slice(0, 10)}…${text.slice(-6)}` : text;
  }

  function isActiveBlock(block) {
    return block.succeeded && !block.removedAtUtc && new Date(block.expiresAtUtc) > new Date();
  }

  function buildResponseSections(caseData) {
    const sections = [buildExposureSection(caseData)];
    if (caseData.emailCopies || (defenderEnabled && canHaveEmailCopies(caseData))) sections.push(buildEmailCopiesSection(caseData));
    if ((caseData.defenderBlocks || []).length > 0) sections.push(buildBlocksSection(caseData));
    if (defenderEnabled && hasPerm("defender:block")) sections.push(buildBlockFormSection(caseData));
    return sections;
  }

  function buildExposureSection(caseData) {
    const section = createDrawerSection("Who has seen these indicators");
    section.dataset.testid = "defender-exposure";
    const exposure = caseData.exposure;

    if (!exposure) {
      section.appendChild(createParagraph(
        defenderEnabled
          ? "Search Microsoft Defender XDR for devices, users and mailboxes that already encountered this case's indicators."
          : "Microsoft Defender is not connected. An administrator can connect it with the Defender settings in the deployment configuration."
      ));
    } else {
      section.append(...buildExposureResult(exposure));
    }

    if (defenderEnabled && hasPerm("defender:hunt")) {
      const huntBtn = document.createElement("button");
      huntBtn.type = "button";
      huntBtn.className = "btn btn-secondary btn-sm";
      huntBtn.dataset.testid = "defender-hunt-btn";
      const label = exposure ? "Search Again" : "Search Defender";
      huntBtn.textContent = label;
      huntBtn.addEventListener("click", async () => {
        huntBtn.disabled = true;
        huntBtn.textContent = "Searching…";
        try {
          const updated = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/defender/hunt`, { method: "POST" });
          showUpdatedCase(updated, "exposureSummary");
          await loadAudit();
        } catch (err) {
          showToast(`Defender search failed: ${err.message}`, "danger");
          huntBtn.disabled = false;
          huntBtn.textContent = label;
        }
      });
      const bar = document.createElement("div");
      bar.className = "btn-group";
      bar.appendChild(huntBtn);
      section.appendChild(bar);
    }
    return section;
  }

  // Everything else is contact with the threat, which matters more than having been sent it
  const RECEIPT_SOURCES = ["Email attachment", "Link in email"];
  const hadContact = (sighting) => !RECEIPT_SOURCES.includes(sighting.source);

  function buildExposureResult(exposure) {
    const sightings = exposure.sightings || [];
    const found = !exposure.errorMessage && sightings.length > 0;
    let summaryText = exposure.errorMessage;
    if (found) {
      // Whoever only received an email can wait, but whoever opened it cannot
      const contacts = sightings.filter(hadContact);
      const distinct = (rows, name) => new Set(rows.map((s) => s[name]).filter(Boolean).map((v) => v.toLowerCase()));
      const users = distinct(contacts, "user");
      const devices = distinct(contacts, "device");
      const received = [...distinct(sightings, "user")].filter((user) => !users.has(user)).length;
      const period = `in the last ${exposure.lookbackDays} days`;

      // Those with contact come first, so the list is complete as soon as it has someone else
      const isCut = exposure.truncated && contacts.length === sightings.length;
      if (contacts.length === 0) {
        summaryText = exposure.truncated
          ? `No contact among the ${sightings.length} results that were kept.`
          : `Defender recorded no contact beyond email receipt for the indicators searched ${period}.`;
      } else if (users.size + devices.size === 0) {
        summaryText = `Someone had contact with these indicators ${period}, but Defender names neither the device nor the user.`;
      } else {
        summaryText = `${isCut ? "At least " : ""}${pluralise(devices.size, "device")} and ${pluralise(users.size, "user")} had contact with these indicators ${period}.`;
      }
      if (received > 0) summaryText += ` ${exposure.truncated ? "At least " : ""}${pluralise(received, "user")} only received an email.`;
    } else if (!summaryText) {
      summaryText = `No Defender matches for the indicators searched in the last ${exposure.lookbackDays} days.`;
    }

    const skipped = exposure.notSearched || [];
    if (skipped.length) summaryText += ` Indicators not searched: ${skipped.length}.`;
    if (exposure.truncated) summaryText += " Defender results were cut short.";
    const summary = createParagraph(
      summaryText,
      `response-notice${found ? " response-notice-danger" : exposure.errorMessage || skipped.length || exposure.truncated ? " response-notice-warn" : ""}`
    );
    summary.id = "exposureSummary";
    summary.tabIndex = -1;
    const nodes = [summary];
    if (found) nodes.push(buildSightingsTable(sightings));

    if (skipped.length > 0) {
      const MAX_NAMED = 5;
      const reasons = [...new Set(skipped.map((s) => s.reason))].map((reason) => {
        const values = skipped.filter((s) => s.reason === reason).map((s) => s.defangedValue);
        const more = values.length > MAX_NAMED ? ` and ${values.length - MAX_NAMED} more` : "";
        return `${values.slice(0, MAX_NAMED).join(", ")}${more} (${reason})`;
      });
      nodes.push(createParagraph(`Not searched: ${reasons.join("; ")}.`, "cell-sub"));
    }
    nodes.push(createParagraph(
      `Searched ${formatUtcTimestamp(exposure.huntedAtUtc)} by ${exposure.huntedBy}, in the Defender data your organisation is licensed for.`,
      "cell-sub"
    ));
    return nodes;
  }

  function buildSightingsTable(sightings) {
    const MAX_VISIBLE_ROWS = 10;
    const contacts = sightings.filter(hadContact).length;

    // The summary counts those who only received an email. Their names are in the way of whoever needs help now.
    const visibleRows = contacts > 0 ? Math.min(contacts, MAX_VISIBLE_ROWS) : MAX_VISIBLE_ROWS;

    const ordered = [...sightings].sort((a, b) =>
      Number(hadContact(b)) - Number(hadContact(a)) || String(b.lastSeenUtc || "").localeCompare(String(a.lastSeenUtc || "")));

    return buildLongTable(["Activity", "Device or user", "Indicator", "Last seen (UTC)"], ordered, visibleRows, (row, sighting) => {
      const activity = row.insertCell();
      activity.textContent = sighting.source;
      activity.appendChild(createCellNote(pluralise(sighting.hits, "event")));

      const subject = row.insertCell();
      subject.textContent = sighting.device || sighting.user || "—";
      if (sighting.device && sighting.user) subject.appendChild(createCellNote(sighting.user));

      const indicator = row.insertCell();
      indicator.className = "mono";
      indicator.title = defang(sighting.indicator);
      indicator.textContent = shortenIndicator(sighting.indicator);

      const seen = row.insertCell();
      seen.className = "col-time";
      seen.textContent = formatUtcTimestamp(sighting.lastSeenUtc).replace(/ UTC$/, "");
    });
  }

  /** A table that shows its first rows, and the rest when somebody asks for them. */
  function buildLongTable(labels, items, visibleRows, fillRow) {
    const container = document.createElement("div");
    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "sightings-table";
    const headRow = table.createTHead().insertRow();
    for (const label of labels) {
      const th = document.createElement("th");
      th.scope = "col";
      th.textContent = label;
      headRow.appendChild(th);
    }

    const tbody = table.createTBody();
    items.forEach((item, index) => {
      const row = tbody.insertRow();
      row.classList.toggle("hidden", index >= visibleRows);
      fillRow(row, item);
    });
    wrap.appendChild(table);
    container.appendChild(wrap);

    if (items.length > visibleRows) {
      const showAll = createButton(`Show All ${items.length} Rows`, "btn-ghost", () => {
        const firstHidden = tbody.querySelector("tr.hidden");
        for (const row of tbody.rows) row.classList.remove("hidden");
        showAll.remove();
        firstHidden.tabIndex = -1;
        firstHidden.focus();
      });
      container.appendChild(showAll);
    }
    return container;
  }

  function canHaveEmailCopies(caseData) {
    return (caseData.artifactAnalyses || []).some((artifact) => artifact.email) || ["Malicious", "Suspicious"].includes(caseData.verdict);
  }

  function buildEmailCopiesSection(caseData) {
    const section = createDrawerSection("Copies in other mailboxes");
    section.dataset.testid = "email-copies";
    const found = caseData.emailCopies;
    if (found) {
      section.append(...buildEmailCopiesResult(caseData, found));
    } else {
      section.appendChild(createParagraph("Find everybody else who got this email, and emails with the same malicious file or link."));
    }

    if (defenderEnabled && hasPerm("defender:hunt")) {
      const label = found ? "Search Again" : "Search Mailboxes";
      const button = createButton(label, "btn-secondary", async () => {
        button.textContent = "Searching…";
        try {
          const updated = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/defender/emails`, { method: "POST" });
          showUpdatedCase(updated, "emailCopiesSummary");
          await loadAudit();
        } catch (err) {
          showToast(`The mailboxes were not searched: ${err.message}`, "danger");
          button.textContent = label;
        }
      }, "email-copies-btn");
      if (found) button.setAttribute("aria-label", "Search the mailboxes again");
      const bar = document.createElement("div");
      bar.className = "btn-group";
      bar.appendChild(button);
      section.appendChild(bar);
    }
    return section;
  }

  /** What an email has in common with the case, the best proof first. */
  function describeEmailMatch(copy) {
    const matched = copy.matchedBy || [];
    if (copy.isCertain && matched.includes("message")) return "Same email";
    if (matched.includes("attachment")) return "Same malicious file";
    if (matched.includes("message")) return "Same message ID";
    if (matched.includes("suspicious-attachment")) return "Same suspicious file";
    return matched.includes("link") ? "Link to the same site" : "Same sender and subject";
  }

  const isRemovedEmail = (copy) => Boolean(copy.removedAtUtc) && !copy.returnedAtUtc;
  const canBeRemoved = (copy) => copy.isInMailbox && (!isRemovedEmail(copy) || Boolean(copy.stillThereAtUtc));
  const countMailboxes = (copies) => pluralise(new Set(copies.map((copy) => copy.recipient.toLowerCase())).size, "mailbox", "mailboxes");

  function canRemoveEmails() {
    return emailRemovalEnabled && hasPerm("defender:block");
  }

  function summariseEmailCopies(found) {
    const copies = found.copies || [];
    const period = `in the last ${found.lookbackDays} days`;
    if (copies.length === 0) return `No copy in Defender for the terms searched ${period}.`;

    const left = copies.filter(canBeRemoved);
    const certain = left.filter((copy) => copy.isCertain);
    const open = left.length - certain.length;
    const removed = copies.filter((copy) => isRemovedEmail(copy) && !copy.stillThereAtUtc).length;
    const sentences = [];
    if (certain.length > 0) sentences.push(`${found.truncated ? "At least " : ""}${pluralise(certain.length, "copy", "copies")} in ${countMailboxes(certain)} ${period}.`);
    else if (removed > 0) sentences.push("No remaining confirmed copies in these results.");
    else if (left.length > 0) sentences.push(`No certain copy in these results ${period}.`);
    else sentences.push(`${copies.length === 1 ? "The only copy" : `All ${copies.length} copies`} ${period} ${copies.length === 1 ? "was" : "were"} stopped before a mailbox.`);
    if (open > 0) sentences.push(`${pluralise(open, "other email", "other emails")} ${open === 1 ? "looks" : "look"} similar and ${open === 1 ? "needs" : "need"} a check.`);
    if (removed > 0) sentences.push(`${pluralise(removed, "email was", "emails were")} removed.`);
    const unconfirmed = copies.filter((copy) => isRemovedEmail(copy) && copy.isRemovalUnconfirmed).length;
    if (unconfirmed > 0) sentences.push(`Defender did not confirm ${unconfirmed} of them.`);
    return sentences.join(" ");
  }

  function buildEmailCopiesResult(caseData, found) {
    const copies = found.copies || [];
    const details = [found.errorMessage || summariseEmailCopies(found)];
    if (found.errorMessage) {
      if (copies.length) details.push("Listed copies are from an earlier search.");
    } else {
      if (found.unreadableRows) details.push(`Mailbox rows missing identifiers: ${found.unreadableRows}.`);
      if (found.termsOmitted == null) details.push("Search term coverage was not recorded.");
      else if (found.termsOmitted) details.push(`Search terms omitted at the limit: ${found.termsOmitted}.`);
      if (found.notSearched?.length) details.push(`Search limitations: ${found.notSearched.length}.`);
      if (found.truncated) details.push("Defender results were cut short.");
    }
    const tone = found.errorMessage ? " response-notice-warn" : copies.some(canBeRemoved) ? " response-notice-danger" : details.length > 1 ? " response-notice-warn" : "";
    const summary = createParagraph(details.join(" "), `response-notice${tone}`);
    summary.id = "emailCopiesSummary";
    summary.tabIndex = -1;
    const nodes = [summary];
    if (copies.length > 0) nodes.push(canRemoveEmails() && copies.some(canBeRemoved) ? buildEmailRemovalForm(caseData, copies) : buildEmailCopiesTable(caseData, copies));

    const removed = copies.filter(isRemovedEmail);
    if (removed.length > 1 && canRemoveEmails()) {
      const bar = document.createElement("div");
      bar.appendChild(buildPutBackButton(caseData, removed, `Put All ${removed.length} Back`));
      nodes.push(bar);
    }
    if (found.trackingUrl?.startsWith("https://security.microsoft.com/")) {
      const link = document.createElement("a");
      link.href = found.trackingUrl;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "See the last request in the Defender action center";
      const line = createParagraph("", "cell-sub");
      line.append(link, ". Defender works on it for some minutes.");
      nodes.push(line);
    }
    if (found.truncated) nodes.push(createParagraph(`The list ends at ${copies.length} emails, and there are more.`, "cell-sub"));
    for (const skipped of found.notSearched || []) {
      nodes.push(createParagraph(`“${skipped.defangedValue}” is ${skipped.reason}.`, "cell-sub"));
    }
    nodes.push(createParagraph(`Searched ${formatUtcTimestamp(found.searchedAtUtc)} by ${found.searchedBy}, in Defender for Office 365.`, "cell-sub"));
    return nodes;
  }

  /** With checkboxes in front of those that can be removed, when there is somebody to choose. */
  function buildEmailCopiesTable(caseData, copies, chosen = null) {
    const MAX_VISIBLE_ROWS = 10;
    const rank = (copy) => Number(canBeRemoved(copy)) * 4 + Number(isRemovedEmail(copy)) * 2 + Number(copy.isCertain);
    const ordered = [...copies].sort((a, b) => rank(b) - rank(a));
    const container = buildLongTable(["Mailbox", "Email", "Match"], ordered, MAX_VISIBLE_ROWS, (row, copy) => {
      const mailbox = row.insertCell();
      if (chosen && canBeRemoved(copy)) {
        const box = document.createElement("input");
        box.type = "checkbox";
        box.name = "copy";
        box.value = copies.indexOf(copy);
        box.checked = chosen(copy);
        const label = document.createElement("label");
        label.className = "checkbox";
        label.append(box, copy.recipient);
        mailbox.appendChild(label);
      } else {
        mailbox.textContent = copy.recipient;
      }
      mailbox.appendChild(createCellNote(
        copy.stillThereAtUtc ? `Still there on ${formatUtcTimestamp(copy.stillThereAtUtc)}, removal asked for on ${formatUtcTimestamp(copy.removedAtUtc)}`
          : isRemovedEmail(copy) ? `Removed ${formatUtcTimestamp(copy.removedAtUtc)} by ${copy.removedBy}`
          : copy.isInMailbox ? copy.location || "Location unknown"
          : `${copy.location}, not in the mailbox`));
      if (copy.receivedAtUtc) mailbox.appendChild(createCellNote(`Received ${formatUtcTimestamp(copy.receivedAtUtc)}`));

      const email = row.insertCell();
      email.textContent = copy.subject || "(no subject)";
      email.appendChild(createCellNote(defang(copy.sender)));

      const match = row.insertCell();
      match.textContent = describeEmailMatch(copy);
      if (!copy.isCertain) match.appendChild(createCellNote("Not certain"));
      if (copy.error) match.appendChild(createCellNote(copy.error));
      if (isRemovedEmail(copy)) {
        if (canRemoveEmails()) match.appendChild(buildPutBackButton(caseData, [copy], "Put Back", `Put the email to ${copy.recipient} back`));
      } else if (copy.returnedAtUtc) {
        match.appendChild(createCellNote(`Put back ${formatUtcTimestamp(copy.returnedAtUtc)} by ${copy.returnedBy}`));
      }
    });
    container.querySelector("table").classList.add("copies-table");
    return container;
  }

  function buildPutBackButton(caseData, copies, label, ariaLabel) {
    return createReasonButton({
      label,
      ariaLabel,
      question: "Why is the removal undone?",
      testId: "email-return",
      run: (reason) => moveEmails(caseData.caseId, copies, reason, true)
    });
  }

  /** Returns what to tell the analyst. */
  async function moveEmails(caseId, copies, reason, back) {
    const what = pluralise(copies.length, "email");
    try {
      const updated = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}/defender/emails/${back ? "return" : "remove"}`, {
        method: "POST",
        body: JSON.stringify({ copies: copies.map(({ networkMessageId, recipient }) => ({ networkMessageId, recipient })), reason: reason.slice(0, 500) })
      });
      showUpdatedCase(updated, "emailCopiesSummary");
      const isMeant = (copy) => copies.some((c) => c.networkMessageId === copy.networkMessageId && c.recipient === copy.recipient);
      const refused = (updated.emailCopies?.copies || []).find((copy) => copy.error && isMeant(copy));
      return refused
        ? { updated, message: refused.error, tone: "danger" }
        : { updated, message: back ? `Defender puts ${what} back. This takes some minutes.` : `Defender removes ${what}. This takes some minutes.` };
    } catch (err) {
      // A refusal means that the list on screen is old. And the server finishes what it has started even when the
      // connection drops, so ask it what happened.
      const current = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}`).catch(() => null);
      if (current) showUpdatedCase(current, "emailCopiesSummary");
      const message = err.status >= 400 && err.status < 500 ? `${back ? "Nothing was put back." : "Nothing was removed."} ${err.message}` : "The result could not be confirmed. Look at the list before you try again.";
      return { updated: current, message, tone: "danger", status: err.status, failed: true };
    }
  }

  function buildEmailRemovalForm(caseData, copies) {
    const form = document.createElement("form");
    form.className = "block-form";
    form.dataset.testid = "email-removal-form";

    // One that somebody has put back was a mistake, and one that is only similar needs a look first
    const table = buildEmailCopiesTable(caseData, copies, (copy) => copy.isCertain && !copy.returnedAtUtc);
    const boxes = [...table.querySelectorAll("input[name=copy]")];
    const chosen = () => boxes.filter((box) => box.checked).map((box) => copies[Number(box.value)]);

    const reason = document.createElement("input");
    reason.type = "text";
    reason.name = "removalReason";
    reason.maxLength = 500;
    reason.autocomplete = "off";
    keepDraft(caseData.caseId, reason);
    const count = createParagraph("", "cell-sub");
    count.setAttribute("role", "status");
    const errorText = createErrorText();
    const review = createButton("Review Removal", "btn-secondary", null, "email-review-btn");
    const refresh = () => {
      const number = chosen().length;
      count.textContent = `${number} of ${pluralise(boxes.length, "email")} selected`;
      review.textContent = number === 0 ? "Review Removal" : `Review Removal of ${pluralise(number, "Email")}`;
      review.disabled = number === 0 || reason.value.trim() === "";
      errorText.classList.add("hidden");
    };
    const select = (value) => () => {
      for (const box of boxes) box.checked = value;
      refresh();
    };
    const selection = document.createElement("div");
    selection.className = "table-foot";
    const buttons = document.createElement("div");
    buttons.className = "btn-group";
    buttons.append(createButton("Select All", "btn-ghost", select(true)), createButton("Select None", "btn-ghost", select(false)));
    selection.append(count, buttons);
    const bar = document.createElement("div");
    bar.className = "btn-group";
    bar.appendChild(review);
    form.append(selection, createField("Reason for the removal (recorded in Defender and the audit ledger)", reason), errorText, bar);
    table.addEventListener("change", refresh);
    form.addEventListener("input", refresh);
    refresh();

    // As with a block, the button that acts is in a panel of its own and is never focused by itself
    const host = document.createElement("div");
    host.append(table, form);
    form.addEventListener("submit", (evt) => {
      evt.preventDefault();
      if (review.disabled) return;
      const panel = buildEmailRemovalConfirmation(caseData, chosen(), reason.value.trim(), (message) => {
        host.replaceChildren(table, form);
        if (message) {
          errorText.textContent = message;
          errorText.classList.remove("hidden");
        }
        review.focus();
      });
      host.replaceChildren(panel);
      panel.querySelector("h4").focus();
    });
    return host;
  }

  function buildEmailRemovalConfirmation(caseData, chosen, reason, close) {
    const MAX_NAMED = 10;
    const panel = document.createElement("div");
    panel.className = "block-confirm";
    panel.dataset.testid = "email-removal-confirm";
    panel.setAttribute("role", "group");
    panel.setAttribute("aria-labelledby", "emailConfirmTitle");
    const heading = document.createElement("h4");
    heading.id = "emailConfirmTitle";
    heading.tabIndex = -1;
    heading.textContent = `Remove ${pluralise(chosen.length, "email")} from ${countMailboxes(chosen)}?`;

    // Many people get the same email, so its subject says more than all of their names
    const subjects = new Map();
    for (const copy of chosen) subjects.set(copy.subject, [...(subjects.get(copy.subject) || []), copy]);
    const list = document.createElement("ul");
    for (const [subject, copies] of [...subjects].slice(0, MAX_NAMED)) {
      const item = document.createElement("li");
      const names = copies.slice(0, 3).map((copy) => copy.recipient).join(", ");
      item.append(subject || "(no subject)", createCellNote(`To ${names}${copies.length > 3 ? ` and ${copies.length - 3} more` : ""}`));
      list.appendChild(item);
    }
    panel.append(heading, list);
    if (subjects.size > MAX_NAMED) panel.appendChild(createParagraph(`And ${subjects.size - MAX_NAMED} other subjects.`, "block-confirm-text"));
    // Somebody can report a real email of a colleague to have it deleted
    if (caseData.verdict === "Benign" && caseData.resolution?.classification !== "TruePositive") {
      panel.appendChild(createParagraph("NineLives found nothing harmful in this email. Whoever reported it can be wrong, or want it gone. Make sure before you remove it.", "response-notice response-notice-warn"));
    }
    const unsure = chosen.filter((copy) => !copy.isCertain).length;
    if (unsure > 0) {
      panel.appendChild(createParagraph(`${unsure === 1 ? "One of them only looks" : `${unsure} of them only look`} similar. Make sure that nobody needs ${unsure === 1 ? "it" : "them"}.`, "response-notice response-notice-warn"));
    }
    panel.append(
      createParagraph("The emails disappear from the mailboxes within minutes. You can put them back here, and their recipients can restore them.", "block-confirm-text"),
      createParagraph(`Reason: ${reason}`, "block-confirm-text")
    );

    const bar = document.createElement("div");
    bar.className = "btn-group";
    const back = createButton("Go Back", "btn-secondary", () => close());
    const confirm = createButton("Remove Emails", "btn-danger-solid", async () => {
      back.disabled = true;
      confirm.textContent = "Removing…";
      const result = await moveEmails(caseData.caseId, chosen, reason, false);
      if (result.updated) {
        // After a refusal, the reason is still wanted for the next try
        if (!result.failed) clearDrafts(caseData.caseId, "removalReason");
        showToast(result.message, result.tone || "ok");
        await loadAudit();
      } else {
        close(result.message);
      }
    }, "email-remove-btn");
    bar.append(back, confirm);
    panel.appendChild(bar);
    return panel;
  }

  function buildBlocksSection(caseData) {
    const blocks = caseData.defenderBlocks;
    const section = createDrawerSection(`Defender blocks (${blocks.length})`);
    const heading = section.querySelector("h3");
    heading.id = "defenderBlocksHeading";
    heading.tabIndex = -1;

    const list = document.createElement("div");
    list.className = "ioc-list";
    list.dataset.testid = "defender-blocks";
    for (const block of blocks) {
      const active = isActiveBlock(block);
      const row = document.createElement("div");
      row.className = "ioc-row";
      const left = document.createElement("div");
      left.className = "ioc-row-left";
      const badge = document.createElement("span");
      badge.className = `badge ${active ? "pill-ok" : block.succeeded ? "badge-info" : "pill-danger"}`;
      badge.textContent = active ? "Blocked" : block.removedAtUtc ? "Removed" : block.succeeded ? "Expired" : "Failed";
      const text = document.createElement("div");
      const value = document.createElement("span");
      value.className = "ioc-value";
      value.textContent = defang(block.value);
      const detail = document.createElement("span");
      detail.className = "cell-sub";
      detail.textContent = block.removedAtUtc ? `By ${block.requestedBy}, removed ${formatUtcTimestamp(block.removedAtUtc)} by ${block.removedBy}`
        : block.succeeded ? `By ${block.requestedBy}, ${active ? "expires" : "expired"} ${formatUtcTimestamp(block.expiresAtUtc)}`
        : block.error;
      text.append(value, detail);
      if (active && block.error) text.appendChild(createCellNote(block.error));
      left.append(badge, text);
      row.appendChild(left);
      list.appendChild(row);
      if (active && canRemoveBlocks()) row.appendChild(buildUnblockButton(caseData, block));
    }
    section.appendChild(list);
    if (blocks.some(isActiveBlock) && !canRemoveBlocks()) {
      section.appendChild(createParagraph("A colleague with the role PlatformAdmin can remove a block early.", "cell-sub"));
    }
    return section;
  }

  function canRemoveBlocks() {
    return defenderEnabled && hasPerm("defender:block");
  }

  function buildUnblockButton(caseData, block) {
    return createReasonButton({
      label: "Remove Block",
      ariaLabel: `Remove the block of ${defang(block.value)}`,
      question: "Why is it no longer needed?",
      testId: "defender-unblock",
      run: (reason) => removeBlocks(caseData.caseId, [block], reason)
    });
  }

  /** Asks for the reason in its own place before it does something that affects others. */
  function createReasonButton({ label, ariaLabel, question, testId, run }) {
    const button = createButton(label, "btn-secondary", () => {
      const form = document.createElement("form");
      form.className = "block-form";
      form.dataset.testid = `${testId}-form`;
      const reason = document.createElement("input");
      reason.type = "text";
      reason.name = `${testId}-reason`;
      reason.maxLength = 500;
      makeRequired(reason);
      reason.autocomplete = "off";
      const errorText = createErrorText();
      const bar = document.createElement("div");
      bar.className = "btn-group";
      const submit = createButton(label, "btn-primary", null, `${testId}-btn`);
      bar.append(submit, createButton("Cancel", "btn-secondary", () => {
        form.replaceWith(button);
        button.focus();
      }));
      form.append(createField(question, reason), errorText, bar);
      form.addEventListener("submit", async (evt) => {
        evt.preventDefault();
        submit.disabled = true;
        const result = await run(reason.value.trim());
        showToast(result.message, result.tone || "ok");
        if (!result.updated) {
          errorText.textContent = result.message;
          errorText.classList.remove("hidden");
          submit.disabled = false;
        }
      });
      button.replaceWith(form);
      reason.focus();
    });
    if (ariaLabel) button.setAttribute("aria-label", ariaLabel);
    return button;
  }

  /** Returns what to tell the analyst. The case has the rest, for example that another case still needs a block. */
  async function removeBlocks(caseId, blocks, reason) {
    try {
      const updated = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}/defender/unblock`, {
        method: "POST",
        body: JSON.stringify({ indicators: blocks.map((block) => block.value), reason: reason.slice(0, 500) })
      });
      showUpdatedCase(updated, "defenderBlocksHeading");
      const left = (updated.defenderBlocks || []).filter((block) => isActiveBlock(block) && blocks.some((b) => b.value === block.value));
      return left.length
        ? { updated, message: `${pluralise(left.length, "block")} could not be removed. ${left[0].error || ""}`, tone: "danger" }
        : { updated, message: `${pluralise(blocks.length, "block")} removed.` };
    } catch (err) {
      return { message: `The block was not removed. ${err.message}`, tone: "danger" };
    }
  }

  function buildBlockFormSection(caseData) {
    const section = createDrawerSection("Block across the tenant");
    const status = createParagraph("Checking which indicators can be blocked…");
    status.setAttribute("role", "status");
    section.appendChild(status);
    apiFetch(`/api/v1/cases/${encodeURIComponent(caseData.caseId)}/defender/block-options`)
      .then((options) => {
        status.remove();
        section.append(...buildBlockForm(caseData, options));
      })
      .catch((err) => {
        status.textContent = `Could not load the blocking options: ${err.message}`;
      });
    return section;
  }

  /** How many people and devices used an address in the last search: all of these would be cut off. */
  function countContacts(option, exposure) {
    if (!exposure || exposure.errorMessage) return 0;
    const value = option.value.toLowerCase();
    const hostOf = (address) => address.replace(/^[a-z]+:\/\//, "").split(/[/?#:]/)[0];
    const isMeant = (indicator) => {
      const seen = String(indicator || "").toLowerCase();
      if (option.type === "Domain") return hostOf(seen) === value || hostOf(seen).endsWith(`.${value}`);
      if (option.type !== "Url") return seen === value;

      // Defender often knows only the host of a connection, so that it may have been this page
      const withoutScheme = (address) => address.replace(/^[a-z]+:\/\//, "");
      return withoutScheme(seen).startsWith(withoutScheme(value)) || withoutScheme(seen).replace(/(?::\d{1,5})?\/?$/, "") === hostOf(value);
    };
    return new Set((exposure.sightings || []).filter((s) => hadContact(s) && isMeant(s.indicator)).map((s) => (s.user || s.device || "").toLowerCase()).filter(Boolean)).size;
  }

  function describeContacts(option, exposure) {
    const count = countContacts(option, exposure);
    return count === 0 ? "" : `${exposure.truncated ? "At least " : ""}${pluralise(count, "person or device", "people or devices")} had contact in the last ${exposure.lookbackDays} days`;
  }

  function buildBlockForm(caseData, options) {
    const active = new Map((caseData.defenderBlocks || []).filter(isActiveBlock).map((block) => [block.value.toLowerCase(), block]));
    const unavailable = (option) => {
      const block = active.get(option.value.toLowerCase());
      return block ? `blocked until ${block.expiresAtUtc.slice(0, 10)}` : option.refusal;
    };
    if (!options.indicators.some((option) => !unavailable(option))) {
      return [createParagraph("This case has no further indicators that can be blocked.")];
    }

    const form = document.createElement("form");
    form.className = "block-form";
    form.dataset.testid = "defender-block-form";

    const fieldset = document.createElement("fieldset");
    fieldset.className = "block-options";
    const legend = document.createElement("legend");
    legend.className = "field-label";
    legend.textContent = `Indicators to block on every device managed by Defender (up to ${options.maxIndicators})`;
    fieldset.appendChild(legend);
    // Whoever has closed the case has said already which of them are bad
    const named = new Set((caseData.resolution?.maliciousIndicators || []).map((value) => value.toLowerCase()));
    const isNamed = (option) => named.has(option.value.toLowerCase());
    for (const option of options.indicators.toSorted((a, b) => isNamed(b) - isNamed(a))) {
      const why = unavailable(option);
      const label = document.createElement("label");
      label.className = why ? "block-option is-unavailable" : "block-option";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.name = "indicator";
      checkbox.value = option.value;
      checkbox.disabled = Boolean(why);
      const type = document.createElement("span");
      type.className = "ioc-type";
      type.textContent = INDICATOR_LABELS[option.type] || option.type;
      const text = document.createElement("span");
      const value = document.createElement("span");
      value.className = "ioc-value";
      value.textContent = option.defangedValue || option.value;
      text.appendChild(value);
      const remark = why ? why.charAt(0).toUpperCase() + why.slice(1)
        : [isNamed(option) && "Named as malicious", describeContacts(option, caseData.exposure)].filter(Boolean).join(". ");
      if (remark) {
        const note = document.createElement("span");
        note.className = "cell-sub";
        note.textContent = remark;
        text.appendChild(note);
      }
      label.append(checkbox, type, text);
      fieldset.appendChild(label);
    }

    const reasonField = document.createElement("label");
    reasonField.className = "field";
    const reasonLabel = document.createElement("span");
    reasonLabel.className = "field-label";
    reasonLabel.textContent = "Reason (recorded in Defender and the audit ledger)";
    const reason = document.createElement("input");
    reason.type = "text";
    reason.name = "reason";
    reason.maxLength = 500;
    reason.autocomplete = "off";
    reasonField.append(reasonLabel, reason);

    const bar = document.createElement("div");
    bar.className = "btn-group";
    const review = document.createElement("button");
    review.type = "submit";
    review.className = "btn btn-secondary btn-sm";
    review.dataset.testid = "defender-review-btn";
    bar.appendChild(review);

    const errorText = createParagraph("", "response-notice response-notice-danger hidden");
    errorText.setAttribute("role", "alert");
    form.append(fieldset, reasonField, errorText, bar);

    const selected = () => {
      const values = new Set([...form.querySelectorAll("input[name=indicator]:checked")].map((box) => box.value));
      return options.indicators.filter((option) => values.has(option.value));
    };
    const refresh = () => {
      const count = selected().length;
      review.textContent = count === 0 ? "Review Block" : `Review Block of ${pluralise(count, "Indicator")}`;
      review.disabled = count === 0 || count > options.maxIndicators || reason.value.trim() === "";
      errorText.classList.add("hidden");
    };
    form.addEventListener("input", refresh);
    refresh();

    // Reviewing swaps the form for a separate panel whose confirm button never receives focus by itself, so a
    // double click or a second Enter cannot carry through to a tenant-wide block.
    const host = document.createElement("div");
    host.appendChild(form);
    form.addEventListener("submit", (evt) => {
      evt.preventDefault();
      if (review.disabled) return;
      const panel = buildBlockConfirmation(caseData, options, selected(), reason.value.trim(), (message) => {
        host.replaceChildren(form);
        if (message) {
          errorText.textContent = message;
          errorText.classList.remove("hidden");
        }
        review.focus();
      });
      host.replaceChildren(panel);
      panel.querySelector("h4").focus();
    });
    return [host];
  }

  function buildBlockConfirmation(caseData, options, chosen, reason, close) {
    const panel = document.createElement("div");
    panel.className = "block-confirm";
    panel.dataset.testid = "defender-block-confirm";
    panel.setAttribute("role", "group");
    panel.setAttribute("aria-labelledby", "blockConfirmTitle");

    const heading = document.createElement("h4");
    heading.id = "blockConfirmTitle";
    heading.tabIndex = -1;
    heading.textContent = `Block ${pluralise(chosen.length, "indicator")} on every managed device?`;

    const list = document.createElement("ul");
    for (const option of chosen) {
      const item = document.createElement("li");
      item.className = "ioc-value";
      item.textContent = option.defangedValue || option.value;
      const remark = describeContacts(option, caseData.exposure);
      if (remark) {
        const note = document.createElement("span");
        note.className = "cell-sub";
        note.textContent = remark;
        item.appendChild(note);
      }
      list.appendChild(item);
    }

    const expires = new Date(Date.now() + options.expiryDays * 86400000).toISOString().slice(0, 10);
    panel.append(heading, list);
    if (chosen.some((option) => option.action === "BlockAndRemediate")) {
      panel.appendChild(createParagraph("Defender will also quarantine matching files wherever it finds them.", "block-confirm-text"));
    }
    const MANY = 10;
    if (chosen.some((option) => countContacts(option, caseData.exposure) >= MANY)) {
      panel.appendChild(createParagraph("Many people use one of these. Make sure that your organisation does not need it.", "response-notice response-notice-warn"));
    }
    panel.append(
      createParagraph(`The block starts now and expires on ${expires} (${options.expiryDays} days).`, "block-confirm-text"),
      createParagraph(`Reason: ${reason}`, "block-confirm-text")
    );

    const bar = document.createElement("div");
    bar.className = "btn-group";
    const back = document.createElement("button");
    back.type = "button";
    back.className = "btn btn-secondary btn-sm";
    back.textContent = "Go Back";
    back.addEventListener("click", () => close());
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn btn-danger-solid btn-sm";
    confirm.dataset.testid = "defender-block-btn";
    confirm.textContent = "Block Tenant-Wide";
    confirm.addEventListener("click", async () => {
      confirm.disabled = true;
      back.disabled = true;
      confirm.textContent = "Blocking…";
      const caseUrl = `/api/v1/cases/${encodeURIComponent(caseData.caseId)}`;
      try {
        const updated = await apiFetch(`${caseUrl}/defender/block`, {
          method: "POST",
          body: JSON.stringify({ indicators: chosen.map((option) => option.value), reason })
        });
        showUpdatedCase(updated, "defenderBlocksHeading");
        await loadAudit();
      } catch (err) {
        if (err.status >= 400 && err.status < 500) {
          close(`Nothing was blocked. ${err.message}`);
          return;
        }

        // The server finishes a block it has started even when the connection drops, so ask it what happened.
        const current = await apiFetch(caseUrl).catch(() => null);
        if (current) showUpdatedCase(current, "defenderBlocksHeading");
        showToast("The result could not be confirmed, and some indicators may be blocked. Check Defender Blocks before trying again.", "danger");
        if (!current) close("The result could not be confirmed. Some indicators may be blocked.");
      }
    });
    bar.append(back, confirm);
    panel.appendChild(bar);
    return panel;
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
      { id: "activity", label: `Activity (${(caseData.activity || []).length + 1})` },
      { id: "indicators", label: `Indicators (${iocCount})` },
      { id: "evidence", label: `Evidence (${evidenceCount})` },
      { id: "response", label: "Response" },
      { id: "raw", label: "Raw JSON" }
    ];

    for (const tab of tabDefs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = tab.id === activeDrawerTab ? "drawer-tab is-active" : "drawer-tab";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", tab.id === activeDrawerTab ? "true" : "false");
      btn.dataset.testid = `drawer-tab-${tab.id}`;
      btn.textContent = tab.label;
      btn.addEventListener("click", () => {
        const isOther = activeDrawerTab !== tab.id;
        activeDrawerTab = tab.id;
        window.history.replaceState(window.history.state, "", `${window.location.pathname}${tab.id === "overview" ? "" : `#${tab.id}`}`);
        renderCaseDrawerContent(activeDrawerCase);
        if (isOther) {
          // Its content begins right below the tabs, also where these scroll with the case
          const [body, drawer] = caseScrollers();
          body.scrollTop = 0;
          drawer.scrollTop = Math.min(drawer.scrollTop, tabsBar.previousElementSibling.offsetHeight);
        }
        // Rendering replaces the tabs, so return keyboard focus to the one that was activated.
        tabsBar.querySelector(".is-active")?.focus();
      });
      btn.tabIndex = tab.id === activeDrawerTab ? 0 : -1;
      btn.addEventListener("keydown", (evt) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[evt.key];
        if (!step) return;
        evt.preventDefault();
        const tabs = [...tabsBar.children];
        tabs[(tabs.indexOf(btn) + step + tabs.length) % tabs.length].click();
      });
      tabsBar.appendChild(btn);
    }
    tabsBar.querySelector(".is-active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  function renderCaseDrawerVerdict(caseData) {
    if (!caseData) {
      el("caseDrawerVerdict")?.replaceChildren();
      return;
    }
    const status = caseData.resolution ? `Closed as ${classificationName(caseData.resolution.classification)}` : STATUS_LABELS[caseData.status] || caseData.status;
    const facts = createFacts(`${caseData.severity || "Medium"} severity`, status, caseData.assignedTo || "Unassigned", caseData.createdAtUtc && `Created ${formatMinute(caseData.createdAtUtc)}`);
    facts.classList.add("drawer-facts");
    el("caseDrawerVerdict")?.replaceChildren(renderVerdictBadge(caseData.verdict), renderRiskScore(caseData.riskScore, caseData.verdict, caseData.riskScoreAvailable), facts);
  }

  function renderCaseDrawerContent(caseData) {
    activeDrawerCase = caseData;
    const body = el("caseDrawerBody");
    if (!body) return;
    body.replaceChildren();

    el("caseDrawerMeta").replaceChildren(createFacts(caseData.caseId, originOf(caseData)));
    setText("caseDrawerTitle", titleOf(caseData.title, caseData.source) || caseData.caseId);
    renderCaseDrawerVerdict(caseData);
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
      metaHeading.textContent = "Details";
      metaSection.appendChild(metaHeading);

      const grid = document.createElement("div");
      grid.className = "meta-grid";
      grid.append(
        createMetaItem("Created by", caseData.createdBy || "—"),
        createMetaItem("Last change", formatUtcTimestamp(caseData.updatedAtUtc))
      );
      if (caseData.externalId) grid.append(createMetaItem("ID in the other system", caseData.externalId));
      if (caseData.sentinelIncidentId) {
        grid.append(
          createMetaItem("Sentinel incident", `${caseData.sentinelIncidentId}${caseData.sentinelIncidentNumber ? ` (#${caseData.sentinelIncidentNumber})` : ""}`, true)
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

      const reportLink = document.createElement("a");
      reportLink.className = "btn btn-secondary btn-sm";
      reportLink.dataset.testid = "export-report-link";
      reportLink.href = `/api/v1/cases/${encodeURIComponent(caseData.caseId)}/export/report`;
      reportLink.download = `${caseData.caseId}-report.html`;
      reportLink.textContent = "Export Report";
      reportLink.title = "A document for people without access. Open it in a browser and print it to get a PDF.";
      const outsideLink = reportLink.cloneNode();
      outsideLink.dataset.testid = "export-report-without-notes-link";
      outsideLink.href += "?notes=false";
      outsideLink.textContent = "Export Without Notes";
      outsideLink.title = "The same report without the history and what analysts have written, for readers outside the team.";
      actionBar.append(reportLink, outsideLink);

      const stixLink = document.createElement("a");
      stixLink.className = "btn btn-secondary btn-sm";
      stixLink.dataset.testid = "export-stix-link";
      stixLink.href = `/api/v1/cases/${encodeURIComponent(caseData.caseId)}/export/stix`;
      stixLink.download = `${caseData.caseId}.stix.json`;
      stixLink.textContent = "Export STIX 2.1";
      actionBar.appendChild(stixLink);

      if (hasPerm("enrich:cyberbro") && caseData.cyberbroReport && caseData.cyberbroReport.analysisId) {
        const openIntelBtn = document.createElement("button");
        openIntelBtn.type = "button";
        openIntelBtn.className = "btn btn-secondary btn-sm";
        openIntelBtn.textContent = "Show Threat Intelligence";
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
              res.succeeded && !res.threatIndicatorsFailed
                ? `Sentinel write-back completed (${res.threatIndicatorsPushed} indicators pushed).`
                : (res.message || "Sentinel write-back skipped or unavailable."),
              res.succeeded && !res.threatIndicatorsFailed ? "ok" : "warn"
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

      const exportNote = createParagraph(
        "Export Without Notes leaves out analyst notes, history, earlier decisions, and raw hidden HTML text, but still includes the case ID, the configured external report contact (or, if unset, the exporter, creator, assignee, closing analyst, and action operators), verdict, evidence, Defender user/device sightings, and mailbox-copy recipients — review before sharing outside the team.",
        "muted"
      );
      exportNote.dataset.testid = "external-export-note";
      metaSection.appendChild(actionBar);
      metaSection.appendChild(exportNote);
      if (hasPerm("cases:delete")) {
        const last = document.createElement("div");
        last.className = "btn-group delete-row";
        last.appendChild(createButton("Remove Personal Details", "btn-warn", () => confirmPersonalDataRedaction(metaSection, caseData), "redact-personal-data-btn"));
        last.appendChild(createButton("Delete Case", "btn-danger", () => confirmDeletion(metaSection, caseData), "delete-case-btn"));
        metaSection.appendChild(last);
      }
      body.append(...buildReporterMessage(caseData), ...buildLatestNote(caseData), ...buildCaseWorkSections(caseData), buildVerdictSection(caseData), buildRelatedSection(caseData), ...buildReplySection(caseData));

      const techniques = caseData.attackTechniques || [];
      if (techniques.length > 0) {
        body.appendChild(buildAttackSection(techniques));
      }
      const iocSection = createDrawerSection("Indicators");
      iocSection.appendChild(buildIocListElement(caseData, iocs, true));
      body.append(iocSection, metaSection);
    } else if (activeDrawerTab === "indicators") {
      const iocSection = document.createElement("section");
      iocSection.className = "drawer-section";
      const iocHeading = document.createElement("h3");
      iocHeading.className = "drawer-section-title";
      iocHeading.textContent = `Indicators (${iocs.length})`;
      iocSection.append(iocHeading, buildIocListElement(caseData, iocs));
      if (iocs.some((ioc) => ioc.type === "Url") && !hasPerm("chambers:launch")) {
        iocSection.appendChild(createParagraph("To see a page as its visitors do, ask a colleague with the role DetonationOperator to open the link in an isolated browser.", "cell-sub"));
      }
      body.appendChild(iocSection);
    } else if (activeDrawerTab === "evidence") {
      if (artifacts.length > 0) {
        const section = createDrawerSection(`Files and emails (${artifacts.length})`);
        section.append(...artifacts.map(buildArtifactEvidence));
        body.appendChild(section);
      }

      if (inspections.length > 0) {
        const section = createDrawerSection(`Links (${inspections.length})`);
        section.append(...inspections.map(buildLinkEvidence));
        body.appendChild(section);
      }

      if (chambers.length > 0) {
        const chSection = document.createElement("section");
        chSection.className = "drawer-section";
        const chHeading = document.createElement("h3");
        chHeading.className = "drawer-section-title";
        chHeading.textContent = `Detonation chambers (${chambers.length})`;
        chSection.appendChild(chHeading);

        const list = document.createElement("div");
        list.className = "ioc-list";
        for (const ch of chambers) {
          const row = document.createElement("div");
          row.className = "ioc-row";
          const text = document.createElement("div");
          const [time, note] = describeLife(ch);
          text.append(
            Object.assign(document.createElement("span"), { className: "ioc-value", textContent: ch.targetUrl ? defang(ch.targetUrl) : "Blank browser" }),
            createCellNote(`${browserName(ch.browserProfile)}, ${ch.chamberId}. Started by ${ch.createdBy} on ${formatMinute(ch.createdAtUtc)}.`)
          );
          if (ch.openedBy) text.appendChild(createCellNote(ch.openedBy.length ? `Opened by ${ch.openedBy.map((o) => `${o.person} on ${formatMinute(o.atUtc)}`).join(", ")}.` : "Nobody has opened it."));
          if (ch.endConfirmation) appendEndConfirmation(text, ch);
          if (ch.status === "Burned") text.appendChild(createCellNote(`Ended on ${time} UTC ${note}: ${ch.burnReason?.replace(/\.$/, "")}.`));
          const left = document.createElement("div");
          left.className = "ioc-row-left";
          left.append(renderStatusBadge(ch.status), text);
          row.appendChild(left);
          if (ch.status === "Running") row.appendChild(createButton("Show Chamber", "btn-secondary btn-sm", () => {
            closeCaseDrawer();
            scrollToSection("chambersCard");
          }));
          list.appendChild(row);
        }
        chSection.appendChild(list);
        body.appendChild(chSection);
      }

      if (!inspections.length && !artifacts.length && !chambers.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "This case has no files, links or chambers yet.";
        body.appendChild(empty);
      }
    } else if (activeDrawerTab === "response") {
      body.append(...buildResponseSections(caseData));
    } else if (activeDrawerTab === "activity") {
      body.append(...buildActivitySections(caseData));
    } else {
      const rawSection = document.createElement("section");
      rawSection.className = "drawer-section";
      const rawHeading = document.createElement("h3");
      rawHeading.className = "drawer-section-title";
      rawHeading.textContent = "The case as the API returns it";
      rawSection.appendChild(rawHeading);

      const pre = document.createElement("pre");
      pre.className = "output output-tall";
      pre.tabIndex = 0;
      pre.setAttribute("role", "region");
      pre.setAttribute("aria-label", "Raw case record");
      pre.textContent = JSON.stringify(caseData, null, 2);
      rawSection.appendChild(pre);
      body.appendChild(rawSection);
    }
  }

  async function openCaseDrawer(caseId) {
    if (!caseId) return;
    const request = ++drawerRequest;
    const isInAddress = CASE_PATH.exec(window.location.pathname)?.[1] === caseId;
    const tab = window.location.hash.slice(1);
    activeDrawerTab = isInAddress && CASE_TABS.includes(tab) ? tab : "overview";
    indicatorOrder = null;
    showCaseInAddressBar(caseId);
    openDialog("caseDetailDrawer", "caseDrawerBackdrop", "caseDetailDrawer");

    // The queue only knows the outline of a case
    const outline = cachedCases.find((c) => c.caseId === caseId);
    drawerRow = cachedCases.indexOf(outline);
    wasCaseChanged = false;
    activeDrawerCase = { caseId };
    el("caseDrawerMeta").replaceChildren(createFacts(caseId, outline && originOf(outline)));
    setText("caseDrawerTitle", titleOf(outline?.title, outline?.source) || caseId);
    renderCaseDrawerVerdict(outline);
    el("caseDrawerTabs")?.replaceChildren();
    el("caseDrawerBody")?.replaceChildren(createParagraph("Loading the case…"));
    for (const part of caseScrollers()) part.scrollTop = 0;

    try {
      const fresh = await apiFetch(`/api/v1/cases/${encodeURIComponent(caseId)}`);
      // A slow response must not replace a case opened since, or the buttons would act on the wrong one.
      if (fresh && request === drawerRequest) {
        renderCaseDrawerContent(fresh);
        const change = caseChanges.find((c) => c.caseId === caseId);
        if (change) markSeen([change]);
      }
    } catch (err) {
      if (!currentPrincipal || request !== drawerRequest) return;
      // It stays there until somebody has read it, because a link of a colleague may have led here
      const isGone = err.status === 404;
      const notice = createParagraph(isGone ? "This case does not exist, or somebody has deleted it." : `The case could not be loaded: ${err.message}`, "response-notice response-notice-warn");
      notice.setAttribute("role", "alert");
      el("caseDrawerBody").replaceChildren(notice);
      el("caseDrawerVerdict").replaceChildren();
      if (isGone) setText("caseDrawerTitle", "Case not found");
      if (!isGone) el("caseDrawerBody").appendChild(createButton("Try Again", "btn-secondary", () => openCaseDrawer(caseId)));
    }
  }

  // =========================================================================
  // GLOBAL COMMAND PALETTE
  // =========================================================================
  function buildCommandItems(query) {
    const q = (query || "").trim().toLowerCase();
    const groups = [];

    const navActions = [
      { label: "Overview", run: () => scrollToSection("overviewView"), allowed: true },
      { label: "Cases", run: () => scrollToSection("casesCard"), allowed: hasPerm("cases:read") },
      { label: "Triage", run: () => scrollToSection("analystFormsGrid"), allowed: hasPerm("cases:create") || hasPerm("artifacts:analyze") },
      { label: "Threat intelligence", run: () => scrollToSection("cyberbroCard"), allowed: hasPerm("enrich:cyberbro") },
      { label: "Detonation chambers", run: () => scrollToSection("chambersCard"), allowed: hasPerm("chambers:read") },
      { label: "Reports", run: () => scrollToSection("reportsCard"), allowed: hasPerm("cases:read") },
      { label: "Audit ledger", run: () => scrollToSection("auditCard"), allowed: hasPerm("audit:read") },
      { label: "Access control", run: () => scrollToSection("rbacCard"), allowed: hasPerm("admin:rbac_read") },
      { label: "System", run: () => scrollToSection("systemCard"), allowed: hasPerm("admin:system") }
    ].filter((a) => a.allowed);

    const quickActions = [
      { label: "Verify the audit ledger", run: () => loadAudit(true), allowed: hasPerm("audit:read") },
      { label: "Refresh everything", run: () => syncAllWorkspace(true), allowed: true },
      { label: "Launch a Firefox chamber", run: () => quickLaunchBrowserProfile("Firefox"), allowed: hasPerm("chambers:launch") },
      { label: "Launch a Chromium chamber", run: () => quickLaunchBrowserProfile("Chromium"), allowed: hasPerm("chambers:launch") },
      { label: "Launch a Tor Browser chamber", run: () => quickLaunchBrowserProfile("TorBrowser"), allowed: hasPerm("chambers:launch") },
      { label: "Guided tour", run: () => { setVisible("demoBanner", true); updateDemoUi(1); scrollToSection("overviewView"); }, allowed: hasPerm("cases:create") || hasPerm("enrich:cyberbro") }
    ].filter((a) => a.allowed);

    const caseItems = cachedCases.map((c) => ({
      label: titleOf(c.title, c.source),
      note: c.caseId,
      words: c.title,
      sub: c.verdict,
      run: () => openCaseDrawer(c.caseId)
    }));

    const chamberItems = cachedChambers.map((ch) => ({
      label: `${ch.chamberId} (${browserName(ch.browserProfile)})`,
      sub: ch.status,
      run: () => scrollToSection("chambersCard")
    }));

    const addGroup = (title, items, limit = Infinity, always = []) => {
      const matched = q
        ? items.filter((it) => `${it.label} ${it.words || ""} ${it.note || ""} ${it.sub || ""}`.toLowerCase().includes(q))
        : items;
      const shown = [...matched.slice(0, limit), ...always];
      if (shown.length) groups.push({ title, items: shown });
    };

    // Only the cases in the current view are at hand here, so the full search is always one step away
    const searchAllCases = q && hasPerm("cases:read")
      ? [{ label: `Search all cases for "${query.trim()}"`, sub: "Search", run: () => searchCases(query.trim()) }]
      : [];

    addGroup("Go to", navActions);
    addGroup("Actions", quickActions);
    addGroup("Cases", caseItems, 12, searchAllCases);
    addGroup("Chambers", chamberItems, 8);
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
        btn.id = `cmdItem${idx}`;
        btn.tabIndex = -1;
        btn.setAttribute("role", "option");
        btn.setAttribute("aria-selected", String(idx === cmdSelectedIndex));

        const titleSpan = document.createElement("span");
        titleSpan.className = "cmd-item-title";
        titleSpan.textContent = item.label;
        if (item.note) titleSpan.appendChild(createCellNote(item.note));

        const subSpan = document.createElement("span");
        subSpan.className = "cmd-item-sub";
        subSpan.textContent = item.sub || "";

        btn.append(titleSpan, subSpan);
        btn.addEventListener("click", () => {
          closeCommandPalette();
          item.run();
        });
        container.appendChild(btn);
      }
    }

    // The keyboard stays in the input, so this is how a screen reader learns which result is selected
    el("cmdInput")?.setAttribute("aria-activedescendant", `cmdItem${cmdSelectedIndex}`);
    el(`cmdItem${cmdSelectedIndex}`)?.scrollIntoView({ block: "nearest" });
  }

  function openCommandPalette() {
    if (!currentPrincipal) return;
    closeAccountPopover();
    cmdSelectedIndex = 0;
    openDialog("cmdModal", "cmdBackdrop", "cmdInput");
    const input = el("cmdInput");
    if (input) {
      input.value = "";
      renderCommandPalette("");
    }
  }

  function closeCommandPalette() {
    closeDialog("cmdModal", "cmdBackdrop");
  }

  // =========================================================================
  // WORKSPACE STATE & AUTHENTICATION
  // =========================================================================
  function clearWorkspaceData() {
    clearTimeout(accessTimer);
    el("endPerson").value = "";
    currentPrincipal = null;
    cachedChambers = [];
    cachedCases = [];
    caseQueue = { total: 0, verdictCounts: {} };
    needsRecheckFilter = "";
    casePageSize = CASE_PAGE_SIZE;
    caseRequest++;
    drawnCaseTable = "";
    chamberRequest++;
    systemRequest++;
    loadedAt = {};
    for (const id of ["systemNotice", "sessionsNotice", "casesNotice", "uncheckedIcsNotice", "chambersNotice", "nekoFirewallNotice", "auditNotice", "reportNotice", "reportChartCard", "reportTables"]) setVisible(id, false);
    reportRequest++;
    drawnReport = null;
    el("reportsCard").removeAttribute("aria-busy");
    el("reportsCard").classList.add("is-empty");
    caseChanges = [];
    selectedCases.clear();
    expandedCampaigns.clear();
    unsavedFieldConflicts.clear();
    el("campaignReplyPrompt")?.replaceChildren();
    setVisible("campaignReplyPrompt", false);
    if (el("selectionNote")) el("selectionNote").value = "";
    if (el("caseGroupCampaigns")) el("caseGroupCampaigns").checked = true;
    el("closeSelectionForm").reset();
    setVisible("closeSelectionForm", false);
    chamberQuestion = null;
    showEndingChamber(null);
    for (const list of document.querySelectorAll("#overviewView [data-content]")) {
      delete list.dataset.content;
      list.replaceChildren();
    }
    resetEndCheck();
    el("pendingBody").replaceChildren();
    setText("pendingMeasured", "");
    for (const id of ["changesCard", "navChangesCount", "runningCard", "pendingCard", "pendingPanel", "pendingNotice"]) setVisible(id, false);
    el("reportFigures").replaceChildren();
    el("reportHandover").replaceChildren();
    cachedAuditEntries = [];
    auditMatching = 0;
    auditPageSize = AUDIT_PAGE_SIZE;
    auditRequest++;
    cachedChainHealth = null;
    cachedRbacMatrix = null;
    expandedAuditSeqs = new Set();
    demoStage = 0;
    lastAnalysisId = null;

    closeCaseDrawer();
    closeCommandPalette();
    closeAccountPopover();
    showChamberForm(false);

    for (const tbodyId of ["casesBody", "chambersBody", "auditBody", "rbacMatrixBody", "sessionsBody", "groupsBody", "connectionsBody", "sourcesBody", "settingsBody", "warningsList"]) {
      const tbody = el(tbodyId);
      if (tbody) tbody.replaceChildren();
    }

    for (const id of ["triageOutput", "sampleOutput", "triageSummaryCard", "sampleSummaryCard", "quickIntelSummary"]) {
      el(id)?.replaceChildren();
    }
    for (const id of ["triageOutputPanel", "sampleOutputPanel", "triageSummaryCard", "sampleSummaryCard", "quickIntelSummary"]) {
      setVisible(id, false);
    }

    const frame = el("cyberbroFrame");
    if (frame) {
      frame.removeAttribute("src");
      frame.classList.add("hidden");
    }
    setVisible("cyberbroEmptyState", true);
    setVisible("demoBanner", false);

    // The next person at this computer can be somebody else
    for (const form of document.querySelectorAll("#socWorkspace form")) form.reset();
    for (const inputId of ["caseFilter", "caseSort", "caseFrom", "caseTo", "auditFilter", "auditFrom", "auditTo", "quickIntelInput", "rbacFilter"]) {
      const input = el(inputId);
      if (input) input.value = "";
    }

    for (const selectId of ["caseVerdictFilter", "caseAssigneeFilter", "chamberStatusFilter", "auditOutcomeFilter"]) {
      const sel = el(selectId);
      if (sel) sel.value = "all";
    }
    knownPeople = new Set();
    el("knownPeople")?.replaceChildren();
    const statusFilter = el("caseStatusFilter");
    if (statusFilter) statusFilter.value = "active";

    const launchNeko = el("launchNeko");
    if (launchNeko) launchNeko.checked = false;

    setText("rbacMetaSummary", "");
    setText("chainPill", "Audit ledger: checking");
    setText("chamberPill", "Chambers: 0");
    for (const pill of ["chainPill", "chamberPill"]) el(pill)?.classList.remove("status-ok", "status-warn", "status-danger");
    setText("navChambersCount", "–");
    setText("navCasesCount", "0");
    setText("auditPageInfo", "");
    setVisible("loadMoreAuditBtn", false);
    setText("auditHealthNote", "Immutable SHA-256 hash-chained operational audit ledger. Click any row to inspect chain linkage and metadata.");
    updateAccountPopover();
    updateQuarantineControls();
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
    setVisible("systemCard", false);
    setVisible("navItemSystem", false);
    setVisible("navItemRbac", false);
    setVisible("adminQuarantineBar", false);
    setVisible("devAuthSection", Boolean(devBootstrapEnabled));
    setVisible("providerSignOut", false);
    el("samlLoginBtn")?.setAttribute(
      "href",
      linkedCaseId ? `/saml/login?relayState=${encodeURIComponent(`/cases/${linkedCaseId}`)}` : "/saml/login"
    );

    const authPill = el("authPill");
    if (authPill) {
      authPill.textContent = "Sign in required";
      authPill.className = "topbar-account status-warn";
    }
    const focusTarget = (devBootstrapEnabled && el("devEmail")) || el("samlLoginBtn");
    focusTarget?.focus();
  }

  function applyRolePermissions() {
    const canCreateCases = hasPerm("cases:create");
    const canEnrich = hasPerm("enrich:cyberbro");
    const canLaunchChambers = hasPerm("chambers:launch");
    const canQuarantineChambers = hasPerm("chambers:quarantine");
    const canAnalyzeArtifacts = hasPerm("artifacts:analyze");
    const canExportAudit = hasPerm("audit:export");
    const canReadRbac = hasPerm("admin:rbac_read");
    setVisible("endByPerson", hasPerm("admin:sessions"));
    const showForms = canCreateCases || canAnalyzeArtifacts;

    setVisible("cyberbroCard", canEnrich);
    setVisible("navItemCyberbro", canEnrich);
    setVisible("quickLaunchIntelBtn", canEnrich && cyberbroEnabled);
    setVisible("quickLaunchUrlBtn", canCreateCases);
    setVisible("quickLaunchFileBtn", canAnalyzeArtifacts);
    setVisible("startDemoBtn", canCreateCases || canEnrich);

    setVisible("triageCard", canCreateCases);
    setVisible("launchNekoWrap", canLaunchChambers);
    setVisible("toggleLaunchChamberBtn", canLaunchChambers);
    setVisible("kasmLauncherShelf", canLaunchChambers);
    setVisible("chamberRoleHint", !canLaunchChambers);
    setVisible("adminQuarantineBar", canQuarantineChambers);
    setNekoFirewallWarning(currentPrincipal?.nekoFirewallWarning || "");
    if (!canLaunchChambers) {
      const launchNeko = el("launchNeko");
      if (launchNeko) launchNeko.checked = false;
      showChamberForm(false);
    }

    setVisible("sampleCard", canAnalyzeArtifacts);
    setVisible("analystFormsGrid", showForms);
    setVisible("navItemTriage", showForms);
    setVisible("exportCefBtn", canExportAudit);
    setVisible("exportAuditCsvLink", canExportAudit);
    setVisible("rbacCard", canReadRbac);
    setVisible("systemCard", hasPerm("admin:system"));
    setVisible("navItemSystem", hasPerm("admin:system"));
    setVisible("navItemRbac", canReadRbac);

    updateAccountPopover();
    updateQuarantineControls();
  }

  function updateDemoUi(stage) {
    demoStage = stage;
    const nextBtn = el("demoNextBtn");
    const steps = cyberbroEnabled ? 3 : 2;

    if (stage === 1) {
      setText("demoStepTitle", `Step 1 of ${steps}: check a sample`);
      setText("demoStepDesc", "Creates a case from a harmless link, an address and a CVE number.");
      if (nextBtn) nextBtn.textContent = "Create Sample Case";
    } else if (stage === 2) {
      setText("demoStepTitle", "Step 2 of 3: look at the threat intelligence");
      setText("demoStepDesc", "Opens what other engines know about these indicators.");
      if (nextBtn) nextBtn.textContent = "Open Threat Intelligence";
    } else {
      setText("demoStepTitle", `Step ${steps} of ${steps}: find the record`);
      setText("demoStepDesc", "The ledger has an entry for everything that you just did.");
      if (nextBtn) nextBtn.textContent = "Open Audit Ledger";
    }
  }

  /** What cannot work is not offered. */
  function showWhetherIntelIsOn(isOn) {
    cyberbroEnabled = isOn;
    setVisible("intelOff", !isOn);
    for (const id of ["quickIntelForm", "intelExamples", "livePreviewShell"]) setVisible(id, isOn);
    setVisible("quickLaunchIntelBtn", isOn && hasPerm("enrich:cyberbro"));
    for (const id of ["runCyberbro", "sampleCyberbro"]) {
      const box = el(id);
      box.closest("label").classList.toggle("hidden", !isOn);
      if (box.disabled === isOn) box.checked = isOn;
      box.defaultChecked = isOn;
      box.disabled = !isOn;
    }
  }

  async function loadHealth(authenticated) {
    if (!authenticated) return;
    try {
      const h = await apiFetch("/healthz");
      defenderEnabled = h.defenderEnabled === true;
      emailRemovalEnabled = h.emailRemovalEnabled === true;
      showWhetherIntelIsOn(h.cyberbroConfigured === true);
      setText("navChambersCount", Number.isInteger(h.activeChambers) ? String(h.activeChambers) : "–");
      setText("chamberPill", `Chambers: ${h.activeChambers ?? "–"}`);
      el("chamberPill")?.classList.remove("status-warn");
    } catch (err) {
      setText("navChambersCount", "–");
      setText("chamberPill", err.status === 429 ? "Too many requests, wait a moment" : "NineLives does not answer");
      el("chamberPill")?.classList.add("status-warn");
      return false;
    }
  }

  async function syncAllWorkspace(announce = false) {
    const loaders = [loadHealth(true)];
    if (hasPerm("cases:read")) loaders.push(loadCases());
    if (hasPerm("chambers:read")) loaders.push(loadChambers());
    if (hasPerm("audit:read")) loaders.push(loadAudit());
    if (currentWorkspace === "reports") loaders.push(loadReport());
    if (hasPerm("admin:rbac_read")) loaders.push(loadRbacMatrix());
    if (hasPerm("admin:system")) loaders.push(loadSystem());
    const isCurrent = !(await Promise.all(loaders)).includes(false);
    if (announce) showToast(isCurrent ? "Everything is up to date." : "Some parts could not be refreshed.", isCurrent ? "info" : "danger");
  }

  async function loadAuthStatus() {
    try {
      const status = await apiFetch("/api/v1/auth/status");
      lastDevBootstrapEnabled = Boolean(status && status.devBootstrapEnabled);
      if (status && status.authenticated && status.principal) {
        lastInteraction = -Infinity;
        armSessionCheck(status);
        currentPrincipal = { ...status.principal, idleMinutes: status.idleMinutes, nekoFirewallWarning: status.nekoFirewallWarning || null };
        currentPermissions = new Set(status.permissions || []);
        showToast(window.sessionStorage.getItem("ninelives:notice"), "warn");
        window.sessionStorage.removeItem("ninelives:notice");
        if (linkedCaseIdOwner && linkedCaseIdOwner !== status.principal.email.toLowerCase()) {
          linkedCaseId = null;
        }
        linkedCaseIdOwner = null;
        if (!linkedCaseId) {
          try {
            linkedCaseId = window.sessionStorage.getItem(`${draftPrefix()}returnCase`) || null;
          } catch { /* ignore */ }
        }
        try { window.sessionStorage.removeItem(`${draftPrefix()}returnCase`); } catch { /* ignore */ }

        const authPill = el("authPill");
        if (authPill) {
          authPill.textContent = status.principal.email;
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
        restoreNewCase();
        showWorkspace(linkedCaseId ? "overview" : readAddress().name);
        await syncAllWorkspace(false);
        if (linkedCaseId && hasPerm("cases:read")) await openCaseDrawer(linkedCaseId);
        linkedCaseId = null;
      } else {
        applyUnauthenticatedView(Boolean(status && status.devBootstrapEnabled));
      }
    } catch {
      applyUnauthenticatedView(false);
      setText("authError", "Unable to contact authentication service.");
    }
  }

  function setNekoFirewallWarning(warning) {
    const text = warning || "";
    if (currentPrincipal) currentPrincipal.nekoFirewallWarning = text || null;
    setText("nekoFirewallNotice", text);
    setVisible("nekoFirewallNotice", Boolean(text));
  }

  // =========================================================================
  // KASM-INSPIRED DETONATION CHAMBERS & LIVE TTL DISPLAY
  // =========================================================================
  async function quickLaunchBrowserProfile(profileName, triggerBtn = null) {
    if (!hasPerm("chambers:launch") || triggerBtn?.getAttribute("aria-disabled") === "true") return;
    // A disabled button loses the keyboard focus
    triggerBtn?.setAttribute("aria-disabled", "true");
    const prevText = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) triggerBtn.textContent = "Provisioning...";
    try {
      const created = await apiFetch("/api/v1/chambers/launch", {
        method: "POST",
        body: JSON.stringify({
          caseId: WITHOUT_CASE,
          targetUrl: null,
          browserProfile: profileName,
          ttlMinutes: 15
        })
      });
      setNekoFirewallWarning("");
      showToast(`Isolated ${profileName} chamber ${created.chamberId} is ready.`, "ok");
      await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
      scrollToSection("chambersCard");
    } catch (err) {
      if (err?.code === "SandboxNotIsolated") setNekoFirewallWarning(err.message);
      showToast(`Failed to launch ${profileName} chamber: ${err.message}`, "danger");
    } finally {
      if (triggerBtn) {
        triggerBtn.textContent = prevText;
        triggerBtn.removeAttribute("aria-disabled");
      }
    }
  }

  // Chambers are kept for the record. Active ones come first, so the limit only hides old ones.
  const CHAMBERS_SHOWN = 200;

  function chamberTotal() {
    return `${cachedChambers.length}${cachedChambers.length === CHAMBERS_SHOWN ? "+" : ""}`;
  }

  /** A button that calls the API for one chamber and reports how it went. */
  function chamberButton(ch, { action, label, busy, style, testId, body, done, failed, ask }) {
    const button = document.createElement("button");
    button.className = `btn ${style} btn-sm`;
    button.type = "button";
    button.dataset.testid = testId;
    button.textContent = label;
    button.setAttribute("aria-describedby", `chamber-${ch.chamberId}`);
    // A disabled button loses the keyboard focus, and the list that is drawn next could not give it back
    const run = async () => {
      if (button.getAttribute("aria-disabled") === "true") return;
      button.setAttribute("aria-disabled", "true");
      button.textContent = busy;
      try {
        const result = await apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/${action}`, {
          method: "POST",
          ...(body ? { body: JSON.stringify(body()) } : {})
        });
        // Somebody can already be typing a reason for another one
        if (chamberQuestion?.id === ch.chamberId) chamberQuestion = null;
        showToast(...done(result));
        await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
      } catch (err) {
        showToast(`${failed}: ${err.message}`, "danger");
      } finally {
        button.textContent = label;
        button.removeAttribute("aria-disabled");
      }
    };
    button.addEventListener("click", (evt) => {
      // A new chamber of a colleague moves the rows, and the next click would hit the one that is there now. The keyboard
      // stays on its button.
      const settled = 800;
      if (evt.detail > 0 && performance.now() - chambersMovedAt < settled) return showToast("The list has just moved. Check the row, then click again.", "warn");
      if (!ask) return run();
      chamberQuestion = { id: ch.chamberId, kind: action, reason: "" };
      renderChambersTable();
      el("chambersBody").querySelector("[data-confirm] input, [data-confirm] .btn-secondary")?.focus();
    });
    button.run = run;
    return button;
  }

  const isMine = (ch) => ch.createdBy.toLowerCase() === currentPrincipal.email.toLowerCase();

  function buildChamberActions(ch) {
    const buttons = [];
    if (ch.status === "Running" && hasPerm("chambers:access")) {
      buttons.push(chamberButton(ch, {
        action: "token", label: "Open Chamber", busy: "Opening…", style: "btn-secondary", testId: "open-chamber-btn",
        done: (token) => {
          window.open(token.accessUrl, "_blank", "noopener,noreferrer");
          return [`${ch.chamberId} opens in a new tab. Never enter real credentials or MFA codes inside it.`, "ok"];
        },
        failed: "The chamber was not opened"
      }));
    }
    if (ch.status === "Running" && hasPerm("chambers:launch")) {
      const button = chamberButton(ch, {
        action: "extend", label: "+15 Minutes", busy: "Adding…", style: "btn-secondary", testId: "extend-chamber-btn",
        body: () => ({ minutes: 15 }),
        done: (extended) => [`${ch.chamberId} runs until ${formatMinute(extended.expiresAtUtc)}.`, "ok"],
        failed: "It has no more time"
      });
      buttons.push(button);
    }
    if (ch.status === "Running" && hasPerm("chambers:quarantine")) {
      buttons.push(chamberButton(ch, {
        action: "quarantine", label: "Quarantine", busy: "Quarantining…", style: "btn-warn", testId: "quarantine-chamber-btn",
        body: () => ({
          reason: chamberQuestion?.reason.trim() || null,
          terminateUpstreamSession: false
        }),
        ask: true,
        done: (held) => [`${ch.chamberId} is quarantined. ${held.quarantineWarning || "Nobody can open it now."}`, held.quarantineWarning ? "danger" : "warn"],
        failed: "The chamber was not quarantined"
      }));
    }
    if (ch.status === "Quarantined" && hasPerm("chambers:quarantine")) {
      buttons.push(chamberButton(ch, {
        action: "release", label: "Release", busy: "Releasing…", style: "btn-secondary", testId: "release-chamber-btn",
        body: () => ({ reason: null }),
        done: () => [`${ch.chamberId} is released and runs again.`, "ok"],
        failed: "The chamber was not released"
      }));
    }
    if (["Provisioning", "Running", "Quarantined"].includes(ch.status) && hasPerm("chambers:burn")) {
      buttons.push(chamberButton(ch, {
        action: "burn", label: "Burn Life", busy: "Burning…", style: "btn-danger", testId: "burn-chamber-btn",
        body: () => ({ reason: null }),
        done: () => [`${ch.chamberId} is burned.`, "ok"],
        failed: "The chamber was not burned",
        ask: ch.status === "Quarantined" || !isMine(ch)
      }));
    }
    return buttons;
  }

  /** Burning cannot be undone, so nobody ends the work of somebody else with one click. */
  function createBurnQuestion(ch, burnButton) {
    const tr = document.createElement("tr");
    tr.dataset.confirm = ch.chamberId;
    const td = tr.insertCell();
    td.colSpan = 4;
    const facts = [
      isMine(ch) ? "Burn this chamber?" : `Burn this chamber? ${ch.createdBy} started it.`,
      ch.status === "Quarantined" && `${ch.quarantinedBy || "An administrator"} wants to keep it${ch.quarantineReason ? `: \u201C${ch.quarantineReason.replace(/\.$/, "")}\u201D` : ""}.`,
      "Everything in the browser will be lost."
    ];
    const actions = document.createElement("div");
    actions.className = "btn-group";
    const cancel = createButton("Cancel", "btn-secondary", () => {
      chamberQuestion = null;
      renderChambersTable();
      el("chambersBody").querySelector(`[data-chamber="${ch.chamberId}"] [data-testid="burn-chamber-btn"]`)?.focus();
    });
    const question = createParagraph(facts.filter(Boolean).join(" "), "");
    question.id = "burnQuestion";
    const confirm = createButton("Burn It", "btn-danger-solid", burnButton.run, "burn-confirm-btn");
    for (const button of [confirm, cancel]) button.setAttribute("aria-describedby", question.id);
    actions.append(confirm, cancel);
    td.append(question, actions);
    return tr;
  }

  /** Whoever works in a chamber is locked out at once, so whoever does that says why. */
  function createQuarantineForm(question, action, reason, { onInput, onConfirm, onCancel }) {
    const form = document.createElement("form");
    form.className = "quarantine-form";
    form.dataset.testid = "quarantine-form";
    const text = createParagraph(question, "");
    text.id = `quarantineQuestion${++fieldErrors}`;
    const input = Object.assign(document.createElement("input"), { type: "text", name: "reason", required: true, maxLength: 500, autocomplete: "off", value: reason });
    input.dataset.testid = "quarantine-reason-input";
    input.setAttribute("aria-describedby", text.id);
    input.addEventListener("input", () => onInput(input.value));
    const actions = document.createElement("div");
    actions.className = "btn-group";
    const confirm = createButton(action, "btn-warn", null, "quarantine-confirm-btn");
    actions.append(confirm, createButton("Cancel", "btn-secondary", onCancel));
    form.append(text, createField("Reason", input), actions);
    form.addEventListener("submit", (evt) => {
      evt.preventDefault();
      if (input.value.trim()) return onConfirm(confirm);
      showFieldError(input, "Fill in this field.");
      return input.focus();
    });
    return form;
  }

  function createQuarantineQuestion(ch, quarantineButton) {
    const tr = document.createElement("tr");
    tr.dataset.confirm = ch.chamberId;
    const td = tr.insertCell();
    td.colSpan = 4;
    td.appendChild(createQuarantineForm(
      `Quarantine this chamber? ${isMine(ch) ? "" : `${ch.createdBy} started it. `}Nobody can open it until an administrator releases it.`,
      "Quarantine", chamberQuestion.reason, {
        onInput: (value) => { chamberQuestion.reason = value; },
        onConfirm: quarantineButton.run,
        onCancel: () => {
          chamberQuestion = null;
          renderChambersTable();
          el("chambersBody").querySelector(`[data-chamber="${ch.chamberId}"] [data-testid="quarantine-chamber-btn"]`)?.focus();
        }
      }));
    return tr;
  }

  let isAskingForAll = false;

  /** Drawn again when the list changes, because the question names how many there are. What somebody has typed stays. */
  function renderQuarantineAll() {
    const wrap = el("quarantineAllWrap");
    const running = cachedChambers.filter((c) => c.status === "Running");
    isAskingForAll = isAskingForAll && running.length > 0;
    wrap.classList.toggle("hidden", !isAskingForAll);
    el("quarantineAllBtn").setAttribute("aria-expanded", String(isAskingForAll));
    if (!isAskingForAll) return wrap.replaceChildren();
    const others = running.filter((c) => !isMine(c)).length;
    const question = `Quarantine ${pluralise(running.length, "chamber")}? ${others ? `${others === running.length ? (others === 1 ? "It belongs to a colleague" : "They belong to colleagues") : others === 1 ? "One of them belongs to a colleague" : `${others} of them belong to colleagues`}. ` : ""}Nobody can open ${running.length === 1 ? "it" : "them"} until an administrator releases ${running.length === 1 ? "it" : "them"}.`;
    const old = wrap.querySelector("form");
    if (old?.dataset.question === question) return undefined;
    const hadFocus = old?.contains(document.activeElement);
    const form = createQuarantineForm(question, `Quarantine ${pluralise(running.length, "Chamber")}`, old?.reason.value || "", {
      onInput: () => {},
      onConfirm: (button) => quarantineAll(button, form.reason.value.trim(), running.map((ch) => ch.chamberId)),
      onCancel: () => {
        isAskingForAll = false;
        renderQuarantineAll();
        el("quarantineAllBtn").focus();
      }
    });
    form.dataset.question = question;
    wrap.replaceChildren(form);
    if (hadFocus) form.reason.focus();
    return undefined;
  }

  function appendEndConfirmation(parent, ch, expanded = false) {
    const check = ch.endConfirmation;
    const action = check.reference ? "Provider check recorded" : "Leftover session ended";
    parent.appendChild(createCellNote(`${action} by ${check.actor} on ${formatMinute(check.atUtc)}${check.reference ? " · " + check.reference : ""}`));
    if (ch.burnReason) {
      const original = document.createElement("details");
      original.open = expanded;
      original.append(Object.assign(document.createElement("summary"), { textContent: "Original launch report" }), createCellNote(ch.burnReason));
      parent.appendChild(original);
    }
  }

  function describeLife(ch) {
    const minutes = (from, to) => Math.max(1, Math.round((Date.parse(to) - Date.parse(from)) / 60_000));
    if (ch.status === "Burned" && ch.burnedAtUtc) return [formatMinute(ch.burnedAtUtc).replace(" UTC", ""), `after ${minutes(ch.createdAtUtc, ch.burnedAtUtc)} min`];
    return [formatMinute(ch.status === "Failed" ? ch.burnedAtUtc || ch.createdAtUtc : ch.expiresAtUtc).replace(" UTC", ""), ""];
  }

  function renderChambersTable() {
    const tbody = el("chambersBody");
    if (!tbody) return;

    const statusFilter = el("chamberStatusFilter")?.value || "all";
    const visible = statusFilter === "all"
      ? cachedChambers
      : cachedChambers.filter((ch) => ch.status === statusFilter);

    // The rows are drawn again on every refresh. Neither the keyboard nor the mouse may end up on another one.
    const focused = document.activeElement?.closest?.("#chambersBody") ? document.activeElement : null;
    const { chamber, confirm } = focused?.closest("tr")?.dataset || {};
    const focusedRow = chamber || confirm;
    const rowOf = (id) => tbody.querySelector(`[data-chamber="${id}"]`);
    const hovered = tbody.querySelector("[data-chamber]:hover")?.dataset.chamber;
    const hoveredAt = hovered && rowOf(hovered).getBoundingClientRect().top;
    const expandedReports = new Set([...tbody.querySelectorAll("details[open]")].map(report => report.closest("tr").dataset.chamber));

    tbody.replaceChildren();
    if (!visible.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = cachedChambers.length
        ? "No chamber has this status."
        : "No chamber has been started yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const ch of visible) {
      const tr = document.createElement("tr");
      tr.dataset.chamber = ch.chamberId;

      const idTd = document.createElement("td");
      const others = (ch.openedBy || []).map((o) => o.person).filter((person) => person.toLowerCase() !== ch.createdBy.toLowerCase());
      idTd.append(
        Object.assign(document.createElement("span"), { className: "mono", id: `chamber-${ch.chamberId}`, textContent: ch.chamberId }),
        createCellNote(browserName(ch.browserProfile)),
        createCellNote(`Started by ${ch.createdBy}`)
      );
      if (ch.openedBy) idTd.appendChild(createCellNote(!ch.openedBy.length ? "Nobody has opened it" : others.length ? `Opened by ${others.length < ch.openedBy.length ? "them and " : ""}${others.join(", ")}` : "Opened by them"));
      // Only the older backend has ports, and a firewall has to let them through
      if (ch.allocatedUdpStart > 0) idTd.appendChild(createCellNote(`UDP ${ch.allocatedUdpStart}–${ch.allocatedUdpEnd}`));

      const targetTd = document.createElement("td");
      targetTd.appendChild(Object.assign(document.createElement("span"), {
        className: ch.targetUrl || ch.sampleSha256 ? "chamber-target mono" : "muted",
        textContent: ch.targetUrl ? defang(ch.targetUrl) : ch.sampleSha256 || "Blank browser",
        title: ch.targetUrl ? defang(ch.targetUrl) : ""
      }));
      if (ch.caseId !== WITHOUT_CASE) {
        const link = createButton(ch.caseId, "btn-link chamber-case", () => openCaseDrawer(ch.caseId));
        targetTd.appendChild(link);
      }

      const statusTd = document.createElement("td");
      const [time, note] = describeLife(ch);
      statusTd.appendChild(renderStatusBadge(ch.status));
      if (ch.status === "Running") {
        const left = document.createElement("span");
        left.className = "ttl-sub";
        left.dataset.until = ch.expiresAtUtc;
        statusTd.append(left, createCellNote(`${formatMinute(ch.createdAtUtc).slice(11, 16)} to ${time.slice(11)} UTC`));
      } else {
        statusTd.appendChild(createCellNote(ch.status === "Quarantined" ? `Until ${time} UTC` : `${time} UTC${note && `, ${note}`}`));
      }
      if (ch.status === "Quarantined" && ch.quarantineReason) statusTd.appendChild(createCellNote(`\u201C${ch.quarantineReason.replace(/\.$/, "")}\u201D${ch.quarantinedBy ? `, ${ch.quarantinedBy}` : ""}`));
      if (ch.status === "Quarantined" && ch.quarantineWarning) {
        const warning = document.createElement("span");
        warning.className = "quarantine-note quarantine-warning";
        warning.textContent = ch.quarantineWarning;
        statusTd.appendChild(warning);
      }
      if (ch.endConfirmation) appendEndConfirmation(statusTd, ch, expandedReports.has(ch.chamberId));
      else if (["Burned", "Failed"].includes(ch.status)) statusTd.appendChild(createCellNote([ch.burnReason?.replace(/\.$/, ""), ch.status === "Burned" && ch.burnedBy && `by ${ch.burnedBy}`].filter(Boolean).join(ch.burnReason === "Ended by hand" ? " " : ", ")));

      const actionTd = document.createElement("td");
      const actions = buildChamberActions(ch);
      if (actions.length) {
        const group = document.createElement("div");
        group.className = "btn-group";
        group.append(...actions);
        actionTd.appendChild(group);
      } else {
        actionTd.className = "muted";
        actionTd.textContent = { Provisioning: "Starting…", Running: "Read-only", Terminating: "Ending the session…" }[ch.status] || "";
      }

      tr.append(idTd, targetTd, statusTd, actionTd);
      tbody.appendChild(tr);
      const asked = chamberQuestion?.id === ch.chamberId && actions.find((button) => button.dataset.testid === `${chamberQuestion.kind}-chamber-btn`);
      if (asked) tbody.appendChild(chamberQuestion.kind === "burn" ? createBurnQuestion(ch, asked) : createQuarantineQuestion(ch, asked));
    }
    refreshCountdowns();

    // A row can also move because one above it has grown, for example by the reason of a quarantine
    if (hovered && Math.abs((rowOf(hovered)?.getBoundingClientRect().top ?? Infinity) - hoveredAt) > 2) chambersMovedAt = performance.now();
    if (focused && !document.activeElement?.closest?.("#chambersBody")) {
      const row = (confirm && tbody.querySelector(`[data-confirm="${confirm}"]`)) || rowOf(focusedRow);
      const same = [...row?.querySelectorAll("button, input, summary") || []].find((button) => (focused.dataset.testid ? button.dataset.testid === focused.dataset.testid : button.textContent === focused.textContent));
      (same || row?.querySelector(".btn-group button, button") || el("workspaceTitle")).focus({ preventScroll: true });
    }
  }

  /** The time that is left goes on between two refreshes, and somebody who works in a chamber should not lose it unawares. */
  function refreshCountdowns() {
    const soon = 120_000;
    for (const node of document.querySelectorAll("[data-until]")) {
      node.textContent = formatRemainingTtl(node.dataset.until);
      node.classList.toggle("is-soon", Date.parse(node.dataset.until) - Date.now() < soon);
    }
    const me = currentPrincipal?.email.toLowerCase();
    const ending = !me ? null : cachedChambers.filter((ch) => {
      const left = Date.parse(ch.expiresAtUtc) - Date.now();
      return ch.status === "Running" && left > 0 && left < soon && (isMine(ch) || (ch.openedBy || []).some((o) => o.person.toLowerCase() === me));
    }).sort((a, b) => Date.parse(a.expiresAtUtc) - Date.parse(b.expiresAtUtc))[0];
    showEndingChamber(ending);
  }

  /** They work in another tab, so the warning is in the title of this one, and stays until the chamber ends or gets more time. */
  function showEndingChamber(ch) {
    const notice = el("endingNotice");
    if (!ch) {
      if (notice.classList.contains("hidden")) return;
      if (notice.contains(document.activeElement)) el("workspaceTitle").focus({ preventScroll: true });
      notice.classList.add("hidden");
      delete notice.dataset.chamber;
      setText("endingText", "");
      document.title = `${WORKSPACES[currentWorkspace].title} - NineLives`;
      return;
    }
    document.title = `${formatRemainingTtl(ch.expiresAtUtc).replace(" remaining", "")} left: ${ch.chamberId}`;
    // The text is read out once, and not every second
    const text = `${ch.targetUrl ? shorten(defang(ch.targetUrl)) : ch.chamberId} ends at ${formatMinute(ch.expiresAtUtc).slice(11)}, and everything in its browser is lost.`;
    if (notice.dataset.chamber !== ch.chamberId + ch.expiresAtUtc) {
      notice.dataset.chamber = ch.chamberId + ch.expiresAtUtc;
      setText("endingText", text);
      // Behind an open case, nothing is read out
      if (DIALOGS.some(([id]) => isOpen(id))) announce(text);
      const more = el("endingMoreBtn");
      setVisible("endingMoreBtn", hasPerm("chambers:launch"));
      more.onclick = () => buildChamberActions(ch).find((button) => button.dataset.testid === "extend-chamber-btn")?.run();
    }
    notice.classList.remove("hidden");
  }

  /** Whoever takes over the shift has to know what still runs, and whose it is. */
  function renderRunningChambers() {
    const shown = 5;
    const running = cachedChambers.filter((ch) => ["Provisioning", "Running", "Quarantined"].includes(ch.status)).sort((a, b) => isMine(b) - isMine(a));
    setVisible("runningCard", running.length > 0 && hasPerm("chambers:access"));
    setText("runningCount", `${running.length}${cachedChambers.length === CHAMBERS_SHOWN ? "+" : ""}`);
    fillOverviewList("runningList", running.slice(0, shown).map(({ chamberId, targetUrl, createdBy, status, expiresAtUtc }) => ({ chamberId, targetUrl, createdBy, status, expiresAtUtc })), createRunningRow, "");
    refreshCountdowns();
  }

  function createRunningRow(ch) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "event-row";
    const what = Object.assign(document.createElement("span"), { className: "running-target", textContent: ch.targetUrl ? defang(ch.targetUrl) : "Blank browser" });
    const left = document.createElement("span");
    if (ch.status === "Running") left.dataset.until = ch.expiresAtUtc;
    else left.textContent = ch.status === "Quarantined" ? "Quarantined" : "Starting…";
    const facts = createFacts(isMine(ch) ? "Yours" : ch.createdBy, left);
    facts.classList.add("cell-sub");
    button.append(what, facts);
    button.addEventListener("click", () => scrollToSection("chambersCard"));
    return button;
  }

  /** A list that could not be refreshed looks as current as any other, so this says what it is. */
  function noteListLoaded(list) {
    loadedAt[list] = new Date();
    setVisible(`${list}Notice`, false);
  }

  function noteListProblem(list, subject, err) {
    const age = loadedAt[list] ? ` What you see is from ${formatUtcTimestamp(loadedAt[list].toISOString())}.` : "";
    setText(`${list}Notice`, `${subject} could not be refreshed (${err.message}).${age}`);
    setVisible(`${list}Notice`, true);
  }

  function resetEndCheck() {
    el("confirmEnd").reset();
    delete el("confirmEnd").dataset.chamber;
    setText("confirmEndQuestion", "");
    setVisible("confirmEnd", false);
  }

  function startEndCheck(id) {
    resetEndCheck();
    el("confirmEnd").dataset.chamber = id;
    setText("confirmEndQuestion", `Have you verified that ${id} is absent at the provider? This records your check in the ledger. It does not stop a session. Enter only the incident ID.`);
    setVisible("confirmEnd", true);
    el("endReference").focus();
  }

  el("cancelEnd").addEventListener("click", resetEndCheck);
  el("confirmEnd").addEventListener("submit", async event => {
    event.preventDefault();
    const id = event.currentTarget.dataset.chamber;
    const person = currentPrincipal;
    if (!id || el("saveEnd").disabled) return;
    if (!el("pendingNotice").classList.contains("hidden")) {
      showToast("Refresh the workspace list before recording a check.", "warn");
      return;
    }
    el("saveEnd").disabled = true;
    try {
      await apiFetch("/api/v1/chambers/" + encodeURIComponent(id) + "/confirm-end", {
        method: "POST", body: JSON.stringify({ reference: el("endReference").value.trim() })
      });
      if (person !== currentPrincipal) return;
      if (el("confirmEnd").dataset.chamber === id) resetEndCheck();
      showToast("Provider check recorded for " + id + ".", "ok");
      await Promise.all([loadChambers(), loadAudit(), loadCases()]);
    } catch (err) {
      if (person === currentPrincipal) showToast(err.message, "danger");
    } finally {
      el("saveEnd").disabled = false;
    }
  });

  function pendingAge(item, measured) {
    const since = item.sinceUtc || item.createdAtUtc;
    const now = Date.parse(measured);
    const age = now - Date.parse(since) < 60000 ? "Under 1 min" : ageOf(since, now);
    return item.sinceUtc ? age : age + " since launch";
  }

  function pendingRow(item, measured) {
    const row = document.createElement("tr");
    row.dataset.chamberId = item.chamberId;
    const workspace = row.insertCell();
    workspace.append(item.chamberId, createCellNote(item.provider + " · " + (item.caseId === WITHOUT_CASE ? "No case" : item.caseId)));
    const owner = row.insertCell();
    owner.append(item.owner, createCellNote("Expiry " + formatMinute(item.expiresAtUtc)));
    const age = row.insertCell();
    const since = !item.sinceUtc ? "Start of problem unknown" : item.status === "Quarantined" ? "Since quarantine" :
      item.status === "Failed" ? "Since launch failure" : "Since end requested";
    age.append(pendingAge(item, measured), createCellNote(since));
    const next = row.insertCell();
    if (item.status === "Failed") {
      const label = item.provider === "Docker" ? "ninelives.chamber_id=" : "NINELIVES_CHAMBER_ID=";
      next.append("No provider ID. Check for", createCellNote(label + item.chamberId));
      if (hasPerm("chambers:quarantine")) next.append(createButton("Record check", "btn-secondary", () => startEndCheck(item.chamberId)));
      else next.append(createCellNote("Ask a PlatformAdmin to verify removal."));
    } else if (item.status === "Quarantined") {
      next.append("Verify containment", createCellNote("Check the provider warning. Preserve the hold."));
    } else {
      next.append("Verify termination", createCellNote(item.endFailures == null ? "Failure count unknown" :
        item.endFailures ? pluralise(item.endFailures, "failed attempt") + ". Automatic retry pending." : "Awaiting provider response"));
    }
    return row;
  }

  async function loadPendingChambers(request) {
    try {
      const { items, measuredAtUtc } = await apiFetch("/api/v1/chambers/unconfirmed");
      if (request !== chamberRequest) return true;
      const rows = items.map(item => pendingRow(item, measuredAtUtc));
      const form = el("confirmEnd");
      if (form.dataset.chamber && !items.some(item => item.status === "Failed" && item.chamberId === form.dataset.chamber)) resetEndCheck();
      setText("pendingCount", items.length);
      setText("pendingTotal", items.length);
      setText("pendingOldest", items.length ? "Oldest listed · " + pendingAge(items[0], measuredAtUtc) : "No outstanding provider checks.");
      setText("pendingMeasured", "Checked " + formatUtcTimestamp(measuredAtUtc));
      const body = el("pendingBody");
      const focused = body.contains(document.activeElement) && document.activeElement.closest("tr")?.dataset.chamberId;
      body.replaceChildren(...rows);
      if (focused) rows.find(row => row.dataset.chamberId === focused)?.querySelector("button")?.focus({ preventScroll: true });
      el("pendingCard").classList.toggle("has-warning", items.length > 0);
      setVisible("pendingCard", true);
      setVisible("pendingPanel", items.length > 0);
      setVisible("pendingNotice", false);
      return true;
    } catch (err) {
      if (currentPrincipal && request === chamberRequest) {
        const message = "Unconfirmed workspaces could not be refreshed. Check the provider and refresh again.";
        setText("pendingCount", "–");
        setText("pendingTotal", "–");
        setText("pendingOldest", message);
        setText("pendingNotice", message);
        el("pendingCard").classList.add("has-warning");
        for (const id of ["pendingCard", "pendingPanel", "pendingNotice"]) setVisible(id, true);
      }
      return false;
    }
  }

  /** Returns whether the list is current, as the other loaders do. */
  async function loadChambers() {
    const request = ++chamberRequest;
    const results = await Promise.all([loadRecentChambers(request), loadPendingChambers(request)]);
    return results.every(Boolean);
  }

  async function loadRecentChambers(request) {
    try {
      const chambers = await apiFetch(`/api/v1/chambers?limit=${CHAMBERS_SHOWN}`);
      // A slower, older answer would bring a chamber back that was burned in the meantime
      if (request !== chamberRequest) return true;
      cachedChambers = chambers;
      noteListLoaded("chambers");
      renderChambersTable();
      renderRunningChambers();
      updateQuarantineControls();
      return true;
    } catch (err) {
      if (currentPrincipal && request === chamberRequest) noteListProblem("chambers", "The chambers", err);
      return false;
    }
  }

  // =========================================================================
  // INVESTIGATION CASES (FACET CHIPS + SENTINEL RISK METERS)
  // =========================================================================
  function updateCaseFacetCounts() {
    const counts = caseQueue.verdictCounts;
    const all = Object.values(counts).reduce((sum, n) => sum + n, 0);
    setText("facetAllCount", String(all));
    for (const verdict of ["Malicious", "Suspicious", "Benign", "Unknown"]) {
      setText(`facet${verdict}Count`, String(counts[verdict] || 0));
    }
  }

  function syncVerdictFacetUi(value) {
    document.querySelectorAll(".facet-chip[data-verdict-facet]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.getAttribute("data-verdict-facet") === value));
      if (btn.getAttribute("data-verdict-facet") === value) {
        btn.classList.add("is-active");
      } else {
        btn.classList.remove("is-active");
      }
    });
  }

  function createCellNote(text) {
    const note = document.createElement("span");
    note.className = "cell-sub cell-note";
    note.textContent = text;
    return note;
  }

  const expandedCampaigns = new Set();

  /** Returns every individual case represented by a queue row (all members for a grouped campaign row, or just the case itself). */
  function casesForRow(c) {
    if (c.groupedCases?.length) {
      return c.groupedCases.map((m) => ({
        caseId: m.caseId,
        campaignGroupRep: c.caseId,
        title: c.title,
        source: c.source,
        verdict: c.verdict,
        status: c.status,
        assignedTo: m.assignedTo,
        activityCount: m.activityCount,
        reportedBy: m.reportedBy,
        isReporterConfirmed: m.isReporterConfirmed,
        reporterMessage: null,
        reporterAnsweredAtUtc: m.reporterAnsweredAtUtc
      }));
    }
    return [c];
  }

  /** One of the boxes in front of the cases. A closed case has nobody who works on it. */
  function createCaseSelector(c, hint) {
    const td = document.createElement("td");
    td.className = "col-select";
    // Whoever misses the box by a millimetre does not want to open the case
    td.addEventListener("click", (evt) => evt.stopPropagation());
    if (c.status === "Closed") return td;
    const members = casesForRow(c);
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = members.every((m) => selectedCases.has(m.caseId));
    box.indeterminate = !box.checked && members.some((m) => selectedCases.has(m.caseId));
    box.dataset.selects = c.caseId;
    box.setAttribute(
      "aria-label",
      c.campaignCount > 1
        ? members.length < c.campaignCount
          ? `Select ${members.length} of ${c.campaignCount} identical reports of ${titleOf(c.title, c.source)}`
          : `Select all ${c.campaignCount} identical reports of ${titleOf(c.title, c.source)}`
        : `Select ${titleOf(c.title, c.source)}`
    );
    box.addEventListener("change", () => {
      for (const member of members) {
        if (box.checked) selectedCases.set(member.caseId, member);
        else selectedCases.delete(member.caseId);
      }
      refreshSelection();
    });
    // Otherwise the way to the bar leads through every row that comes after
    box.addEventListener("keydown", (evt) => {
      if (evt.key !== "Enter" || !selectedCases.size) return;
      evt.preventDefault();
      el(el("closeSelectionForm").classList.contains("hidden") ? "selectionAssignee" : "closeSelectionOutcome").focus();
    });
    // The same email is in the queue several times when several people have reported it
    box.setAttribute("aria-describedby", `facts-${c.caseId}${hint ? " selectionHint" : ""}`);
    td.appendChild(box);
    return td;
  }

  /** What somebody does to a case themselves is no reason to leave it out of what they have selected. */
  function keepSelectionCurrent(updated) {
    const chosen = selectedCases.get(updated.caseId);
    if (!chosen) return;
    if (updated.status === "Closed") selectedCases.delete(updated.caseId);
    else selectedCases.set(updated.caseId, asSelected(chosen, updated));
    refreshSelection();
  }

  const asSelected = (chosen, now) => ({ ...chosen, assignedTo: now.assignedTo, activityCount: now.activityCount ?? (now.activity || []).length, reporterAnsweredAtUtc: now.reporterAnsweredAtUtc ?? now.reporterAnswer?.atUtc });

  /** Reports in large (>200) grouped rows that exceed the currently selected membership and remain in the queue for a second pass. */
  function unselectedInLargeGroups(excludeColleagues = false) {
    return cachedCases
      .filter((c) => c.status !== "Closed" && c.groupedCases?.length > 0 && c.campaignCount > c.groupedCases.length)
      .filter((c) => !excludeColleagues || !isColleagues(c))
      .filter((c) => c.groupedCases.every((m) => selectedCases.has(m.caseId)))
      .reduce((sum, c) => {
        const selectedForGroup = new Set(c.groupedCases.map((m) => m.caseId));
        for (const item of selectedCases.values()) {
          if (item.campaignGroupRep && selectedForGroup.has(item.campaignGroupRep)) selectedForGroup.add(item.caseId);
        }
        return sum + Math.max(0, c.campaignCount - selectedForGroup.size);
      }, 0);
  }

  let unknownSelectionKey = "";
  const selectionAssignKey = (assignee) => `${assignee}\0${[...selectedCases.keys()].sort().join(",")}`;

  /** New reports can push a selected case off the page. It stays selected, because nobody else decides what somebody has chosen. */
  function refreshSelection() {
    const shown = cachedCases.filter((c) => c.status !== "Closed").flatMap(casesForRow);
    const hidden = [...selectedCases.keys()].filter((caseId) => !shown.some((c) => c.caseId === caseId)).length;
    const moreInLargeGroups = unselectedInLargeGroups();
    const all = el("selectAllCases");
    all.checked = shown.length > 0 && shown.every((c) => selectedCases.has(c.caseId));
    all.indeterminate = selectedCases.size > 0 && !all.checked;
    all.disabled = !shown.length;
    setText(
      "selectionCount",
      selectedCases.size
        ? `${pluralise(selectedCases.size, "case")} selected${hidden ? `, ${hidden} of them not in this list` : ""}${moreInLargeGroups ? ` (${pluralise(moreInLargeGroups, "more report")} in large groups stay in the queue for a second pass)` : ""}`
        : ""
    );
    // The next selection is about other cases, so a finding for these must not stay in the form
    if (!selectedCases.size) endClosing();
    const isClosing = selectedCases.size > 0 && !el("closeSelectionForm").classList.contains("hidden");
    setVisible("closeSelectionForm", isClosing);
    setVisible("selectionBar", selectedCases.size > 0 && !isClosing);
    if (isClosing) describeClosing();
    if (selectedCases.size) loadKnownPeople();
    // Preserve an active unknown-assignee confirmation across background queue refreshes only while both the
    // assignee input and the exact set of selected case IDs remain unchanged.
    const keepUnknown =
      selectedCases.size > 0 &&
      !isClosing &&
      unknownSelectionKey &&
      selectionAssignKey(el("selectionAssignee").value.trim()) === unknownSelectionKey;
    if (!keepUnknown) {
      unknownSelectionKey = "";
      el("selectionUnknown").classList.add("hidden");
      setText("assignSelectedBtn", "Assign");
    }
  }

  function syncSelectionCheckboxes() {
    for (const box of document.querySelectorAll("#casesBody [data-selects]")) {
      const row = cachedCases.find((c) => c.caseId === box.dataset.selects);
      const members = row ? casesForRow(row) : [];
      box.checked = members.length > 0 && members.every((m) => selectedCases.has(m.caseId));
      box.indeterminate = !box.checked && members.some((m) => selectedCases.has(m.caseId));
    }
  }

  function selectCases(cases) {
    if (!cases.length) selectedCases.clear();
    for (const c of cases.flatMap(casesForRow)) if (c.status !== "Closed") selectedCases.set(c.caseId, c);
    syncSelectionCheckboxes();
    refreshSelection();
  }

  async function assignSelected() {
    const button = el("assignSelectedBtn");
    const assignedTo = el("selectionAssignee").value.trim();
    const comment = el("selectionNote")?.value.trim() || "";
    if (!assignedTo || button.disabled) return;
    button.disabled = true;
    const assigned = [];
    const left = [];
    try {
      if (el("selectionUnknown").classList.contains("hidden") && !(await isKnownPerson(assignedTo))) {
        unknownSelectionKey = selectionAssignKey(assignedTo);
        setText("selectionUnknown", unknownPersonText(assignedTo));
        setVisible("selectionUnknown", true);
        setText("assignSelectedBtn", "Assign Anyway");
        return;
      }
      unknownSelectionKey = "";
      const allCases = [...selectedCases.values()].map((c) => ({ caseId: c.caseId, assignedTo: c.assignedTo || "" }));
      const batchSize = 200;
      for (let i = 0; i < allCases.length; i += batchSize) {
        if (!currentPrincipal) return;
        const body = { assignedTo, cases: allCases.slice(i, i + batchSize), ...(comment ? { comment } : {}) };
        const res = await apiFetch("/api/v1/cases/assign", { method: "POST", body: JSON.stringify(body) });
        const batchAssigned = res.assigned || [];
        const batchLeft = res.left || [];
        assigned.push(...batchAssigned);
        left.push(...batchLeft);
        for (const caseId of [...batchAssigned, ...batchLeft]) selectedCases.delete(caseId);
      }
      showToast(
        `${pluralise(assigned.length, "case")} assigned to ${assignedTo}${comment ? " with handover note" : ""}.${left.length ? ` ${left.length} stayed as ${left.length === 1 ? "it was" : "they were"}, because a colleague was faster.` : ""}`,
        left.length ? "warn" : "ok"
      );
      el("selectionAssignee").value = "";
      if (el("selectionNote")) el("selectionNote").value = "";
      selectCases([]);
      el("workspaceTitle").focus({ preventScroll: true });
      await loadCases();
    } catch (err) {
      if (currentPrincipal) {
        if (assigned.length || left.length) {
          const reloaded = await loadCases();
          if (!currentPrincipal) return;
          if (reloaded) {
            const refreshedCases = cachedCases.flatMap(casesForRow);
            for (const caseId of [...selectedCases.keys()]) {
              const now = refreshedCases.find((c) => c.caseId === caseId);
              if (!now) continue;
              // Drop cases already closed or already assigned to the target (avoiding duplicate handover notes),
              // while keeping original assignedTo on unattempted cases so server concurrency still protects colleagues.
              if (now.status === "Closed" || (now.assignedTo || "").toLowerCase() === assignedTo.toLowerCase()) {
                selectedCases.delete(caseId);
              }
            }
          }
          syncSelectionCheckboxes();
          refreshSelection();
          showToast(
            `${pluralise(assigned.length, "case")} assigned to ${assignedTo} before a later batch failed: ${err.message}.${left.length ? ` ${left.length} stayed as ${left.length === 1 ? "it was" : "they were"}, because a colleague was faster.` : ""} ${pluralise(selectedCases.size, "case")} remain selected to retry.`,
            "danger"
          );
        } else {
          showToast(`The cases were not assigned: ${err.message}`, "danger");
        }
      }
    } finally {
      button.disabled = false;
    }
  }

  const isColleagues = (c) => Boolean(c.assignedTo) && c.assignedTo.toLowerCase() !== currentPrincipal.email.toLowerCase();

  /** Each title once, because a wave of the same email has many cases with it. */
  function nameCases(cases) {
    const titles = [...new Set(cases.map((c) => titleOf(c.title, c.source)))];
    const named = titles.slice(0, 3).map((title) => {
      const count = cases.filter((c) => titleOf(c.title, c.source) === title).length;
      return count > 1 ? `${title} (${count} cases)` : title;
    });
    return `${named.join(", ")}${titles.length > 3 ? ` and ${titles.length - 3} more` : ""}`;
  }

  /** What somebody could overlook who closes many cases at once. */
  function describeClosing() {
    const mine = [...selectedCases.values()].filter((c) => !isColleagues(c));
    const colleagues = selectedCases.size - mine.length;
    const isHarmless = ["FalsePositive", "BenignPositive"].includes(el("closeSelectionOutcome").value);
    const bad = mine.filter((c) => ["Malicious", "Suspicious"].includes(c.verdict));
    const waiting = mine.filter((c) => c.reporterMessage && !c.reporterAnsweredAtUtc);
    const words = waiting.slice(0, 5).map((c) => `${nameOf(c.reportedBy || "Somebody")}${unverified(c)}: \u201C${defangText(c.reporterMessage)}\u201D`);
    const shownCases = cachedCases.flatMap(casesForRow);
    const elsewhere = mine.filter((c) => !shownCases.some((shown) => shown.caseId === c.caseId));
    const moreInLargeGroups = unselectedInLargeGroups(true);
    const notes = [
      moreInLargeGroups && `Large groups select up to 200 reports at once; ${pluralise(moreInLargeGroups, "more report")} will stay open in the queue for a second pass.`,
      elsewhere.length && `${elsewhere.length === 1 ? "One of them is" : `${elsewhere.length} of them are`} not in this list: ${nameCases(elsewhere)}`,
      colleagues && `${pluralise(colleagues, "case")} ${colleagues === 1 ? "belongs" : "belong"} to colleagues and ${colleagues === 1 ? "stays" : "stay"} open.`,
      isHarmless && bad.length && `NineLives calls ${bad.length === 1 ? "one of them" : `${bad.length} of them`} malicious or suspicious: ${nameCases(bad)}`,
      el("closeSelectionOutcome").value === "TruePositive" && "Only indicators that a check found malicious are published. To name others, close a case by itself.",
      waiting.length && `${waiting.length === 1 ? "One reporter has" : `${waiting.length} reporters have`} written something and ${waiting.length === 1 ? "waits" : "wait"} for an answer. ${words.join(" ")}${waiting.length > words.length ? ` And ${waiting.length - words.length} more.` : ""}`
    ].filter(Boolean);
    // Said again only when it says something else
    const list = el("closeSelectionNotes").firstElementChild;
    if (notes.join("\n") !== [...list.children].map((item) => item.textContent).join("\n")) list.replaceChildren(...notes.map((note) => Object.assign(document.createElement("li"), { textContent: note })));
    setVisible("closeSelectionNotes", notes.length > 0);
    setText("closeSelectionHeading", `Close ${pluralise(mine.length, "case")} with one finding`);
    setText("closeSelectionConfirmBtn", `Close ${mine.length} ${mine.length === 1 ? "Case" : "Cases"}`);
    el("closeSelectionConfirmBtn").disabled = !mine.length;
    rememberClosing();
  }

  // The finding belongs to these cases, so both are kept together, also when the session ends
  const closingKey = () => `${draftPrefix()}queue:closing`;

  function rememberClosing() {
    const finding = el("closeSelectionFinding").value;
    storeDraft(closingKey(), finding && JSON.stringify({ outcome: el("closeSelectionOutcome").value, finding, cases: [...selectedCases.values()] }));
  }

  function restoreClosing() {
    if (selectedCases.size || !hasPerm("cases:update")) return;
    let kept = null;
    try { kept = JSON.parse(window.sessionStorage.getItem(closingKey())); } catch { /* Then there is nothing to restore */ }
    if (!kept?.cases?.length) return;
    for (const c of kept.cases) selectedCases.set(c.caseId, c);
    el("closeSelectionOutcome").value = kept.outcome;
    el("closeSelectionFinding").value = kept.finding;
    setVisible("closeSelectionForm", true);
  }

  function endClosing() {
    el("closeSelectionForm").reset();
    setVisible("closeSelectionForm", false);
    if (currentPrincipal) window.sessionStorage.removeItem(closingKey());
  }

  function showCloseSelection(isShown) {
    if (isShown) setVisible("closeSelectionForm", true);
    else endClosing();
    refreshSelection();
    el(isShown ? "closeSelectionOutcome" : "closeSelectionBtn").focus();
  }

  /** What became of cases that were to be closed together. */
  function describeClosed({ closed, left, alreadyClosed }, cases, alsoClosed = 0) {
    const count = closed.length + alsoClosed;
    const open = cases.filter((c) => left.includes(c.caseId));
    return {
      message: [
        `${pluralise(count, "case")} closed.`,
        alreadyClosed.length && `${alreadyClosed.length} ${alreadyClosed.length === 1 ? "was" : "were"} closed already.`,
        left.length && `${left.length} ${left.length === 1 ? "is" : "are"} still open, because somebody has changed ${left.length === 1 ? "it" : "them"}${open.some((c) => c.title) ? `: ${nameCases(open)}` : ""}.`
      ].filter(Boolean).join(" "),
      tone: left.length ? "warn" : "ok"
    };
  }

  function showCampaignReplyPrompt(closedReported) {
    const prompt = el("campaignReplyPrompt");
    if (!prompt) return;
    if (closedReported.length) {
      const text = document.createElement("span");
      text.textContent = `Closed ${pluralise(closedReported.length, "reported email")}. Check all closed reports that still need an answer.`;
      const actions = document.createElement("div");
      actions.className = "btn-group";
      actions.append(
        createButton("Reply to Reporters", "btn-secondary", async () => {
          prompt.classList.add("hidden");
          await openQueue({ status: "FollowUp/reply" });
          el("caseStatusFilter").focus();
        }, "reply-closed-reporters-btn"),
        createButton("Dismiss", "btn-ghost", () => {
          prompt.classList.add("hidden");
          el("workspaceTitle")?.focus({ preventScroll: true });
        })
      );
      prompt.replaceChildren(text, actions);
      prompt.classList.remove("hidden");
    } else {
      prompt.replaceChildren();
      prompt.classList.add("hidden");
    }
  }

  async function closeSelected() {
    const button = el("closeSelectionConfirmBtn");
    const chosen = [...selectedCases.values()].filter((c) => !isColleagues(c));
    if (!chosen.length || button.disabled) return;
    button.disabled = true;
    const classification = el("closeSelectionOutcome").value;
    const finding = el("closeSelectionFinding").value.trim();
    // How many are closed in the end is not known yet, and this stays in the ledger
    const ending = chosen.length > 1 ? "\n\nThis finding was written for several cases of the queue at once." : "";
    const result = { closed: [], left: [], alreadyClosed: [] };
    try {
      const batchSize = 200;
      for (let i = 0; i < chosen.length; i += batchSize) {
        if (!currentPrincipal) return;
        const batch = chosen.slice(i, i + batchSize);
        const res = await apiFetch("/api/v1/cases/close", {
          method: "POST",
          body: JSON.stringify({
            classification,
            comment: finding + ending,
            cases: batch.map(({ caseId, activityCount }) => ({ caseId, activityCount }))
          })
        });
        const batchClosed = res.closed || [];
        const batchLeft = res.left || [];
        const batchAlreadyClosed = res.alreadyClosed || [];
        result.closed.push(...batchClosed);
        result.left.push(...batchLeft);
        result.alreadyClosed.push(...batchAlreadyClosed);
        for (const caseId of [...batchClosed, ...batchAlreadyClosed]) selectedCases.delete(caseId);
      }
      const { message, tone } = describeClosed(result, chosen);
      showToast(message, tone);
      showCampaignReplyPrompt(chosen.filter((c) => result.closed.includes(c.caseId) && c.reportedBy));
      await loadCases();
      const refreshedCases = cachedCases.flatMap(casesForRow);
      // What is still open keeps its finding. Whoever closes it now has read that somebody has changed it.
      for (const caseId of result.left) {
        const now = refreshedCases.find((c) => c.caseId === caseId);
        if (now) selectedCases.set(caseId, asSelected(selectedCases.get(caseId), now));
        else selectedCases.delete(caseId);
      }
      if (!result.left.length) selectedCases.clear();
      refreshSelection();
      if (!selectedCases.size) el("workspaceTitle").focus({ preventScroll: true });
    } catch (err) {
      // Without an answer of NineLives itself, nobody knows how far it has come
      const isUnclear = !err.status || err.status >= 500;
      const hasEarlierBatch = result.closed.length > 0 || result.alreadyClosed.length > 0 || result.left.length > 0;
      if (currentPrincipal) {
        if (hasEarlierBatch) {
          // Drop cases already refused as modified in earlier batches so retry never bypasses colleague changes.
          for (const caseId of result.left) selectedCases.delete(caseId);
          showCampaignReplyPrompt(chosen.filter((c) => result.closed.includes(c.caseId) && c.reportedBy));
          const reloaded = await loadCases();
          if (!currentPrincipal) return;
          if (reloaded) {
            const refreshedCases = cachedCases.flatMap(casesForRow);
            for (const caseId of [...selectedCases.keys()]) {
              const now = refreshedCases.find((c) => c.caseId === caseId);
              if (now && now.status === "Closed") selectedCases.delete(caseId);
            }
          }
          syncSelectionCheckboxes();
          refreshSelection();
          const unresolved = [...selectedCases.values()].filter((c) => !isColleagues(c)).length;
          showToast(
            `${pluralise(result.closed.length, "case")} closed${result.alreadyClosed.length ? ` (${result.alreadyClosed.length} already closed)` : ""}${result.left.length ? `, ${result.left.length} stayed open because somebody changed ${result.left.length === 1 ? "it" : "them"}` : ""} before a later batch failed: ${isUnclear ? "the answer got lost for the rest" : err.message}. ${pluralise(unresolved, "case")} remain selected to retry.`,
            "danger"
          );
        } else {
          showToast(isUnclear ? "The answer got lost, so some of the cases can be closed already. Try again for the rest." : `The cases were not closed: ${err.message}`, "danger");
          if (isUnclear) loadCases();
        }
      }
    } finally {
      button.disabled = !currentPrincipal || ![...selectedCases.values()].some((c) => !isColleagues(c));
    }
  }

  function renderCasesTable() {
    const tbody = el("casesBody");
    if (!tbody) return;

    syncVerdictFacetUi(el("caseVerdictFilter")?.value || "all");
    const isClosed = el("caseStatusFilter").value.startsWith("Closed") || isReplyQueue();
    const showClosedTime = isClosed && !repliesByArrival();
    const isUrgent = (el("caseSort").value || (queueIsActive() ? "urgent" : "recent")) === "urgent";
    const order = isUrgent ? "unassigned and highest risk first" : el("caseSort").value === "created" ? "oldest first" : el("caseStatusFilter").value === "changed" ? "those with a note first" : "latest change first";
    setText("caseTimeHeading", showClosedTime ? "Closed (UTC)" : "Created (UTC)");
    const totalRows = caseQueue.groupedTotal ?? caseQueue.total;
    const isGroupedMode = caseQueue.groupedTotal != null && caseQueue.groupedTotal < caseQueue.total;
    const more = totalRows > MAX_CASES_SHOWN && cachedCases.length >= MAX_CASES_SHOWN ? " Narrow the filters to see the rest." : "";
    setText("casesPageInfo", cachedCases.length
      ? isGroupedMode
        ? `Showing ${cachedCases.length} of ${pluralise(totalRows, "row")} (${pluralise(caseQueue.total, "case")}), ${order}.${more}`
        : `Showing ${cachedCases.length} of ${pluralise(caseQueue.total, "case")}, ${order}.${more}`
      : "");
    setVisible("loadMoreCasesBtn", cachedCases.length < Math.min(totalRows, MAX_CASES_SHOWN));
    const elsewhere = caseQueue.matchesElsewhere || 0;
    setText("showElsewhereBtn", `Show ${elsewhere} More Outside These Filters`);
    setVisible("showElsewhereBtn", elsewhere > 0);

    const canSelect = hasPerm("cases:update");
    const columns = canSelect ? 9 : 8;
    setVisible("selectAllHead", canSelect);
    refreshSelection();

    const rowOf = (caseId) => (caseId ? tbody.querySelector(`tr[data-case="${CSS.escape(caseId)}"]`) : null);
    const hovered = tbody.querySelector("tr:hover")?.dataset.case;
    const hoveredAt = rowOf(hovered)?.getBoundingClientRect().top;
    const focused = document.activeElement?.closest("#casesBody") ? document.activeElement : null;
    const focusedTr = focused?.closest("tr");
    const focusedCase = focusedTr?.dataset.case;
    const focusedMemberParent = focusedTr?.dataset.campaignMembers;
    const focusedMemberCase = focused?.dataset.memberCase;
    // After the new rows are there
    queueMicrotask(() => {
      if (hovered && Math.abs((rowOf(hovered)?.getBoundingClientRect().top ?? Infinity) - hoveredAt) > 2) casesMovedAt = performance.now();
      if (!focused || focused.isConnected) return;
      if (focusedMemberParent && focusedMemberCase) {
        const memberBtn = tbody.querySelector(`tr[data-campaign-members="${CSS.escape(focusedMemberParent)}"] button[data-member-case="${CSS.escape(focusedMemberCase)}"]`);
        (memberBtn || rowOf(focusedMemberParent)?.querySelector("[data-testid='expand-campaign-btn']") || el("workspaceTitle")).focus({ preventScroll: true });
        return;
      }
      const row = rowOf(focusedCase);
      const restoreSelector = focused.matches("[data-selects]")
        ? "[data-selects]"
        : focused.matches("[data-testid='expand-campaign-btn']")
          ? "[data-testid='expand-campaign-btn']"
          : "button";
      (row?.querySelector(restoreSelector) || el("workspaceTitle")).focus({ preventScroll: true });
    });

    tbody.replaceChildren();
    if (!cachedCases.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = columns;
      td.className = "muted";
      td.textContent = caseFiltersAreDefault()
        ? "No active cases. New incidents and triage results appear here."
        : "No cases match these filters.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    // Those without an owner come first, whatever their risk, so the order needs its reason next to it
    const isGrouped = isUrgent && new Set(cachedCases.map((c) => Boolean(c.assignedTo))).size > 1;
    let group = null;
    for (const c of cachedCases) {
      if (isGrouped && group !== Boolean(c.assignedTo)) {
        group = Boolean(c.assignedTo);
        const groupRow = tbody.insertRow();
        groupRow.className = "group-row";
        const th = document.createElement("th");
        th.colSpan = columns;
        th.scope = "rowgroup";
        th.textContent = group ? "Assigned" : "Unassigned";
        groupRow.appendChild(th);
      }
      const tr = document.createElement("tr");
      tr.className = "is-clickable";
      tr.dataset.case = c.caseId;
      // New reports move the rows, and the click would hit the one that is there now
      tr.addEventListener("click", (evt) => {
        const settled = 800;
        if (evt.detail === 0 || performance.now() - casesMovedAt > settled) return;
        evt.preventDefault();
        evt.stopPropagation();
        showToast("The list has just moved. Check the row, then click again.", "warn");
      }, true);
      tr.addEventListener("click", () => openCaseDrawer(c.caseId));

      if (canSelect) tr.appendChild(createCaseSelector(c, c === cachedCases.find((other) => other.status !== "Closed")));
      const titleTd = document.createElement("th");
      titleTd.scope = "row";
      const titleText = document.createElement("button");
      titleText.type = "button";
      titleText.className = "row-link title-clamp";
      titleText.dataset.testid = "inspect-case-btn";
      titleText.dataset.caseId = c.caseId;
      titleText.textContent = titleOf(c.title, c.source);
      titleText.title = titleOf(c.title, c.source);
      titleText.addEventListener("click", (evt) => {
        evt.stopPropagation();
        openCaseDrawer(c.caseId);
      });
      const isCampaignRow = c.campaignCount > 1 && c.groupedCases?.length > 1;
      const groupToggleOn = Boolean(el("caseGroupCampaigns")?.checked) && queueIsActive();
      const reporterNames = isCampaignRow
        ? [...new Set(c.groupedCases.map((m) => (m.reportedBy ? `${nameOf(m.reportedBy)}${unverified(m)}` : null)).filter(Boolean))]
        : [];
      const extraReporters = isCampaignRow
        ? Math.max(0, reporterNames.length - 3) + Math.max(0, (c.campaignCount ?? c.groupedCases.length) - c.groupedCases.length)
        : 0;
      const reporterSummary = isCampaignRow
        ? reporterNames.length
          ? `Reporters: ${reporterNames.slice(0, 3).join(", ")}${extraReporters > 0 ? ` +${extraReporters} more` : ""}`
          : `${c.campaignCount} identical reports`
        : c.reportedBy ? `Reported by ${nameOf(c.reportedBy)}${unverified(c)}` : originOf(c);
      const idText = createFacts(c.caseId, reporterSummary, !isCampaignRow && c.openReportCount && `${c.openReportCount} open reports`);
      idText.classList.add("cell-sub", "queue-id");
      idText.id = `facts-${c.caseId}`;
      titleText.setAttribute("aria-describedby", c.reporterMessage ? `${idText.id} said-${c.caseId}` : idText.id);
      titleTd.append(titleText, idText);
      if (isCampaignRow) {
        const meta = document.createElement("div");
        meta.className = "campaign-row-meta";
        const pill = document.createElement("span");
        pill.className = "campaign-pill";
        pill.dataset.testid = "campaign-count-badge";
        pill.textContent = `${c.campaignCount} identical reports`;
        const isExpanded = expandedCampaigns.has(c.caseId);
        const expandBtn = document.createElement("button");
        expandBtn.type = "button";
        expandBtn.className = "btn btn-link btn-sm";
        expandBtn.dataset.testid = "expand-campaign-btn";
        expandBtn.textContent = isExpanded ? "Hide reports" : `Show ${c.campaignCount} reports`;
        expandBtn.setAttribute("aria-expanded", String(isExpanded));
        expandBtn.setAttribute("aria-controls", `campaign-members-${c.caseId}`);
        expandBtn.setAttribute("aria-describedby", idText.id);
        expandBtn.addEventListener("click", (evt) => {
          evt.stopPropagation();
          if (expandedCampaigns.has(c.caseId)) expandedCampaigns.delete(c.caseId);
          else expandedCampaigns.add(c.caseId);
          renderCasesTable();
        });
        meta.append(pill, expandBtn);
        if (c.openReportCount > c.campaignCount) {
          const moreDiff = document.createElement("span");
          moreDiff.className = "cell-sub";
          moreDiff.textContent = `${pluralise(c.openReportCount - c.campaignCount, "other report")} with this subject shown separately`;
          meta.appendChild(moreDiff);
        }
        titleTd.appendChild(meta);
      } else if (groupToggleOn && c.openReportCount > 1 && c.title?.startsWith("Reported email: ")) {
        const badgeText = c.reporterMessage
          ? "Reporter wrote a message — kept separate"
          : c.status === "InProgress" || c.firstLookUtc
            ? "In progress — kept separate"
            : c.hasDifferingReport
              ? "Differs from other reports"
              : null;
        if (badgeText) {
          const meta = document.createElement("div");
          meta.className = "campaign-row-meta";
          const badge = document.createElement("span");
          badge.className = "differs-pill";
          badge.dataset.testid = "differs-badge";
          badge.textContent = badgeText;
          meta.appendChild(badge);
          titleTd.appendChild(meta);
        }
      }
      if (c.reporterMessage) titleTd.appendChild(createReporterMessage(c)).id = `said-${c.caseId}`;
      if (c.matchedIndicator || c.matchedFile) titleTd.appendChild(createCellNote(`Contains ${shorten(fromMatch(c.matchedIndicator ? defang(c.matchedIndicator) : c.matchedFile))}`));
      else if (c.isMatchedInNote) titleTd.appendChild(createCellNote("Found in text or note"));
      if (c.lastNote && (el("caseStatusFilter").value === "changed" || isCampaignRow)) titleTd.appendChild(createCellNote(`Latest note: ${defangText(c.lastNote)}`));
      else if (c.lastNote && isClosed) titleTd.appendChild(createCellNote(defangText(c.lastNote)));

      const severityTd = document.createElement("td");
      severityTd.textContent = c.severity || "Medium";
      if (c.severity === "High") severityTd.classList.add("severity-high");

      const verdictTd = document.createElement("td");
      verdictTd.appendChild(renderVerdictBadge(c.verdict));
      if (isBeingChecked(c)) verdictTd.appendChild(createCellNote("Checks are running"));

      const riskTd = document.createElement("td");
      riskTd.className = "col-number";
      riskTd.appendChild(renderRiskScore(c.riskScore, c.verdict, c.riskScoreAvailable));

      const statusTd = document.createElement("td");
      statusTd.appendChild(renderCaseStatusBadge(c.status));
      if (c.classification) statusTd.appendChild(createCellNote(CLASSIFICATION_LABELS[c.classification]));

      const assigneeTd = document.createElement("td");
      assigneeTd.className = c.assignedTo ? "" : "muted";
      const assignee = c.assignedTo || "Unassigned";
      const domainAt = assignee.lastIndexOf("@") + 1;
      if (c.assignedTo || !isGrouped) assigneeTd.append(assignee.slice(0, domainAt), document.createElement("wbr"), assignee.slice(domainAt));
      // The heading above says so already, but not to somebody who hears one row at a time
      else assigneeTd.appendChild(Object.assign(document.createElement("span"), { className: "visually-hidden", textContent: assignee }));

      const iocTd = document.createElement("td");
      iocTd.className = "col-number queue-indicators";
      iocTd.textContent = String(c.indicatorCount);

      const timeTd = document.createElement("td");
      timeTd.className = "col-time";
      const time = showClosedTime ? c.closedAtUtc : c.createdAtUtc;
      timeTd.title = time || "";
      // The heading says that it is UTC, and nobody works through a queue by the second
      const date = Object.assign(document.createElement("span"), { textContent: formatUtcTimestamp(time).replace(/:\d\d UTC$/, "") });
      const note = createCellNote(showClosedTime ? `by ${c.closedBy}${c.firstClosedBy && c.reopenCount ? `, first by ${c.firstClosedBy}` : ""}` : "");
      if (!isClosed && c.status !== "Closed") note.appendChild(createAge(c.createdAtUtc));
      // A phone has room for one of them: the age while somebody has to act, then the date
      (isClosed || !note.textContent ? note : date).classList.add("wide-only");
      timeTd.append(date, note);

      for (const [cell, name] of [[titleTd, "title"], [severityTd, "severity"], [verdictTd, "verdict"], [riskTd, "risk"], [statusTd, "status"], [assigneeTd, "assignee"], [timeTd, "time"]]) {
        cell.classList.add(`queue-${name}`);
      }
      tr.append(titleTd, severityTd, verdictTd, riskTd, statusTd, assigneeTd, iocTd, timeTd);
      tbody.appendChild(tr);

      if (isCampaignRow && expandedCampaigns.has(c.caseId)) {
        const subTr = document.createElement("tr");
        subTr.id = `campaign-members-${c.caseId}`;
        subTr.className = "campaign-members-row";
        subTr.dataset.campaignMembers = c.caseId;
        const subTd = document.createElement("td");
        subTd.colSpan = columns;
        const memberList = document.createElement("ul");
        memberList.className = "campaign-members-list";
        for (const member of c.groupedCases) {
          const item = document.createElement("li");
          const who = member.reportedBy ? `${nameOf(member.reportedBy)}${member.isReporterConfirmed === false ? " (unverified sender)" : ""}` : member.caseId;
          const openBtn = createButton(`${member.caseId} — ${who}`, "btn-link", () => openCaseDrawer(member.caseId));
          openBtn.dataset.memberCase = member.caseId;
          const meta = createCellNote(`${formatUtcTimestamp(member.createdAtUtc)}${member.reporterAnsweredAtUtc ? " · Answered" : ""}`);
          item.append(openBtn, meta);
          memberList.appendChild(item);
        }
        if (c.campaignCount > c.groupedCases.length) {
          const overflow = document.createElement("li");
          overflow.className = "cell-sub";
          overflow.textContent = `Showing the newest ${c.groupedCases.length} of ${c.campaignCount} identical reports. Uncheck “Group identical reports” to page through all.`;
          memberList.appendChild(overflow);
        }
        subTd.appendChild(memberList);
        subTr.appendChild(subTd);
        tbody.appendChild(subTr);
      }
    }
  }

  function caseFiltersAreDefault() {
    return !needsRecheckFilter &&
      !el("caseFilter").value.trim() &&
      el("caseStatusFilter").value === "active" &&
      el("caseAssigneeFilter").value === "all" &&
      el("caseVerdictFilter").value === "all" &&
      !el("caseFrom").value && !el("caseTo").value;
  }

  const repliesByArrival = () => el("caseStatusFilter").value === "FollowUp/replyReceived";
  const isReplyQueue = () => el("caseStatusFilter").value === "FollowUp/reply" || repliesByArrival();

  const queueIsActive = () => ["active", "Open", "InProgress"].includes(el("caseStatusFilter").value);

  const queueCanGroup = () => ["active", "Open"].includes(el("caseStatusFilter").value);

  function syncGroupCampaignsToggle() {
    const toggle = el("caseGroupCampaigns");
    if (!toggle) return;
    const canGroup = queueCanGroup();
    toggle.disabled = !canGroup;
    toggle.closest("label")?.classList.toggle("muted", !canGroup);
  }

  function caseQuery() {
    syncGroupCampaignsToggle();
    const [status, filter] = el("caseStatusFilter").value.split("/");
    const byArrival = repliesByArrival();
    const detail = byArrival ? "reply" : filter;
    const effectiveStatus = status === "changed" ? "all"
      : status === "FollowUp" ? (detail === "reply" ? "Closed" : "all")
        : status;
    const query = new URLSearchParams({
      status: effectiveStatus,
      assignedTo: el("caseAssigneeFilter").value,
      verdict: el("caseVerdictFilter").value,
      q: el("caseFilter").value.trim(),
      sort: el("caseSort").value || (queueIsActive() ? "urgent" : "recent")
    });
    const { from, before } = daysOf("caseFrom", "caseTo");

    // Period reports always follow the date received, even for outstanding replies.
    const [fromName, beforeName] = effectiveStatus === "Closed" && !byArrival ? ["closedFrom", "closedBefore"] : ["createdFrom", "createdBefore"];
    if (from) query.set(fromName, from);
    if (before) query.set(beforeName, before);
    if (query.get("assignedTo") === "all") query.delete("assignedTo");
    if (status === "FollowUp" && detail) query.set("needsFollowUp", detail);
    else if (detail) query.set("classification", detail);
    if (status === "changed") query.set("changedWithinHours", "12");
    if (needsRecheckFilter) query.set("needsRecheck", needsRecheckFilter);
    if (el("caseGroupCampaigns")?.checked && queueCanGroup()) query.set("groupCampaigns", "true");
    return query;
  }

  function updateUncheckedIcsNotice() {
    const notice = el("uncheckedIcsNotice");
    const text = el("uncheckedIcsText");
    const btn = el("showUncheckedIcsBtn");
    if (!notice || !text || !btn) return;
    const count = Number(caseQueue.uncheckedCalendarInvites || 0);
    if (needsRecheckFilter === "ics") {
      text.textContent = count > 0
        ? `Showing ${count} calendar invitation${count === 1 ? "" : "s"} from before v1.2.4 judged Benign without opening ${count === 1 ? "its" : "their"} links. Open each case and select Re-check Links.`
        : "All pre-v1.2.4 calendar invitations have been re-checked.";
      btn.textContent = "Show Active Cases";
      setVisible("uncheckedIcsNotice", true);
      return;
    }
    if (count > 0) {
      text.textContent = `${count} calendar invitation${count === 1 ? "" : "s"} from before v1.2.4 ${count === 1 ? "was" : "were"} judged Benign without opening ${count === 1 ? "its" : "their"} links.`;
      btn.textContent = "Show Them";
      setVisible("uncheckedIcsNotice", true);
    } else {
      setVisible("uncheckedIcsNotice", false);
    }
  }

  /** Also while somebody types, because the queue follows a moment later and the table would have the filters from before. */
  function updateExportLink() {
    const query = caseQuery();
    query.delete("groupCampaigns");
    el("exportCasesLink").href = `/api/v1/cases/export.csv?${query}`;
  }

  /** Filtering happens on the server, so a search covers every case rather than only the ones already loaded. */
  async function loadCases() {
    const request = ++caseRequest;
    const query = caseQuery();
    query.set("limit", String(casePageSize));
    updateExportLink();
    try {
      const page = await apiFetch(`/api/v1/cases/queue?${query}`);
      // A slower, older request must not overwrite the result of a newer one.
      if (request !== caseRequest) return true;
      if (isReplyQueue()) showCampaignReplyPrompt([]);
      cachedCases = page.cases;
      caseQueue = page;
      restoreClosing();
      noteListLoaded("cases");
      updateCaseFacetCounts();
      updateUncheckedIcsNotice();
      loadWorkload();
      loadChanges();
      refreshAges();
      if (currentWorkspace === "overview") loadOverview();
      // Redrawing an unchanged table on every refresh would drop keyboard focus and text selection.
      const content = JSON.stringify([page, caseFiltersAreDefault(), el("caseStatusFilter").value, el("caseSort").value, Boolean(el("caseGroupCampaigns")?.checked), needsRecheckFilter]);
      if (content !== drawnCaseTable) {
        renderCasesTable();
        drawnCaseTable = content;
      }
      updateQuarantineControls();
      return true;
    } catch (err) {
      if (currentPrincipal && request === caseRequest) noteListProblem("cases", "The queue", err);
      return false;
    }
  }

  // =========================================================================
  // OVERVIEW
  // =========================================================================

  /** Shows the queue with these filters, by their name in the address, and with none of the others. */
  function openQueue(wanted) {
    needsRecheckFilter = wanted.needsRecheck || "";
    for (const [key, [id, usual]] of Object.entries(FILTERS.cases)) {
      const control = el(id);
      const val = wanted[key] ?? usual;
      if (control.type === "checkbox") control.checked = val === "true" || val === true;
      else control.value = val;
    }
    scrollToSection("casesCard");
    return applyCaseFilters();
  }

  function openLedger(search) {
    for (const [key, [id, usual]] of Object.entries(FILTERS.audit)) el(id).value = key === "q" ? search : usual;
    auditPageSize = AUDIT_PAGE_SIZE;
    scrollToSection("auditCard");
    rememberFilters();
    el("auditFilter").focus({ preventScroll: true });
    return loadAudit();
  }

  /** Where a list of the overview leads to. */
  function openList(name) {
    if (name === "audit") return scrollToSection("auditCard");
    if (name === "chambers") return scrollToSection("chambersCard");
    return openQueue({ mine: { assignee: "me" }, waiting: { assignee: "none", sort: "created" } }[name] || { assignee: "none" });
  }

  function addAssignee(person, label = person) {
    const select = el("caseAssigneeFilter");
    const known = [...select.options].find((option) => option.value.toLowerCase() === person.toLowerCase());
    if (known) known.textContent = label;
    else select.add(new Option(label, person));
    return known?.value || person;
  }

  /** Who has how many cases: in the menu, in the filter of the queue, and in the overview. */
  async function loadWorkload() {
    let workload;
    try {
      workload = await apiFetch("/api/v1/cases/workload");
    } catch {
      return false;
    }

    setText("navCasesCount", String(workload.reduce((sum, w) => sum + w.active, 0)));
    const people = workload.filter((w) => w.person);
    const counts = new Map(people.map((w) => [w.person.toLowerCase(), w.active]));
    for (const { person, active } of people) addAssignee(person, `${person} (${active})`);
    // Also include colleagues who currently have only closed cases so team leads can filter pending replies or incomplete removals by them
    if (hasPerm("cases:update")) {
      try {
        const allPeople = await apiFetch("/api/v1/cases/people");
        for (const person of allPeople || []) {
          if (person && !counts.has(person.toLowerCase())) addAssignee(person, `${person} (0)`);
        }
      } catch { /* Workload list above still populates active owners. */ }
    }
    // Somebody whose last case was just closed is not in the answer any more
    for (const option of el("caseAssigneeFilter").options) if (option.value.includes("@") && !counts.has(option.value.toLowerCase())) option.textContent = `${option.value} (0)`;

    const waiting = workload.find((w) => !w.person)?.overADay || 0;
    setText("waitingBtn", `${waiting} for more than a day`);
    setVisible("waitingBtn", waiting > 0);
    setVisible("teamCard", people.length > 0);
    fillOverviewList("teamList", people.slice(0, 12), createTeamRow, "");
    return true;
  }

  function createTeamRow({ person, active, notStarted, overADay, oldestCreatedAtUtc }) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "event-row team-row";
    const who = Object.assign(document.createElement("span"), { textContent: person });
    const facts = createFacts(createAge(oldestCreatedAtUtc, "oldest "), overADay && `${overADay} for more than a day`, notStarted && `${notStarted} not started`);
    facts.classList.add("cell-sub");
    who.appendChild(facts);
    const count = Object.assign(document.createElement("strong"), { textContent: String(active) });
    count.appendChild(Object.assign(document.createElement("span"), { className: "visually-hidden", textContent: active === 1 ? " active case" : " active cases" }));
    button.append(who, count);
    button.addEventListener("click", () => openQueue({ assignee: addAssignee(person), sort: "created" }));
    return button;
  }

  /** "3 days" says more than a date to somebody who looks for what was forgotten. */
  /** A list is only drawn again when it has changed, but the time goes on. */
  function createAge(timestamp, before = "") {
    const age = document.createElement("span");
    [age.dataset.since, age.dataset.before] = [timestamp, before];
    age.textContent = before + ageOf(timestamp);
    return age;
  }

  function refreshAges() {
    for (const age of document.querySelectorAll("[data-since]")) age.textContent = age.dataset.before + ageOf(age.dataset.since);
  }

  function ageOf(timestamp, now = Date.now()) {
    const hours = (now - new Date(timestamp)) / 3_600_000;
    if (hours < 1) return `${Math.max(1, Math.round(hours * 60))} min`;
    return hours < 48 ? `${Math.round(hours)} h` : `${Math.floor(hours / 24)} days`;
  }

  /** "Omar Haddad <omar@contoso.com>" is one person, whose name is enough in a list. */
  const nameOf = (sender) => sender.replace(/\s*<[^>]*>\s*$/, "").replace(/^"|"$/g, "") || sender;

  const unverified = (c) => (c.isReporterConfirmed === false ? " (unverified sender)" : "");

  /** Somebody who has entered a password writes it here, and that cannot wait until someone opens the case. */
  function createReporterMessage(c) {
    const line = document.createElement("span");
    line.className = "reporter-message";
    const words = defangText(c.reporterMessage).replace(/\s+/g, " ");
    line.textContent = `“${words.length > 110 ? `${words.slice(0, 110)}…` : words}”`;
    return line;
  }

  function createCaseRow(c) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "case-row";
    button.addEventListener("click", () => openCaseDrawer(c.caseId));
    const text = document.createElement("span");
    text.className = "case-row-text";
    const title = document.createElement("strong");
    title.textContent = titleOf(c.title, c.source);
    title.title = titleOf(c.title, c.source);
    const facts = createFacts(`${c.severity || "Medium"} severity`, originOf(c), formatMinute(c.createdAtUtc), c.openReportCount && `${c.openReportCount} open reports`);
    facts.classList.add("cell-sub");
    text.append(title, facts);
    if (c.reporterMessage) {
      const message = createReporterMessage(c);
      message.append(unverified(c));
      text.appendChild(message);
    }
    button.append(text, renderVerdictBadge(c.verdict), renderRiskScore(c.riskScore, c.verdict, c.riskScoreAvailable));
    return button;
  }

  function fillOverviewList(id, items, createRow, whenEmpty) {
    const list = el(id);
    const rows = items.map((item) => {
      const li = document.createElement("li");
      li.appendChild(createRow(item));
      return li;
    });
    if (!rows.length) {
      const li = document.createElement("li");
      li.className = "list-empty";
      li.textContent = whenEmpty;
      rows.push(li);
    }

    // Drawing the same list again would take the keyboard focus from it
    const content = JSON.stringify([items, whenEmpty]);
    if (list.dataset.content === content) return;
    list.dataset.content = content;
    list.replaceChildren(...rows);
  }

  function createEventRow(entry) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "event-row";
    const what = document.createElement("span");
    const about = /^(?:CASE|chm)-/.test(entry.resourceId || "") || entry.resourceType === "Person" ? ` ${entry.resourceId}` : "";
    const label = entry.action === "case.update" ? describeChange(entry).verb : ACTION_LABELS[entry.action];
    what.textContent = label ? `${label}${about}` : entry.action;
    if (entry.outcome !== "Success") what.append(" ", renderOutcomeBadge(entry.outcome));
    const facts = createFacts(entry.actor, formatMinute(entry.timestampUtc));
    facts.classList.add("cell-sub");
    button.append(what, facts);
    button.addEventListener("click", () => scrollToSection("auditCard"));
    return button;
  }

  const seenKey = () => `ninelives:seen:${currentPrincipal.email.toLowerCase()}`;

  /** The newest change that somebody has seen, for each case of the list. */
  function readSeen() {
    try { return JSON.parse(window.localStorage.getItem(seenKey())) || {}; } catch { return {}; }
  }

  function markSeen(changes) {
    const seen = readSeen();
    for (const { caseId, atUtc } of changes) seen[caseId] = atUtc;
    // Keep seen markers across the full 90-day lookback window so reloading at 14 days never resets 15–90 day cases.
    const cutoff = Date.now() - 90 * 24 * 60 * 60 * 1000;
    const listed = new Set(caseChanges.map((change) => change.caseId));
    const kept = Object.entries(seen).filter(([caseId, atUtc]) => listed.has(caseId) || (Number.isFinite(Date.parse(atUtc)) && Date.parse(atUtc) >= cutoff));
    try { window.localStorage.setItem(seenKey(), JSON.stringify(Object.fromEntries(kept))); } catch { /* Then they are shown again */ }
    renderChanges();
  }

  let changesRequestId = 0;

  /** What colleagues have done in the cases of whoever is signed in, until they have opened the case. */
  async function loadChanges() {
    if (!hasPerm("cases:update")) return;
    const reader = currentPrincipal;
    const requestId = ++changesRequestId;
    const days = Number(el("changesDaysSelect")?.value || "14") || 14;
    try {
      const changes = await apiFetch(`/api/v1/cases/changes?days=${encodeURIComponent(String(days))}`);
      if (reader !== currentPrincipal || requestId !== changesRequestId) return;
      caseChanges = changes;
      renderChanges();
    } catch { /* The lists of cases say when nothing can be loaded */ }
  }

  function renderChanges() {
    const shown = 6;
    const days = Number(el("changesDaysSelect")?.value || "14") || 14;
    const seen = readSeen();
    const news = caseChanges.filter(({ caseId, atUtc }) => !(Date.parse(seen[caseId]) >= Date.parse(atUtc)));
    // Keep the card visible for analysts so the 14/30/60/90-day lookback selector is reachable even after a quiet fortnight.
    setVisible("changesCard", hasPerm("cases:update"));
    setVisible("changesSeenBtn", news.length > 0);
    setVisible("navChangesCount", news.length > 0);
    // The server names the newest ones
    const count = caseChanges.length >= MAX_CHANGES ? `${news.length}+` : String(news.length);
    setText("changesCount", count);
    el("navChangesCount").replaceChildren(count, Object.assign(document.createElement("span"), { className: "visually-hidden", textContent: " changed by others" }));
    fillOverviewList("changesList", news.slice(0, shown), createChangeRow, `No unseen colleague changes in the last ${days} days.`);
  }

  function createChangeRow(change) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "case-row change-row";
    button.addEventListener("click", () => openCaseDrawer(change.caseId));
    const text = document.createElement("span");
    text.className = "case-row-text";
    const assignedMePrefix = `assigned to ${currentPrincipal.email.toLowerCase()}`;
    const summaryLower = change.summary.toLowerCase();
    const isForMe = summaryLower === assignedMePrefix || summaryLower.startsWith(`${assignedMePrefix} (`);
    const displaySummary = isForMe
      ? `Assigned to you${change.summary.slice(assignedMePrefix.length)}`
      : defangText(inWords(change.summary));
    const facts = createFacts(change.actor, formatMinute(change.atUtc));
    facts.classList.add("cell-sub");
    text.append(
      Object.assign(document.createElement("strong"), { textContent: titleOf(change.title), title: titleOf(change.title) }),
      Object.assign(document.createElement("span"), { className: "change-text", textContent: displaySummary }),
      facts
    );
    button.appendChild(text);
    return button;
  }

  /** The start page has its own lists, because somebody can have set other filters in the queue. */
  async function loadOverview() {
    const shown = 6;
    // Many people report the same email, and it is one thing to look at. Somebody who has written something is another.
    const queue = (assignedTo) => apiFetch(`/api/v1/cases/queue?${new URLSearchParams({ status: "active", assignedTo, sort: "urgent", limit: String(shown), onePerEmail: "true" })}`);
    if (!hasPerm("cases:read")) return true;
    try {
      const [open, mine] = await Promise.all([queue("none"), queue("me")]);
      fillOverviewList("attentionList", open.cases, createCaseRow, "No case waits for somebody.");
      fillOverviewList("mineList", mine.cases, createCaseRow, "");
      setVisible("mineCard", mine.total > 0);
      setText("mineCount", String(mine.total));
      setText("unassignedCount", String(open.total));
      return true;
    } catch {
      return false;
    }
  }

  function applyCaseFilters() {
    if (currentWorkspace === "cases") rememberFilters();
    casePageSize = CASE_PAGE_SIZE;
    return sayResult("casesPageInfo", loadCases, () => cachedCases.length, "No cases match these filters.");
  }

  /** The line below a list is only read out when it changes. After a filter, silence could mean anything. */
  const latestQuestion = {};
  async function sayResult(infoId, load, count, nothing) {
    const question = latestQuestion[infoId] = {};
    const before = el(infoId).textContent;
    const isLoaded = await load();
    // The next letter has asked again in the meantime
    if (latestQuestion[infoId] !== question) return isLoaded;
    const now = el(infoId).textContent;
    if (isLoaded && (!count() || now === before)) announce(count() ? now : nothing);
    return isLoaded;
  }

  /** Looks through every case, whatever the filters were set to. */
  function searchCases(text) {
    needsRecheckFilter = "";
    for (const [id, value] of [["caseFilter", text], ["caseStatusFilter", "all"], ["caseVerdictFilter", "all"], ["caseAssigneeFilter", "all"], ["caseSort", ""], ["caseFrom", ""], ["caseTo", ""]]) {
      const control = el(id);
      if (control) control.value = value;
    }
    scrollToSection("casesCard");
    el("caseFilter")?.focus({ preventScroll: true });
    return applyCaseFilters();
  }

  // =========================================================================
  // EXPANDABLE AUDIT LEDGER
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

  /** "launchedBy" becomes "Launched by". Whatever is no list of names and values is shown as it is. */
  function describeDetails(detailsJson) {
    try {
      const details = JSON.parse(detailsJson || "{}");
      return Object.entries(details).filter(([, value]) => value !== "").map(([name, value]) => {
        const words = name.replace(/([a-z\d])([A-Z])/g, "$1 $2").toLowerCase();
        const label = words.charAt(0).toUpperCase() + words.slice(1);
        if (name === "riskScore") {
          const available = riskAvailable(Number(value), details.verdict);
          return createAuditDetailCell(label, `${value} (${available ? "available" : "unavailable"})`);
        }
        return createAuditDetailCell(label, String(value));
      });
    } catch {
      return [createAuditDetailCell("Details", detailsJson)];
    }
  }

  const isoDay = (date) => date.toISOString().slice(0, 10);

  /** The first and the last day of the chosen period, in UTC like every time in the console. */
  function reportRange() {
    const period = el("reportPeriod").value;
    const now = new Date();
    const day = (year, month, date) => isoDay(new Date(Date.UTC(year, month, date)));
    const [year, month, date] = [now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()];
    if (period === "own") return { from: el("reportFrom").value, to: el("reportTo").value };
    if (period === "this-month") return { from: day(year, month, 1), to: day(year, month, date) };
    if (period === "last-month") return { from: day(year, month - 1, 1), to: day(year, month, 0) };
    return { from: day(year, month, date - Number(period) + 1), to: day(year, month, date) };
  }

  const dayAfter = (day) => isoDay(new Date(Date.parse(`${day}T00:00:00Z`) + 86_400_000));

  async function loadReport() {
    const { from, to } = reportRange();
    setVisible("reportRange", el("reportPeriod").value === "own");
    // Even a cleared date supersedes an in-flight request and its export links.
    const request = ++reportRequest;
    const card = el("reportsCard");
    card.removeAttribute("aria-busy");
    card.classList.toggle("is-empty", drawnReport?.from !== from || drawnReport?.to !== to);
    setVisible("reportNotice", false);
    if (!from || !to) {
      setText("reportNotice", "Choose both dates to see the report.");
      setVisible("reportNotice", true);
      return true;
    }
    const maxDays = 366;
    if (from > to || (Date.parse(to) - Date.parse(from)) / 86_400_000 >= maxDays) {
      setText("reportNotice", from > to ? "The first day must not come after the last one." : `A period can have up to ${maxDays} days.`);
      setVisible("reportNotice", true);
      return true;
    }
    card.setAttribute("aria-busy", "true");
    try {
      const before = dayAfter(to);
      const report = await apiFetch(`/api/v1/reports/period?${new URLSearchParams({ from, before })}`);
      if (request !== reportRequest) return true;
      setVisible("reportNotice", false);
      drawnReport = { report, from, to, at: new Date().toISOString() };
      card.classList.remove("is-empty");
      renderReport();
      return true;
    } catch (err) {
      if (!currentPrincipal || request !== reportRequest) return true;
      setText("reportNotice", err.status === 400 ? err.message : `The report could not be loaded. ${err.message} `);
      if (err.status !== 400) el("reportNotice").appendChild(createButton("Try Again", "btn-secondary", loadReport));
      setVisible("reportNotice", true);
      return false;
    } finally {
      if (request === reportRequest) card.removeAttribute("aria-busy");
    }
  }

  function formatHours(hours) {
    if (hours === undefined || hours === null) return "–";
    if (hours < 1 / 3600) return "<1 sec";
    if (Math.round(hours * 3600) < 60) return `${Math.round(hours * 3600)} sec`;
    if (hours < 1) return `${Math.round(hours * 60)} min`;
    return hours < 48 ? `${hours.toFixed(1)} h` : `${(hours / 24).toFixed(1)} days`;
  }

  function renderReport() {
    const { report, from, to } = drawnReport;
    const { outcomes } = report;
    const before = report.before || { received: 0 };
    const days = report.days.length;
    setText("reportHeading", `Cases that came in from ${from} to ${to} (UTC)`);
    setText("reportCounted", `Counted at ${formatUtcTimestamp(drawnReport.at)}`);
    const csv = new URLSearchParams({ status: "all", createdFrom: from, createdBefore: dayAfter(to) });
    el("reportCsvLink").href = `/api/v1/cases/export.csv?${csv}`;

    const share = (count) => (count ? `${Math.round((count / report.received) * 100)}%` : "");
    const earlier = (value) => (before.received ? `Previously ${value}` : "");
    const previous = (day) => isoDay(new Date(Date.parse(`${day}T00:00:00Z`) - days * 86_400_000));
    setText("reportCompared", before.received ? `Previously: ${previous(from)} to ${previous(to)}` : "");
    const timingNote = (count, prior) => [
      Number.isInteger(count) ? `${count} of ${report.received} timed` : "",
      prior == null ? "" : earlier(formatHours(prior))
    ].filter(Boolean).join(" · ");
    const figures = [
      ["Received", report.received, earlier(before.received), "all"],
      ["Confirmed threats", outcomes.truePositive, share(outcomes.truePositive)],
      ["No threat", outcomes.benignPositive + outcomes.falsePositive, share(outcomes.benignPositive + outcomes.falsePositive)],
      ["Undetermined", outcomes.undetermined, share(outcomes.undetermined)],
      ["Still open", outcomes.open, share(outcomes.open), "active"],
      ["Median to first look", formatHours(report.hoursToFirstLook), timingNote(report.firstLookCount, before.hoursToFirstLook)],
      ["Median to closing", formatHours(report.hoursToClose), timingNote(report.firstCloseCount, before.hoursToClose)]
    ];
    el("reportFigures").replaceChildren(...figures.map(([label, value, note, status]) => {
      const group = document.createElement("div");
      const dd = document.createElement("dd");
      if (status && value) dd.appendChild(createButton(String(value), "btn-link", () => openQueue({ status, from, to })));
      else dd.textContent = String(value);
      dd.appendChild(Object.assign(document.createElement("span"), { className: "cell-sub", textContent: note }));
      group.append(Object.assign(document.createElement("dt"), { textContent: label }), dd);
      return group;
    }));

    const handover = el("reportHandover");
    handover.replaceChildren();
    function countWork(count, label, filters) {
      if (!Number.isInteger(count)) return;
      const text = `${label}: ${count}`;
      handover.append(count && filters
        ? createButton(text, "btn-link", () => openQueue({ ...filters, group: false, from, to }))
        : Object.assign(document.createElement("span"), { textContent: text }));
    }
    countWork(report.openWithoutFirstLook, "Active without a recorded first look");
    countWork(report.unassignedOpen, "Active and unassigned", { status: "active", assignee: "none" });
    countWork(report.repliesDue, "Closed reports awaiting a reply", { status: "FollowUp/replyReceived" });
    setVisible("reportHandover", handover.childElementCount > 0);

    setVisible("reportChartCard", report.received > 0);
    setVisible("reportTables", report.received > 0);
    if (report.received) {
      renderPeriodChart(report.days);
      renderReportTables(report);
    }
    const isIncomplete = report.casesAreDeletedAfterDays && Date.parse(from) < Date.now() - report.casesAreDeletedAfterDays * 86_400_000;
    setText("reportNotice", isIncomplete ? `Closed cases are deleted ${report.casesAreDeletedAfterDays} days after their last change, so some of this period can be missing.` : "");
    setVisible("reportNotice", Boolean(isIncomplete));
  }

  /** Days, or weeks or months when there would be too many bars to tell apart. */
  function groupDays(days) {
    const unit = days.length <= 45 ? "day" : days.length <= 200 ? "week" : "month";
    const groups = [];
    for (const day of days) {
      const isNew = unit === "day" || !groups.length || (unit === "week" ? groups.at(-1).length === 7 : groups.at(-1)[0].day.slice(0, 7) !== day.day.slice(0, 7));
      if (isNew) groups.push([]);
      groups.at(-1).push(day);
    }
    const sum = (group, name) => group.reduce((total, day) => total + day[name], 0);
    return { unit, groups: groups.map((group) => ({ from: group[0].day, to: group.at(-1).day, received: sum(group, "received"), threats: sum(group, "truePositive") })) };
  }

  /** The marks of the axis: four or fewer, at numbers that people count in. */
  function axisSteps(max) {
    let step = 1;
    for (let i = 1; step * 4 < max; i++) step = [1, 2, 5][i % 3] * 10 ** Math.floor(i / 3);
    return Array.from({ length: Math.ceil(max / step) + 1 }, (_, i) => i * step);
  }

  function renderPeriodChart(days) {
    const { unit, groups } = groupDays(days);
    setText("reportChartHeading", `Cases per ${unit}`);
    const steps = axisSteps(Math.max(...groups.map((g) => g.received)));
    const top = steps.at(-1);
    const nameOfGroup = (g) => (g.from === g.to ? g.from : `${g.from} to ${g.to}`);
    const textOf = (g) => `${pluralise(g.received, "case")}, ${pluralise(g.threats, "confirmed threat")}`;

    const plot = document.createElement("div");
    plot.className = "chart-plot";
    for (const step of steps) {
      const line = document.createElement("div");
      line.className = "chart-line";
      line.style.bottom = `${(step / top) * 100}%`;
      line.appendChild(Object.assign(document.createElement("span"), { textContent: step.toLocaleString("en-GB") }));
      plot.appendChild(line);
    }

    const tip = document.createElement("div");
    tip.className = "chart-tip";
    tip.hidden = true;
    tip.setAttribute("aria-hidden", "true");
    const columns = groups.map((g, i) => {
      const column = document.createElement("button");
      column.type = "button";
      column.className = "chart-column";
      column.tabIndex = i ? -1 : 0;
      column.setAttribute("aria-label", `${nameOfGroup(g)}: ${textOf(g)}`);
      for (const [name, count] of [["is-threat", g.threats], ["is-other", g.received - g.threats]]) {
        if (!count) continue;
        const bar = document.createElement("span");
        bar.className = `chart-bar ${name}`;
        bar.style.height = `${(count / top) * 100}%`;
        column.appendChild(bar);
      }
      const show = () => {
        tip.replaceChildren(Object.assign(document.createElement("strong"), { textContent: textOf(g) }), Object.assign(document.createElement("span"), { textContent: nameOfGroup(g) }));
        tip.hidden = false;
        const centre = column.offsetLeft + column.offsetWidth / 2;
        tip.style.left = `${Math.min(Math.max(centre - tip.offsetWidth / 2, 0), plot.clientWidth - tip.offsetWidth)}px`;
      };
      column.addEventListener("pointerenter", show);
      column.addEventListener("focus", show);
      column.addEventListener("blur", () => { tip.hidden = true; });
      column.addEventListener("click", () => openQueue({ status: "all", from: g.from, to: g.to }));
      return column;
    });
    const bars = document.createElement("div");
    bars.className = "chart-bars";
    bars.append(...columns);
    bars.addEventListener("pointerleave", () => { tip.hidden = true; });
    // One stop for the whole chart, and the arrow keys inside it
    bars.addEventListener("keydown", (evt) => {
      const at = columns.indexOf(document.activeElement);
      const next = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: columns.length - 1 }[evt.key];
      if (at < 0 || next === undefined) return;
      evt.preventDefault();
      const target = columns[Math.min(Math.max(next, 0), columns.length - 1)];
      columns[at].tabIndex = -1;
      target.tabIndex = 0;
      target.focus();
    });
    plot.append(bars, tip);

    const axis = document.createElement("div");
    axis.className = "chart-axis";
    axis.setAttribute("aria-hidden", "true");
    const every = Math.ceil(groups.length / 6);
    axis.append(...groups.map((g, i) => Object.assign(document.createElement("span"), { textContent: i % every ? "" : unit === "month" ? g.from.slice(0, 7) : g.from.slice(5) })));
    el("reportChart").replaceChildren(plot, axis);
    fillReportTable("reportDays", [unit === "day" ? "Day" : "Period", "Cases", "Confirmed threats"], groups.map((g) => [nameOfGroup(g), g.received, g.threats]));
  }

  function fillReportTable(id, headings, rows, whenEmpty = "None in this period.") {
    const cell = (tag, value, i) => {
      const node = document.createElement(tag);
      if (i) node.className = "col-number";
      // The name of a rule is one long word for a browser
      node.append(...String(value).split(/(?<=_)/).flatMap((part, at) => (at ? [document.createElement("wbr"), part] : [part])));
      return node;
    };
    const head = document.createElement("thead");
    head.insertRow().append(...headings.map((heading, i) => Object.assign(cell("th", heading, i), { scope: "col" })));
    const body = document.createElement("tbody");
    for (const row of rows) body.insertRow().append(...row.map((value, i) => cell("td", value, i)));
    if (!rows.length) body.insertRow().appendChild(Object.assign(document.createElement("td"), { textContent: whenEmpty, className: "muted", colSpan: headings.length }));
    el(id).replaceChildren(head, body);
  }

  function renderReportTables({ verdicts, rules, emails, sources, unverifiedReports, reopened, changedDecision, falseAlarmRulesOmitted, emailsOmitted, sourcesOmitted }) {
    for (const [id, omitted] of [["reportRules", falseAlarmRulesOmitted], ["reportEmails", emailsOmitted], ["reportSources", sourcesOmitted]]) {
      const heading = el(id + "Heading");
      heading.dataset.title ??= heading.textContent;
      heading.textContent = heading.dataset.title + (omitted > 0 ? ` · Top 10 (${omitted} omitted)` : "");
    }
    const noThreat = (o) => o.benignPositive + o.falsePositive;
    fillReportTable("reportVerdicts", ["Verdict", "True positive", "Benign positive", "False positive", "Undetermined", "Open"],
      verdicts.map(({ name, outcomes: o }) => [name, o.truePositive, o.benignPositive, o.falsePositive, o.undetermined, o.open]));
    const alarms = rules.filter(({ outcomes: o }) => o.falsePositive > 0);
    fillReportTable("reportRules", ["Rule", "False positive", "Benign positive", "True positive"], alarms.map(({ name, outcomes: o }) => [name, o.falsePositive, o.benignPositive, o.truePositive]));
    fillReportTable("reportEmails", ["Subject", "Reports", "True positive", "No threat", "Open"], emails.map(({ name, received, outcomes: o }) => [name.replace(/^Reported email: /, ""), received, o.truePositive, noThreat(o), o.open]));
    fillReportTable("reportSources", ["Source", "Cases", "True positive", "No threat", "Open"], sources.map(({ name, received, outcomes: o }) => [sourceLabel(name), received, o.truePositive, noThreat(o), o.open]));

    const threats = verdicts.reduce((total, v) => total + v.outcomes.truePositive, 0);
    const missed = verdicts.filter((v) => ["Benign", "Unknown"].includes(v.name)).reduce((total, v) => total + v.outcomes.truePositive, 0);
    setText("reportEmailsNote", unverifiedReports ? `${pluralise(unverifiedReports, "report")} ${unverifiedReports === 1 ? "is" : "are"} not counted, because the sender of the report is not verified.` : "");
    const notes = [];
    if (threats) notes.push(`The automated verdict was benign or unknown for ${missed} of ${pluralise(threats, "confirmed threat")}.`);
    if (reopened && changedDecision) {
      notes.push(`${pluralise(reopened, "case")} ${reopened === 1 ? "was" : "were"} reopened, and ${pluralise(changedDecision, "case")} had the first decision changed.`);
    } else if (reopened) {
      notes.push(`${pluralise(reopened, "case")} ${reopened === 1 ? "was" : "were"} reopened.`);
    } else if (changedDecision) {
      notes.push(`${pluralise(changedDecision, "case")} had the first decision changed.`);
    }
    if (threats || reopened || changedDecision) {
      notes.push("Use Download CSV to see first and current closures (Verdict when closed, First closed by, First classification, Closed by, Classification); check the Audit ledger for intermediate corrections on reopened cases.");
    }
    setText("reportVerdictsNote", notes.join(" "));
  }

  /** What a change of a case was about. Nearly every entry about a case has the same action. */
  function describeChange(entry) {
    let details = {};
    try { details = JSON.parse(entry.detailsJson || "{}"); } catch { /* The entry is shown without */ }
    const { status, previousStatus, classification, assignedTo, severity, comment, reporterAnswered } = details;
    const parts = [
      status === "Closed" && ["Closed", `Closed as ${classificationName(classification)}`],
      previousStatus === "Closed" && status !== "Closed" && ["Reopened", "Reopened"],
      status === "InProgress" && previousStatus !== "Closed" && ["Started on", "Started"],
      assignedTo && ["Assigned", `Assigned to ${assignedTo}`],
      assignedTo === "" && ["Unassigned", "Unassigned"],
      reporterAnswered === "true" && ["Answered the reporter of", "Reporter answered"],
      reporterAnswered === "false" && ["Undid the answer mark for", "Answer mark removed"],
      severity && ["Changed the severity of", `Severity ${severity.toLowerCase()}`],
      comment && status !== "Closed" && ["Added a note to", "Note added"]
    ].filter(Boolean);
    return { verb: parts[0]?.[0] ?? ACTION_LABELS["case.update"], text: parts.map(([, text], i) => (i ? text.charAt(0).toLowerCase() + text.slice(1) : text)).join(", ") };
  }

  function renderAuditTable() {
    const tbody = el("auditBody");
    if (!tbody) return;

    const more = auditMatching > MAX_AUDIT_SHOWN && cachedAuditEntries.length >= MAX_AUDIT_SHOWN
      ? " Narrow the search to see the rest, or export the ledger."
      : "";
    setText("auditPageInfo", cachedAuditEntries.length
      ? `Showing the newest ${cachedAuditEntries.length} of ${auditMatching} matching entries.${more}`
      : "");
    setVisible("loadMoreAuditBtn", cachedAuditEntries.length < Math.min(auditMatching, MAX_AUDIT_SHOWN));

    tbody.replaceChildren();
    if (!cachedAuditEntries.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "muted";
      td.textContent = "No matching audit entries.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const entry of cachedAuditEntries) {
      const tr = document.createElement("tr");
      tr.className = expandedAuditSeqs.has(entry.sequenceId) ? "is-clickable is-open" : "is-clickable";
      tr.addEventListener("click", () => {
        if (expandedAuditSeqs.has(entry.sequenceId)) {
          expandedAuditSeqs.delete(entry.sequenceId);
        } else {
          expandedAuditSeqs.add(entry.sequenceId);
        }
        const byKeyboard = tr.contains(document.activeElement);
        renderAuditTable();
        // Rendering replaces the rows, so return keyboard focus to the one that was opened
        if (byKeyboard) tbody.querySelector(`[data-seq="${entry.sequenceId}"]`)?.focus();
      });

      // A real button, so that the details can be opened without a mouse. Its click reaches the row.
      const seqTd = document.createElement("td");
      const seqBtn = document.createElement("button");
      seqBtn.type = "button";
      seqBtn.className = "hash-btn entry-btn";
      seqBtn.dataset.seq = String(entry.sequenceId);
      seqBtn.setAttribute("aria-expanded", String(expandedAuditSeqs.has(entry.sequenceId)));
      seqBtn.setAttribute("aria-label", `Details of entry ${entry.sequenceId}`);
      seqBtn.textContent = String(entry.sequenceId);
      seqTd.appendChild(seqBtn);

      const timeTd = document.createElement("td");
      timeTd.className = "col-time";
      timeTd.title = entry.timestampUtc || "";
      // The heading says that it is UTC
      timeTd.textContent = formatUtcTimestamp(entry.timestampUtc).replace(" UTC", "");

      const twoLines = (main, detail) => {
        const td = document.createElement("td");
        const [first, second] = [document.createElement("span"), document.createElement("span")];
        first.className = "cell-main";
        first.textContent = main;
        first.title = main;
        second.className = "cell-sub";
        second.textContent = detail;
        td.append(first, second);
        return td;
      };
      const actorTd = twoLines(entry.actor, entry.actorRole);

      // In words, and the exact name for whoever writes a rule about it
      const actionTd = twoLines(entry.action === "case.update" ? describeChange(entry).text || ACTION_LABELS[entry.action] : ACTION_LABELS[entry.action] || entry.action, entry.action);
      actionTd.lastChild.classList.add("mono");

      const resTd = twoLines(entry.resourceId, RESOURCE_LABELS[entry.resourceType] || entry.resourceType);
      resTd.className = "col-resource";

      const outcomeTd = document.createElement("td");
      outcomeTd.appendChild(renderOutcomeBadge(entry.outcome));

      const hashTd = document.createElement("td");
      if (entry.entryHash) {
        const hashBtn = document.createElement("button");
        hashBtn.type = "button";
        hashBtn.className = "hash-btn";
        hashBtn.title = "Copy the whole hash";
        hashBtn.setAttribute("aria-label", `Copy the hash of entry ${entry.sequenceId}`);
        hashBtn.textContent = `${entry.entryHash.slice(0, 10)}...`;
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
        const actorCell = createAuditDetailCell("Actor", entry.actor);
        if (el("auditActor").value.toLowerCase() !== entry.actor.toLowerCase()) {
          const onlyBtn = document.createElement("button");
          onlyBtn.type = "button";
          onlyBtn.className = "hash-btn entry-btn";
          onlyBtn.textContent = "Only This Actor";
          onlyBtn.addEventListener("click", () => showActor(entry.actor));
          actorCell.appendChild(onlyBtn);
        }
        grid.append(
          actorCell,
          createAuditDetailCell("Resource", `${entry.resourceType}:${entry.resourceId}`),
          ...(entry.authMethod ? [createAuditDetailCell("Signed in with", entry.authMethod)] : []),
          ...(entry.sourceIp ? [createAuditDetailCell("Source IP", entry.sourceIp)] : []),
          createAuditDetailCell("Entry ID", entry.entryId),
          ...describeDetails(entry.detailsJson),
          createAuditDetailCell("Previous hash", entry.previousHash),
          createAuditDetailCell("Entry hash (SHA-256)", entry.entryHash)
        );
        detailTd.appendChild(grid);
        detailTr.appendChild(detailTd);
        tbody.appendChild(detailTr);
      }
    }
  }

  /** Two days of the calendar as the API wants them. People mean the whole of the last day. */
  function daysOf(fromId, toId) {
    const to = el(toId).value;
    if (!to) return { from: el(fromId).value };
    const next = new Date(`${to}T00:00:00Z`);
    next.setUTCDate(next.getUTCDate() + 1);
    return { from: el(fromId).value, before: next.toISOString().slice(0, 10) };
  }

  function auditQuery() {
    const query = new URLSearchParams();
    const [search, actor, outcome] = ["auditFilter", "auditActor", "auditOutcomeFilter"].map((id) => el(id).value.trim());
    const { from, before } = daysOf("auditFrom", "auditTo");
    if (search) query.set("q", search);
    if (actor) query.set("actor", actor);
    if (outcome && outcome !== "all") query.set("outcome", outcome);
    if (from) query.set("from", from);
    if (before) query.set("before", before);
    return query;
  }

  /** What one person, key or service has done. The search also finds what only mentions them. */
  async function showActor(actor) {
    el("auditActor").value = actor;
    rememberFilters();
    auditPageSize = AUDIT_PAGE_SIZE;
    await loadAudit();
    keepPlace(actor ? "everyActorBtn" : "auditFilter");
  }

  function renderActorFilter() {
    const [actor, button] = [el("auditActor").value, el("everyActorBtn")];
    button.classList.toggle("hidden", !actor);
    button.textContent = `Only ${actor} ×`;
    button.setAttribute("aria-label", `Only ${actor}: show everybody again`);
  }

  async function loadAudit(announceResult = false) {
    const request = ++auditRequest;
    renderActorFilter();
    try {
      // The button promises a check of every entry. A routine refresh only checks what was added since the last one.
      if (announceResult) await apiFetch("/api/v1/audit/verify");
      const filters = auditQuery();
      const isFiltered = filters.size > 0;
      el("exportAuditCsvLink").href = `/api/v1/audit/export.csv?${filters}`;
      const data = await apiFetch(`/api/v1/audit?${new URLSearchParams([["limit", String(auditPageSize)], ...filters])}`);
      // A slow answer to an earlier search must not replace the current one
      if (request !== auditRequest) return true;
      noteListLoaded("audit");
      cachedAuditEntries = data.entries || [];
      auditMatching = data.totalMatching || 0;
      if (!isFiltered) fillOverviewList("recentList", cachedAuditEntries.slice(0, 6), createEventRow, "Nothing has happened yet.");
      cachedChainHealth = data.chainHealth || null;

      const chainPill = el("chainPill");
      if (chainPill) {
        if (cachedChainHealth && cachedChainHealth.isValid) {
          chainPill.textContent = `Audit ledger: verified (${cachedChainHealth.totalEntries})`;
          chainPill.className = "topbar-meta status-ok";
          setText(
            "auditHealthNote",
            `All ${cachedChainHealth.totalEntries} entries are intact, checked ${formatUtcTimestamp(cachedChainHealth.verifiedAtUtc)}. Open a row to see its details.`
          );
          if (announceResult) {
            announce(`All ${cachedChainHealth.totalEntries} entries are intact.`);
          }
        } else {
          chainPill.textContent = "Audit ledger: changed by something else";
          chainPill.className = "topbar-meta status-danger";
          setText("auditHealthNote", cachedChainHealth?.failureReason || "Something else than NineLives has changed the ledger.");
          if (announceResult) {
            showToast("The ledger was changed by something else. Its page says where.", "danger");
          }
        }
      }

      renderAuditTable();
      updateQuarantineControls();
      return true;
    } catch (err) {
      if (announceResult) {
        showToast(`The ledger could not be checked: ${err.message}`, "danger");
      }

      if (currentPrincipal && request === auditRequest) {
        noteListProblem("audit", "The ledger", err);
        // A chain found to be broken stays broken, but one that was fine need not be so any more
        if (cachedChainHealth?.isValid !== false) {
          cachedChainHealth = null;
          setText("chainPill", "Audit ledger: not checked");
          setText("auditHealthNote", "The ledger has not been checked.");
          el("chainPill").className = "topbar-meta status-warn";
          updateQuarantineControls();
        }
      }

      return false;
    }
  }

  // =========================================================================
  // RBAC MATRIX WITH SEARCH FILTER (OKTA / ENTRA ADMIN CENTER)
  // =========================================================================
  /** One row for each permission and one column for each role, so that two roles can be compared. */
  function renderRbacMatrix() {
    const [head, tbody] = [el("rbacMatrixHead"), el("rbacMatrixBody")];
    if (!tbody || !cachedRbacMatrix) return;

    const filter = (el("rbacFilter")?.value || "").trim().toLowerCase();
    const roles = cachedRbacMatrix.roles || [];
    const everything = [...new Set(roles.flatMap((role) => role.permissions || []))].sort();

    // The name of a role finds what it may do, and that of a permission who has it
    const named = roles.filter((role) => filter && role.role.toLowerCase().includes(filter));
    const permissions = everything.filter((name) => !filter || name.includes(filter) || named.some((role) => role.permissions.includes(name)));

    const headRow = document.createElement("tr");
    const corner = document.createElement("th");
    corner.scope = "col";
    corner.textContent = "Permission";
    headRow.append(corner, ...roles.map((role) => {
      const th = document.createElement("th");
      th.scope = "col";
      th.title = role.description;
      th.textContent = role.role;
      th.appendChild(createCellNote(role.entraAppRoleValue));
      return th;
    }));
    head.replaceChildren(headRow);

    tbody.replaceChildren(...permissions.map((name) => {
      const tr = document.createElement("tr");
      const th = document.createElement("th");
      th.scope = "row";
      th.className = "mono";
      th.textContent = name;
      tr.append(th, ...roles.map((role) => {
        const td = document.createElement("td");
        const isGranted = role.permissions.includes(name);
        td.className = isGranted ? "is-granted" : "muted";
        td.textContent = isGranted ? "✓" : "–";
        td.setAttribute("aria-label", isGranted ? "Yes" : "No");
        return td;
      }));
      return tr;
    }));
    if (!permissions.length) {
      const td = tbody.insertRow().insertCell();
      td.colSpan = roles.length + 1;
      td.className = "muted";
      td.textContent = "No role or permission has this name.";
    }
  }

  async function loadRbacMatrix() {
    if (!hasPerm("admin:rbac_read")) return true;
    const isCurrent = !(await Promise.all([loadSessions(), loadKeys()])).includes(false);
    try {
      cachedRbacMatrix = await apiFetch("/api/v1/rbac/matrix");
      const groups = Object.entries(cachedRbacMatrix.groupToRoleMap || {});
      const known = new Set((cachedRbacMatrix.roles || []).map((role) => role.role.toLowerCase()));
      setText(
        "rbacMetaSummary",
        `An app role such as ${cachedRbacMatrix.appRolePrefix}SocAnalyst gives its role. ${groups.length ? `So do ${pluralise(groups.length, "group")} of Entra ID.` : "No groups are mapped."} ${cachedRbacMatrix.requireMappedRole ? "People without a role cannot sign in." : `People without a role get ${cachedRbacMatrix.defaultRole} and can read every case.`}`
      );
      el("groupsBody").replaceChildren(...groups.map(([group, role]) => {
        const tr = document.createElement("tr");
        const [name, given] = [document.createElement("td"), document.createElement("td")];
        name.className = "mono";
        name.textContent = group;
        given.textContent = role;
        if (!known.has(role.trim().toLowerCase())) {
          const problem = createCellNote("This role does not exist, so the group gets none.");
          problem.className = "error-text cell-note";
          given.appendChild(problem);
        }
        tr.append(name, given);
        return tr;
      }));
      setVisible("groupsWrap", groups.length > 0);
      renderRbacMatrix();
      return isCurrent;
    } catch {
      return false;
    }
  }

  /** One row for each person, who can be signed in with several browsers. */
  /** People are not the only ones who get in. */
  async function loadKeys() {
    let keys;
    try {
      keys = await apiFetch("/api/v1/rbac/keys");
    } catch {
      return false;
    }
    const body = el("keysBody");
    body.replaceChildren();
    for (const key of keys) {
      const tr = body.insertRow();
      for (const text of [key.name, key.roles.join(", ") || "–", key.limitedTo.join(", ") || "Not limited", key.lastUsedUtc ? formatMinute(key.lastUsedUtc).replace(" UTC", "") : "Not since the last start"]) {
        tr.insertCell().textContent = text;
      }
    }
    if (!keys.length) {
      const td = body.insertRow().insertCell();
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "No key is set, so only people get in.";
    }
    return true;
  }

  async function loadSessions() {
    const body = el("sessionsBody");
    // A question that somebody is about to answer stays
    if (body.querySelector("[data-confirm]")) return true;
    const owner = currentPrincipal;
    let sessions;
    try {
      sessions = await apiFetch("/api/v1/sessions");
      if (owner !== currentPrincipal || body.querySelector("[data-confirm]")) return true;
      noteListLoaded("sessions");
    } catch (err) {
      if (currentPrincipal) noteListProblem("sessions", "Active sessions", err);
      return false;
    }

    const people = new Map();
    for (const session of sessions) {
      const key = session.person.toLowerCase();
      people.set(key, [...(people.get(key) || []), session]);
    }
    body.replaceChildren(...[...people.values()].map(createSessionRow));
    if (!people.size) {
      const td = body.insertRow().insertCell();
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "No active sessions.";
    }
    return true;
  }

  function createSessionRow(sessions) {
    const { person, displayName } = sessions[0];
    const tr = document.createElement("tr");
    const cell = (text) => {
      const td = document.createElement("td");
      td.textContent = text;
      return td;
    };
    const who = cell(displayName && displayName !== person ? displayName : person);
    if (displayName && displayName !== person) who.appendChild(createCellNote(person));
    const since = cell(formatMinute(sessions[0].signedInAtUtc).replace(" UTC", ""));
    if (sessions.length > 1) since.appendChild(createCellNote(`${sessions.length} sessions`));
    const ends = sessions.map((session) => session.expiresAtUtc).sort((a, b) => new Date(b) - new Date(a))[0];
    const action = cell("");
    if (hasPerm("admin:sessions")) action.appendChild(createButton("End Sessions", "btn-secondary", () => confirmEndSessions(tr, person, sessions.length)));
    tr.append(who, cell([...new Set(sessions.flatMap((session) => session.roles))].join(", ")), since, cell(formatMinute(ends).replace(" UTC", "")), action);
    return tr;
  }

  el("endByPerson").addEventListener("submit", (event) => {
    event.preventDefault();
    const person = el("endPerson").value.trim();
    if (person) confirmEndSessions(null, person, null);
  });

  function confirmEndSessions(row, person, count) {
    const body = el("sessionsBody");
    body.querySelector("[data-confirm]")?.remove();
    const tr = document.createElement("tr");
    tr.dataset.confirm = "";
    const td = tr.insertCell();
    td.colSpan = 5;
    const isMe = person.toLowerCase() === currentPrincipal?.email.toLowerCase();
    const actions = document.createElement("div");
    actions.className = "btn-group";
    const cancel = createButton("Cancel", "btn-secondary", () => {
      tr.remove();
      (row?.querySelector("button") || el("endPerson")).focus();
    });
    actions.append(createButton(count === null ? "End all sessions" : count === 1 ? "End the Session" : `End ${count} Sessions`, "btn-danger-solid", async () => {
      try {
        const { ended, chambersEnded = 0, chambersFailed = 0, unconfirmed = [], chambersNeedingManualCleanup = 0, manualCleanupInstructions = [] } = await apiFetch("/api/v1/sessions/end", { method: "POST", body: JSON.stringify({ person }) });
        tr.remove();
        el("endPerson").value = "";
        const parts = [ended ? `${person} is signed out.` : `${person} had no active session. Cutoff saved. Check the spelling.`];
        if (chambersEnded) parts.push(`${pluralise(chambersEnded, "active chamber")} destroyed.`);
        if (chambersFailed) parts.push(`${pluralise(chambersFailed, "chamber")} still unconfirmed. Check termination or quarantine with the provider. ${unconfirmed.join(", ")}`);
        if (chambersNeedingManualCleanup) parts.push(`${pluralise(chambersNeedingManualCleanup, "interrupted chamber")} had no upstream ID to destroy automatically; check Kasm/Docker manually${manualCleanupInstructions?.length ? ` (${manualCleanupInstructions.join("; ")})` : ""}.`);
        showToast(parts.join(" "), chambersFailed || chambersNeedingManualCleanup ? "warn" : "ok");
        await Promise.all([loadSessions(), loadChambers(), loadAudit()]);
        el("sessionsHeading").focus({ preventScroll: true });
      } catch (err) {
        showToast(`The sessions were not ended: ${err.message}`, "danger");
      }
    }), cancel);
    td.append(createParagraph(`${isMe ? "You are" : `${person} is`} signed out everywhere at once, and NineLives asks the provider to destroy every running chamber they launched or opened. Verify that streaming has stopped. They can sign in again as long as Entra ID allows it — for somebody who has left, disable the account there first.`, ""), actions);
    if (row) row.after(tr);
    else body.prepend(tr);
    cancel.focus();
  }

  // =========================================================================
  // SYSTEM: CONNECTIONS, WARNINGS AND SETTINGS
  // =========================================================================
  async function loadSystem() {
    if (!hasPerm("admin:system")) return true;
    const request = ++systemRequest;
    let system;
    try {
      system = await apiFetch("/api/v1/system");
      // A manual check can refresh the status while a previous poll is still in flight.
      if (request !== systemRequest) return true;
      noteListLoaded("system");
    } catch (err) {
      if (request !== systemRequest) return true;
      if (currentPrincipal) noteListProblem("system", "System status", err);
      return false;
    }

    const failing = system.connections.filter((c) => c.isEnabled && connectionEvidence(c, system.measuredAtUtc).problem);
    const { problem, freeBytes, databaseBytes } = system.storage;
    const isLow = typeof freeBytes === "number" && freeBytes < 1024 ** 3;
    setText("storageNotice", problem ? `NineLives cannot save anything. ${problem}` : `The disk with the database has only ${formatBytes(freeBytes)} left. When it is full, nobody can sign in.`);
    setVisible("storageNotice", Boolean(problem) || isLow);
    const emergency = system.emergencyUse;
    const count = (emergency?.pending || 0) + failing.length + system.sources.filter((source) => source.isQuiet).length + (problem || isLow ? 1 : 0);
    const words = Object.assign(document.createElement("span"), { className: "visually-hidden", textContent: count === 1 ? " problem" : " problems" });
    el("navSystemCount").replaceChildren(String(count), words);
    setVisible("navSystemCount", count > 0);

    el("connectionsBody").replaceChildren(...system.connections.map((c) => createConnectionRow(c, system.measuredAtUtc)));
    setVisible("sendTestMessageBtn", system.connections.some((c) => c.name === "Microsoft Teams" && c.isEnabled));
    el("sourcesBody").replaceChildren(...system.sources.map(createSourceRow));
    setVisible("sourcesDeck", system.sources.length > 0);
    el("warningsList").replaceChildren(...system.warnings.map((warning) => Object.assign(document.createElement("li"), { textContent: warning })));
    if (emergency && currentPrincipal && emergency.person.toLowerCase() !== currentPrincipal.email.toLowerCase()) {
      const acknowledge = createButton("Acknowledge sign-in", "btn-secondary", async () => {
        acknowledge.disabled = true;
        try {
          await apiFetch("/api/v1/system/emergency/" + encodeURIComponent(emergency.entryId) + "/acknowledge", { method: "POST" });
          showToast("Emergency sign-in acknowledged in the ledger.", "ok");
        } catch (err) {
          showToast(err.message, "danger");
        } finally {
          acknowledge.disabled = false;
          await loadSystem();
        }
      });
      el("warningsList").lastElementChild?.append(" ", acknowledge);
    }
    setVisible("warningsDeck", system.warnings.length > 0);
    const facts = [
      ["Version", system.commit ? `${system.version}, commit ${system.commit}` : system.version], ["Running since", formatMinute(system.startedAtUtc)],
      ...(typeof freeBytes === "number" ? [["Disk", `${formatBytes(freeBytes)} free, the database has ${formatBytes(databaseBytes)}`]] : []),
      ...system.settings.map((setting) => [setting.name, setting.value])
    ];
    const renderSettingRows = (tbodyId, rows) => {
      el(tbodyId).replaceChildren(...rows.map(([name, value]) => {
        const tr = document.createElement("tr");
        const th = document.createElement("th");
        th.scope = "row";
        th.textContent = name;
        tr.append(th, Object.assign(document.createElement("td"), { textContent: value }));
        return tr;
      }));
    };
    renderSettingRows("settingsBody", facts);
    const jobs = Array.isArray(system.jobs) ? system.jobs : [];
    setVisible("jobsDeck", jobs.length > 0);
    renderSettingRows("jobsBody", jobs.map((job) => [job.name, job.value]));
    const secrets = Array.isArray(system.secrets) ? system.secrets : [];
    setVisible("secretsDeck", secrets.length > 0);
    renderSettingRows("secretsBody", secrets.map((secret) => [secret.name, secret.value]));
    return true;
  }

  function connectionEvidence(connection, measuredAtUtc) {
    const success = Date.parse(connection.lastSuccessUtc) || 0;
    const failure = Date.parse(connection.lastFailureUtc) || 0;
    const checked = Date.parse(connection.lastCheckUtc) || 0;
    const now = Date.parse(measuredAtUtc);
    const fresh = (at) => at > 0 && at <= now && now - at <= 60 * 60 * 1000;
    const latestCheck = Boolean(connection.checkProblem) || (checked >= Math.max(success, failure) && fresh(checked));
    const problem = connection.checkProblem || connection.problem;
    const passed = !connection.hasUnresolvedOutage && (latestCheck || (fresh(success) && success > failure));
    return { problem, passed, latestCheck };
  }

  function createConnectionRow(connection, measuredAtUtc) {
    const tr = document.createElement("tr");
    const [name, state, last] = [1, 2, 3].map(() => document.createElement("td"));
    name.textContent = connection.name;
    last.textContent = connection.lastSuccessUtc ? formatMinute(connection.lastSuccessUtc).replace(" UTC", "") : "–";
    const { problem, passed, latestCheck } = connectionEvidence(connection, measuredAtUtc);
    if (!connection.isEnabled) {
      state.textContent = "Off";
      state.className = "muted";
    } else {
      if (problem) {
        const badge = Object.assign(document.createElement("span"), { className: "badge pill-danger", textContent: "Needs action" });
        state.append(badge, createCellNote(problem));
      } else {
        state.textContent = passed ? (latestCheck ? "Last check passed" : "Last request succeeded") : "Unknown";
      }
      if (latestCheck && connection.lastCheckUtc) state.append(createCellNote(`Checked ${formatMinute(connection.lastCheckUtc)}`));
      if (connection.checkProblem && connection.problem && connection.problem !== problem) state.append(createCellNote(connection.problem));
      if (!problem && connection.hasUnresolvedOutage) state.append(createCellNote("Recovery not confirmed for every host."));
      if (connection.lastFailureUtc) state.append(createCellNote(`Last failure ${formatMinute(connection.lastFailureUtc)}`));
    }
    tr.append(name, state, last);
    return tr;
  }

  /** A playbook that somebody has switched off looks the same as a quiet day. */
  function createSourceRow(source) {
    const tr = document.createElement("tr");
    const [name, state, last] = [1, 2, 3].map(() => document.createElement("td"));
    const kinds = { SampleUpload: "Emails and files", MicrosoftSentinel: "Incidents of Sentinel", Manual: "Text and links" };
    name.append(source.name, createCellNote(source.kind ? kinds[source.kind] || source.kind : "Has never brought a case"));
    last.textContent = source.newestUtc ? formatMinute(source.newestUtc).replace(" UTC", "") : "–";
    if (source.isQuiet) {
      const badge = Object.assign(document.createElement("span"), { className: "badge pill-warn", textContent: "Quiet" });
      state.append(badge, createCellNote("Nothing for three days. Check that the playbook is still on."));
    } else {
      state.textContent = source.lastWeek ? pluralise(source.lastWeek, "case") : "None";
      if (!source.lastWeek) state.className = "muted";
    }
    tr.append(name, state, last);
    return tr;
  }

  async function checkConnections() {
    try {
      const checks = await apiFetch("/api/v1/system/check", { method: "POST" });
      const firewallCheck = checks.find((check) => check.name === "Neko chamber firewall");
      if (firewallCheck) setNekoFirewallWarning(firewallCheck.problem || "");
      await loadSystem();
      const problems = checks.filter((check) => check.problem).length;
      if (!checks.length) showToast("No service is switched on, so there is nothing to check.", "info");
      else showToast(problems ? `${problems} of ${pluralise(checks.length, "connection")} ${problems === 1 ? "needs" : "need"} attention.` : `${pluralise(checks.length, "check")} passed.`, problems ? "warn" : "ok");
    } catch (err) {
      noteListProblem("system", "Live checks", err);
      showToast(`The connections could not be checked: ${err.message}`, "danger");
    }
  }

  async function sendTestMessage() {
    try {
      const { problem } = await apiFetch("/api/v1/system/test-message", { method: "POST" });
      await loadSystem();
      // The workflow answers before it has written to the channel
      showToast(problem ? `The message did not reach Teams. ${problem}` : "The workflow has taken the message. Check that it arrived in the channel.", problem ? "warn" : "ok");
    } catch (err) {
      showToast(`The message could not be sent: ${err.message}`, "danger");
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
        if (isOpen("cmdModal")) closeCommandPalette();
        else openCommandPalette();
      }
      return;
    }

    if (evt.key === "Escape") {
      // One layer at a time
      if (isOpen("cmdModal")) closeCommandPalette();
      else closeCaseDrawer();
      const wasInMenu = el("accountPopover").contains(document.activeElement);
      closeAccountPopover();
      if (wasInMenu) el("authPill").focus();
      return;
    }

    if (isOpen("cmdModal") && cmdItems.length > 0) {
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

  for (const link of document.querySelectorAll(".rail-link[data-nav-target]")) {
    link.addEventListener("click", (evt) => {
      // Another tab or window is up to the browser
      if (evt.metaKey || evt.ctrlKey || evt.shiftKey) return;
      evt.preventDefault();
      scrollToSection(link.dataset.navTarget);
    });
  }
  window.addEventListener("popstate", followAddress);
  window.addEventListener("hashchange", followAddress);

  for (const button of document.querySelectorAll("[data-leads-to]")) button.addEventListener("click", () => openList(button.dataset.leadsTo));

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
      applyCaseFilters();
    });
  });

  el("caseDrawerCloseBtn")?.addEventListener("click", closeCaseDrawer);
  el("caseDrawerBackdrop")?.addEventListener("click", closeCaseDrawer);

  el("refreshAllBtn")?.addEventListener("click", () => syncAllWorkspace(true));

  el("quickLaunchIntelBtn")?.addEventListener("click", () => {
    scrollToSection("cyberbroCard");
    el("quickIntelInput")?.focus();
  });

  el("quickLaunchUrlBtn")?.addEventListener("click", () => {
    scrollToSection("analystFormsGrid");
    el("caseTitle")?.focus();
  });

  // A browser opens a file that somebody drops next to a field, and a link as well. With a bad attachment, that would be here
  // on the computer of the analyst.
  const isEditable = (target) => target instanceof Element && target.closest("input:not([type=file]), textarea");
  let dropTimer = 0;
  document.addEventListener("dragover", (evt) => {
    const hasFiles = evt.dataTransfer.types.includes("Files");
    if (!hasFiles && isEditable(evt.target)) return;
    evt.preventDefault();
    const canTake = hasFiles && currentPrincipal && hasPerm("artifacts:analyze");
    evt.dataTransfer.dropEffect = canTake ? "copy" : "none";
    setVisible("dropHint", canTake);
    window.clearTimeout(dropTimer);
    dropTimer = window.setTimeout(() => setVisible("dropHint", false), 200);
  });
  document.addEventListener("drop", (evt) => {
    const { files } = evt.dataTransfer;
    if (!files.length && isEditable(evt.target)) return;
    evt.preventDefault();
    setVisible("dropHint", false);
    if (!files.length || !currentPrincipal || !hasPerm("artifacts:analyze")) return;
    if (files.length > 1) return showToast("Drop one file at a time.", "warn");
    if (activeDrawerCase) closeCaseDrawer();
    scrollToSection("sampleCard");
    el("sampleFile").files = files;
    el("sampleFile").dispatchEvent(new Event("input"));
    el("analyzeArtifactBtn").focus({ preventScroll: true });
    showToast(`${files[0].name} is chosen. Check File starts the check.`);
  });

  el("quickLaunchFileBtn")?.addEventListener("click", () => {
    scrollToSection("sampleCard");
    el("sampleFile")?.focus();
  });

  // A field that is out of sight must not stop the form
  const settleChamberTime = () => {
    if (!el("launchNeko").checked && !el("chamberTtl").validity.valid) el("chamberTtl").value = "15";
  };
  el("launchNeko").addEventListener("change", settleChamberTime);

  el("cyberbroHistoryBtn")?.addEventListener("click", () => openLivePreview("/history"));

  el("toggleLaunchChamberBtn")?.addEventListener("click", () => {
    const wrap = el("standaloneChamberFormWrap");
    if (!wrap) return;
    const isHidden = wrap.classList.contains("hidden");
    // The last launch was for another case
    if (isHidden) el("standaloneChamberForm").reset();
    showChamberForm(isHidden);
    if (isHidden) el("standaloneTargetUrl")?.focus();
  });

  el("cancelStandaloneChamberBtn")?.addEventListener("click", () => {
    showChamberForm(false);
    el("toggleLaunchChamberBtn").focus();
  });

  el("standaloneChamberForm")?.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    clearFieldErrors(evt.target);
    const btn = el("standaloneLaunchBtn");
    const caseId = (el("standaloneCaseId")?.value || "").trim() || WITHOUT_CASE;
    const targetUrl = (el("standaloneTargetUrl")?.value || "").trim() || null;
    const browserProfile = el("standaloneProfile")?.value || "Firefox";
    const ttlMinutes = Number(el("standaloneTtl")?.value) || 15;

    if (btn) [btn.disabled, btn.textContent] = [true, "Starting…"];
    try {
      const created = await apiFetch("/api/v1/chambers/launch", {
        method: "POST",
        body: JSON.stringify({ caseId, targetUrl, browserProfile, ttlMinutes })
      });
      setNekoFirewallWarning("");
      showToast(`${created.chamberId} is ready (${browserName(created.browserProfile)}).`, "ok");
      showChamberForm(false);
      el("toggleLaunchChamberBtn").focus({ preventScroll: true });
      await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
    } catch (err) {
      if (err?.code === "SandboxNotIsolated") setNekoFirewallWarning(err.message);
      const field = el(err.status === 404 ? "standaloneCaseId" : "standaloneTargetUrl");
      if ([400, 404].includes(err.status) && field.value) {
        showFieldError(field, err.message);
        field.focus();
      } else {
        showToast(`The chamber was not started: ${err.message}`, "danger");
      }
    } finally {
      if (btn) [btn.disabled, btn.textContent] = [false, "Launch"];
    }
  });

  el("startDemoBtn")?.addEventListener("click", () => {
    closeAccountPopover();
    setVisible("demoBanner", true);
    updateDemoUi(1);
    scrollToSection("overviewView");
  });

  el("closeDemoBtn")?.addEventListener("click", () => {
    setVisible("demoBanner", false);
  });

  el("demoNextBtn")?.addEventListener("click", async () => {
    if (demoStage === 1) {
      if (hasPerm("cases:create")) {
        // What somebody has begun to type is there again right after the tour has sent its own case
        const options = ["runPhishing", "runCyberbro", "launchNeko"];
        const begun = [NEW_CASE_FIELDS.map((id) => el(id).value), options.map((id) => el(id).checked)];
        el("caseTitle").value = "Demo: Suspected Credential Phishing Alert";
        el("targetUrl").value = "";
        el("rawInput").value = "Observed indicator hxxps://login-microsoft-verify[.]xyz/oauth?session=demo from 1.1.1.1 referencing CVE-2026-1337";
        el("runPhishing").checked = false;
        el("runCyberbro").checked = cyberbroEnabled;
        el("launchNeko").checked = false;
        settleChamberTime();
        el("caseForm").requestSubmit();
        NEW_CASE_FIELDS.forEach((id, i) => { el(id).value = begun[0][i]; });
        options.forEach((id, i) => { el(id).checked = begun[1][i]; });
      } else if (hasPerm("enrich:cyberbro")) {
        el("quickIntelInput").value = "1.1.1.1";
        el("quickIntelForm").requestSubmit();
      }
      updateDemoUi(cyberbroEnabled ? 2 : 3);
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
    summary.textContent = "Asking the services…";

    try {
      const report = await apiFetch("/api/v1/enrich/cyberbro", {
        method: "POST",
        body: JSON.stringify({ rawText })
      });

      lastAnalysisId = report.analysisId || null;
      const outcome = [`${report.maliciousEngineCount} malicious`, `${report.suspiciousEngineCount} suspicious`];
      if (report.unansweredEngines?.length) outcome.push(`no answer from ${report.unansweredEngines.map(engineLabel).join(", ")}`);
      if (report.skippedIndicatorCount) outcome.push(`${report.skippedIndicatorCount} omitted or unanswered`);

      renderSummaryCard("quickIntelSummary", {
        verdict: report.verdict,
        iocCount: (report.submittedIndicators || []).length,
        analysisId: report.analysisId || null,
        extraText: report.completed
          ? outcome.join(", ")
          : (report.errorMessage || "The lookup did not finish.")
      });

      if (report.analysisId) openLivePreview(`/results/${encodeURIComponent(report.analysisId)}`);
      await loadAudit();
    } catch (err) {
      renderCardMessage("quickIntelSummary", `The lookup failed: ${err.message}`, true);
    } finally {
      btn.disabled = false;
    }
  });

  el("copyTriageJsonBtn")?.addEventListener("click", () => {
    copyToClipboard(el("triageOutput")?.textContent || "", "Case JSON");
  });

  el("copySampleJsonBtn")?.addEventListener("click", () => {
    copyToClipboard(el("sampleOutput")?.textContent || "", "File JSON");
  });

  let caseSearchTimer = 0;
  el("caseFilter")?.addEventListener("input", () => {
    updateExportLink();
    window.clearTimeout(caseSearchTimer);
    caseSearchTimer = window.setTimeout(applyCaseFilters, 250);
  });
  for (const id of ["caseVerdictFilter", "caseStatusFilter", "caseAssigneeFilter", "caseSort", "caseFrom", "caseTo", "caseGroupCampaigns"]) {
    el(id)?.addEventListener("change", applyCaseFilters);
  }
  el("loadMoreCasesBtn")?.addEventListener("click", () => {
    casePageSize = Math.min(casePageSize + CASE_PAGE_SIZE, MAX_CASES_SHOWN);
    return loadCases();
  });
  el("showElsewhereBtn")?.addEventListener("click", () => searchCases(el("caseFilter").value.trim()));
  el("showUncheckedIcsBtn")?.addEventListener("click", () => {
    if (needsRecheckFilter === "ics") {
      needsRecheckFilter = "";
      el("caseStatusFilter").value = "active";
    } else {
      needsRecheckFilter = "ics";
      el("caseFilter").value = "";
      el("caseStatusFilter").value = "all";
      el("caseVerdictFilter").value = "all";
      el("caseAssigneeFilter").value = "all";
      el("caseFrom").value = "";
      el("caseTo").value = "";
    }
    return applyCaseFilters();
  });
  el("chamberStatusFilter")?.addEventListener("change", renderChambersTable);
  const applyAuditFilters = () => {
    if (currentWorkspace === "audit") rememberFilters();
    auditPageSize = AUDIT_PAGE_SIZE;
    return sayResult("auditPageInfo", loadAudit, () => cachedAuditEntries.length, "No matching audit entries.");
  };
  let auditSearchTimer = 0;
  el("auditFilter")?.addEventListener("input", () => {
    window.clearTimeout(auditSearchTimer);
    auditSearchTimer = window.setTimeout(applyAuditFilters, 250);
  });
  for (const id of ["auditOutcomeFilter", "auditFrom", "auditTo"]) el(id).addEventListener("change", applyAuditFilters);
  el("everyActorBtn").addEventListener("click", () => showActor(""));
  el("loadMoreAuditBtn")?.addEventListener("click", () => {
    auditPageSize = Math.min(auditPageSize * 2, MAX_AUDIT_SHOWN);
    return loadAudit();
  });
  el("rbacFilter")?.addEventListener("input", renderRbacMatrix);
  el("themeSelect").value = window.ninelivesTheme.chosen();
  el("themeSelect").addEventListener("change", (evt) => window.ninelivesTheme.choose(evt.target.value));
  for (const id of ["reportPeriod", "reportFrom", "reportTo"]) {
    el(id).addEventListener("change", () => {
      // The dates start with those that are shown
      if (id === "reportPeriod" && el(id).value === "own" && drawnReport) [el("reportFrom").value, el("reportTo").value] = [drawnReport.from, drawnReport.to];
      else if (id === "reportPeriod") [el("reportFrom").value, el("reportTo").value] = ["", ""];
      rememberFilters();
      loadReport();
    });
  }
  el("changesSeenBtn").addEventListener("click", () => {
    markSeen(caseChanges);
    el("workspaceTitle").focus({ preventScroll: true });
  });
  el("printReportBtn").addEventListener("click", () => window.print());
  el("selectAllCases").addEventListener("change", (evt) => selectCases(evt.target.checked ? cachedCases : []));
  el("clearSelectionBtn").addEventListener("click", () => {
    selectCases([]);
    el("selectAllCases").focus();
  });
  el("closeSelectionOutcome").append(...[["", "Choose a classification"], ...Object.entries(CLASSIFICATION_LABELS)].map(([value, textContent]) => Object.assign(document.createElement("option"), { value, textContent })));
  el("closeSelectionOutcome").addEventListener("change", describeClosing);
  el("closeSelectionFinding").addEventListener("input", rememberClosing);
  el("closeSelectionBtn").addEventListener("click", () => showCloseSelection(true));
  el("closeSelectionCancelBtn").addEventListener("click", () => showCloseSelection(false));
  el("closeSelectionForm").addEventListener("submit", (evt) => {
    evt.preventDefault();
    closeSelected();
  });
  el("selectionAssignee").addEventListener("input", refreshSelection);
  el("selectionBar").addEventListener("submit", (evt) => {
    evt.preventDefault();
    assignSelected();
  });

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
      setText("authError", `Sign-in failed: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  el("logoutBtn").addEventListener("click", async () => {
    isSigningOut = true;
    linkedCaseId = null;
    linkedCaseIdOwner = null;
    try {
      for (const key of Object.keys(window.sessionStorage)) {
        if (key.startsWith(draftPrefix())) window.sessionStorage.removeItem(key);
      }
    } catch { /* ignore storage restrictions */ }
    let providerUrl;
    let problem = "";
    try {
      providerUrl = (await apiFetch("/api/v1/auth/logout", { method: "POST" }))?.identityProviderLogoutUrl;
    } catch (err) {
      // A session that has ended already is fine. One that could not be ended is something that a person has to know.
      if (err.status !== 401) problem = err.message;
    } finally {
      isSigningOut = false;
      applyUnauthenticatedView(lastDevBootstrapEnabled);
      await loadAuthStatus();
      if (problem) setText("authError", problem);
      if (/^https?:\/\//i.test(providerUrl || "")) {
        el("providerSignOutLink").href = providerUrl;
        setVisible("providerSignOut", true);
      }
    }
  });

  // A download has no header that could name the person of the page, so ask before
  document.addEventListener("click", async (evt) => {
    const link = evt.target.closest?.('a[href^="/api/"]');
    if (!link) return;
    if (accountReload) return evt.preventDefault();
    if (!currentPrincipal || link.dataset.isChecked) return;
    evt.preventDefault();
    try { await apiFetch("/api/v1/auth/status"); } catch { /* The download says what is wrong */ }
    link.dataset.isChecked = "true";
    link.click();
    delete link.dataset.isChecked;
  });

  el("caseForm").addEventListener("input", keepNewCase);
  el("caseForm").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const out = el("triageOutput");
    const submitBtn = el("runTriageBtn");
    setVisible("triageOutputPanel", false);
    clearFieldErrors(evt.target);
    if (!el("targetUrl").value.trim() && !el("rawInput").value.trim()) {
      showFieldError(el("rawInput"), "Enter a link or a text.");
      el("rawInput").focus();
      return;
    }
    renderCardMessage("triageSummaryCard", "The checks are running…");
    if (submitBtn) submitBtn.disabled = true;
    const sent = NEW_CASE_FIELDS.map((id) => el(id).value);

    try {
      const [title, targetUrl, rawInput] = sent;
      const result = await apiFetch("/api/v1/cases", {
        method: "POST",
        body: JSON.stringify({
          title,
          targetUrl: targetUrl || null,
          rawInput: rawInput || null,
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

      // The next report starts empty, unless somebody has begun it in the meantime
      if (NEW_CASE_FIELDS.every((id, i) => el(id).value === sent[i])) for (const id of NEW_CASE_FIELDS) el(id).value = "";
      keepNewCase();

      const notStarted = result.detonationError;
      renderCaseSummary("triageSummaryCard", result, notStarted ? `The case is stored, but its chamber was not launched: ${notStarted}` : `Case ${result.caseId}`);
      focusResult("triageSummaryCard", submitBtn);
      out.textContent = JSON.stringify(result, null, 2);
      setVisible("triageOutputPanel", true);
      await Promise.all([loadCases(), loadChambers(), loadHealth(true), loadAudit()]);
    } catch (err) {
      if (err.status === 400 && /link/i.test(err.message) && el("targetUrl").value) {
        setVisible("triageSummaryCard", false);
        showFieldError(el("targetUrl"), err.message);
        el("targetUrl").focus();
      } else {
        renderCardMessage("triageSummaryCard", `The case was not created: ${err.message}`, true);
        submitBtn.disabled = false;
        submitBtn.focus();
      }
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
      showToast("The file is larger than 25 MiB.", "danger");
      return;
    }

    setVisible("sampleOutputPanel", false);
    renderCardMessage("sampleSummaryCard", `Analysing ${file.name}...`);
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
          password: el("samplePassword").value || null,
          runCyberbroHashLookup: el("sampleCyberbro").checked,
          runPhishingInspection: el("sampleInspect").checked
        })
      });

      el("samplePassword").value = "";

      // The case also has the inspected links and the attachments' indicators
      const opened = await apiFetch(`/api/v1/cases/${encodeURIComponent(result.caseId)}`);
      renderCaseSummary("sampleSummaryCard", opened, result.email
        ? `${titleOf(opened.title, opened.source)}${(result.attachments || []).length ? ` with ${pluralise(result.attachments.length, "attachment")}` : ""}`
        : `${result.detectedFileType}, ${formatBytes(result.sizeBytes)}`);
      focusResult("sampleSummaryCard", submitBtn);
      out.textContent = JSON.stringify(result, null, 2);
      setVisible("sampleOutputPanel", true);
      await Promise.all([loadCases(), loadAudit()]);
    } catch (err) {
      renderCardMessage("sampleSummaryCard", `The file was not checked: ${err.message}`, true);
      submitBtn.disabled = false;
      submitBtn.focus();
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  el("quarantineAllBtn").addEventListener("click", async (evt) => {
    if (!hasPerm("chambers:quarantine")) return;
    if (isAskingForAll) {
      isAskingForAll = false;
      return renderQuarantineAll();
    }
    // Others may have launched chambers since the last refresh, and the question names how many there are
    evt.currentTarget.setAttribute("aria-busy", "true");
    await loadChambers();
    el("quarantineAllBtn").removeAttribute("aria-busy");
    if (!cachedChambers.some((c) => c.status === "Running")) return showToast("No chamber is running any more.", "info");
    isAskingForAll = true;
    renderQuarantineAll();
    return el("quarantineAllWrap").querySelector("input").focus();
  });

  /** Those that the question was about. Whoever has started another one since then is asked about first. */
  async function quarantineAll(button, reason, asked) {
    if (button.getAttribute("aria-disabled") === "true") return;
    button.setAttribute("aria-disabled", "true");
    try {
      // Without a new list, the known ones are better than none
      const isCurrent = await loadChambers();
      const running = cachedChambers.filter((c) => c.status === "Running" && asked.includes(c.chamberId));
      if (!running.length) {
        showToast("None of these chambers is running any more.", "info");
        return;
      }

      // One that fails, for example because it has just expired, must not hide what happened to the others.
      const results = await Promise.allSettled(
        running.map((ch) =>
          apiFetch(`/api/v1/chambers/${encodeURIComponent(ch.chamberId)}/quarantine`, {
            method: "POST",
            body: JSON.stringify({ reason, terminateUpstreamSession: false })
          })
        )
      );
      const held = results.filter((r) => r.status === "fulfilled");
      const failed = running.filter((_, i) => results[i].status === "rejected").map((ch) => ch.chamberId);
      const warned = held.filter((r) => r.value.quarantineWarning).length;
      let message = `Quarantined ${held.length} of ${pluralise(running.length, "running chamber")}.`;
      if (failed.length) message += ` Not quarantined: ${failed.join(", ")}.`;
      if (warned) message += ` ${warned} may still be running, see the table.`;
      if (!isCurrent) message += " The list could not be refreshed, so there may be others.";
      await Promise.all([loadChambers(), loadHealth(true), loadAudit()]);
      const later = cachedChambers.filter((c) => c.status === "Running" && !asked.includes(c.chamberId)).length;
      if (later) message += ` ${later === 1 ? "Another one was" : `${later} others were`} started in the meantime.`;
      showToast(message, failed.length || warned || !isCurrent ? "danger" : "warn");
      isAskingForAll = later > 0;
      renderQuarantineAll();
      (later ? el("quarantineAllWrap").querySelector("input") : el("workspaceTitle")).focus({ preventScroll: true });
    } finally {
      button.removeAttribute("aria-disabled");
      updateQuarantineControls();
    }
  }

  el("changesDaysSelect")?.addEventListener("change", () => loadChanges());
  el("verifyAuditBtn")?.addEventListener("click", () => loadAudit(true));
  el("checkConnectionsBtn").addEventListener("click", async (evt) => {
    const button = evt.currentTarget;
    button.disabled = true;
    button.textContent = "Checking…";
    await checkConnections();
    button.disabled = false;
    button.textContent = "Check Connections";
  });

  el("sendTestMessageBtn").addEventListener("click", async (evt) => {
    const button = evt.currentTarget;
    button.disabled = true;
    await sendTestMessage();
    button.disabled = false;
  });

  // Incidents arrive from Sentinel at any time, so keep an open console current without reloading it.
  window.setInterval(() => {
    if (!currentPrincipal || document.visibilityState !== "visible") return;
    loadHealth(true);
    if (hasPerm("cases:read")) loadCases();
    if (hasPerm("admin:system")) loadSystem();
    if (hasPerm("chambers:read")) loadChambers();
    // Its latest entries stand next to numbers that go on
    if (hasPerm("audit:read") && currentWorkspace === "overview") loadAudit();
  }, REFRESH_INTERVAL_MS);
  window.setInterval(refreshCountdowns, 1000);

  loadAuthStatus();
})();
