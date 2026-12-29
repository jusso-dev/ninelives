<script setup lang="ts">
import { computed, ref } from 'vue';
import { withBase } from 'vitepress';

interface PermissionRow {
  permission: string;
  category: string;
  description: string;
  endpoints: string;
  roles: string[];
}

const allRoles = [
  { id: 'SocViewer', short: 'Viewer', href: '/roles/soc-viewer', cls: 'nl-role-viewer' },
  { id: 'SocAnalyst', short: 'Analyst', href: '/roles/soc-analyst', cls: 'nl-role-analyst' },
  { id: 'DetonationOperator', short: 'Operator', href: '/roles/detonation-operator', cls: 'nl-role-operator' },
  { id: 'SoarAutomation', short: 'SOAR', href: '/roles/soar-automation', cls: 'nl-role-soar' },
  { id: 'PlatformAdmin', short: 'Admin', href: '/roles/platform-admin', cls: 'nl-role-admin' }
];

const rows: PermissionRow[] = [
  {
    permission: 'cases:read',
    category: 'Cases',
    description: 'Search and filter the case queue, open the Case Inspector, export reports/CSV/STIX, and view monthly Reports.',
    endpoints: 'GET /api/v1/cases, /queue, /export.csv, /workload, /changes, /{id}, /{id}/related, /{id}/reply, /{id}/same-email, /{id}/same-email/replies, /{id}/indicators, /{id}/export/report, /{id}/export/stix, GET /api/v1/reports/period, GET /api/v1/block-list',
    roles: ['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'cases:create',
    category: 'Cases',
    description: 'Create new investigation cases via Phishing & IoC Triage workbench or Guided Demo.',
    endpoints: 'POST /api/v1/cases (without chamber launch)',
    roles: ['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'cases:update',
    category: 'Cases',
    description: 'Take, assign, annotate, close and reopen cases (individually or in bulk), and change their severity.',
    endpoints: 'PATCH /api/v1/cases/{id}, POST /api/v1/cases/assign, POST /api/v1/cases/close, POST /api/v1/cases/{id}/same-email/close, GET /api/v1/cases/people',
    roles: ['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'cases:delete',
    category: 'Cases',
    description: 'Delete a single case with its evidence for good, for example a confidential file that was uploaded by mistake.',
    endpoints: 'POST /api/v1/cases/{id}/delete',
    roles: ['PlatformAdmin']
  },
  {
    permission: 'inspect:url',
    category: 'Triage',
    description: 'Run SSRF-guarded pre-flight URL redirect chain, TLS certificate, and punycode inspection.',
    endpoints: 'POST /api/v1/inspect/url',
    roles: ['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'enrich:cyberbro',
    category: 'Threat Intel',
    description: 'Enrich extracted IoCs via Cyberbro CTI sidecar and open the embedded RBAC-gated /cyberbro live preview.',
    endpoints: 'POST /api/v1/enrich/cyberbro, GET /cyberbro',
    roles: ['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'artifacts:analyze',
    category: 'Triage',
    description: 'Upload files (up to 25 MiB) for in-memory hashing, entropy scoring, 29 YARA rules, and IoC carving.',
    endpoints: 'POST /api/v1/artifacts/analyze',
    roles: ['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'chambers:read',
    category: 'Chambers',
    description: 'View active, quarantined, burned, and failed detonation chambers with remaining TTL countdowns.',
    endpoints: 'GET /api/v1/chambers, GET /api/v1/chambers/{id}',
    roles: ['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'chambers:launch',
    category: 'Chambers',
    description: 'Provision isolated Kasm Workspaces CE (or Neko) Firefox, Chromium, or Tor Browser sessions and extend running chambers.',
    endpoints: 'POST /api/v1/chambers/launch, POST /api/v1/chambers/{id}/extend, POST /api/v1/cases (with chamber)',
    roles: ['DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'chambers:access',
    category: 'Chambers',
    description: 'Mint short-lived AES-256-GCM chamber access tokens and connect interactively via KasmVNC / forward_auth.',
    endpoints: 'POST /api/v1/chambers/{id}/token, GET /api/v1/chambers/{id}/authorize',
    roles: ['DetonationOperator', 'PlatformAdmin']
  },
  {
    permission: 'chambers:burn',
    category: 'Chambers',
    description: 'Immediately terminate and destroy a running or quarantined browser sandbox ("Burn Life").',
    endpoints: 'POST /api/v1/chambers/{id}/burn',
    roles: ['DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'chambers:quarantine',
    category: 'Containment',
    description: 'Quarantine single or all running workspaces (423/403 analyst lockout) and release forensic holds.',
    endpoints: 'POST /api/v1/chambers/{id}/quarantine, /release',
    roles: ['PlatformAdmin']
  },
  {
    permission: 'audit:read',
    category: 'Audit',
    description: 'Read expandable SHA-256 hash-chained audit ledger, run Verify Ledger, and scrape /metrics (when auth-gated).',
    endpoints: 'GET /api/v1/audit, /verify, GET /metrics',
    roles: ['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'audit:export',
    category: 'Audit',
    description: 'Save the audit ledger as a table (CSV) or for another system (CEF). Leaves an entry in the ledger.',
    endpoints: 'GET /api/v1/audit/export.csv, /export/cef',
    roles: ['SocViewer', 'SocAnalyst', 'DetonationOperator', 'PlatformAdmin']
  },
  {
    permission: 'defender:hunt',
    category: 'Defender XDR',
    description: 'Search Defender XDR for devices, users and mailboxes that met a case\'s indicators.',
    endpoints: 'POST /api/v1/cases/{id}/defender/hunt, POST /api/v1/cases/{id}/defender/emails',
    roles: ['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'defender:block',
    category: 'Defender XDR',
    description: 'Block case indicators on every device managed by Defender for Endpoint, and take copies of a malicious email out of the mailboxes.',
    endpoints: 'GET /api/v1/cases/{id}/defender/block-options, POST /api/v1/cases/{id}/defender/block, POST /api/v1/cases/{id}/defender/unblock, POST /api/v1/cases/{id}/defender/emails/remove, POST /api/v1/cases/{id}/defender/emails/return',
    roles: ['PlatformAdmin']
  },
  {
    permission: 'sentinel:ingest',
    category: 'Sentinel SOAR',
    description: 'Invoke the Microsoft Sentinel Logic App incident ingestion webhook (or authenticate via HMAC-SHA256).',
    endpoints: 'POST /api/v1/sentinel/incidents/ingest',
    roles: ['SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'sentinel:writeback',
    category: 'Sentinel SOAR',
    description: 'Write sanitised Markdown case summaries and STIX 2.1 Threat Intelligence indicators back to Microsoft Sentinel.',
    endpoints: 'POST /api/v1/sentinel/cases/{id}/writeback',
    roles: ['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']
  },
  {
    permission: 'admin:audit_ship',
    category: 'Governance',
    description: 'Trigger on-demand shipping of hash-chained audit ledger batches to Azure Monitor DCR (NineLivesAudit_CL).',
    endpoints: 'POST /api/v1/audit/ship-sentinel',
    roles: ['PlatformAdmin']
  },
  {
    permission: 'admin:rbac_read',
    category: 'Governance',
    description: 'View the Enterprise RBAC & Entra ID Mapping Matrix, active sessions, configured keys/tokens, and mapped group GUIDs.',
    endpoints: 'GET /api/v1/rbac/matrix, GET /api/v1/rbac/keys, GET /api/v1/sessions',
    roles: ['PlatformAdmin']
  },
  {
    permission: 'admin:sessions',
    category: 'Governance',
    description: 'End all sessions of a person at once, invalidate their chamber tokens, and destroy their active chambers.',
    endpoints: 'POST /api/v1/sessions/end',
    roles: ['PlatformAdmin']
  },
  {
    permission: 'admin:system',
    category: 'Governance',
    description: 'See whether connections and Neko firewall rules work, inspect settings and case sources, and send a Teams test message.',
    endpoints: 'GET /api/v1/system, POST /api/v1/system/check, POST /api/v1/system/test-message',
    roles: ['PlatformAdmin']
  }
];

const query = ref('');
const selectedRole = ref<string>('all');

const filteredRows = computed(() => {
  const q = query.value.trim().toLowerCase();
  return rows.filter((row) => {
    if (selectedRole.value !== 'all' && !row.roles.includes(selectedRole.value)) {
      return false;
    }
    if (!q) return true;
    return `${row.permission} ${row.category} ${row.description} ${row.endpoints} ${row.roles.join(' ')}`
      .toLowerCase()
      .includes(q);
  });
});
</script>

<template>
  <div class="nl-matrix-card">
    <div class="nl-matrix-toolbar">
      <input
        v-model="query"
        type="search"
        class="nl-matrix-search"
        placeholder="Filter by permission, endpoint, or capability..."
        aria-label="Filter RBAC permissions"
      />
      <div class="nl-matrix-filter-group">
        <button
          type="button"
          class="nl-matrix-filter-btn"
          :class="{ 'is-active': selectedRole === 'all' }"
          @click="selectedRole = 'all'"
        >
          All ({{ rows.length }})
        </button>
        <button
          v-for="role in allRoles"
          :key="role.id"
          type="button"
          class="nl-matrix-filter-btn"
          :class="{ 'is-active': selectedRole === role.id }"
          @click="selectedRole = role.id"
        >
          {{ role.short }}
        </button>
      </div>
    </div>

    <div class="nl-matrix-table-wrap">
      <table class="nl-matrix-table">
        <thead>
          <tr>
            <th>Permission</th>
            <th>Capability &amp; Endpoints</th>
            <th v-for="role in allRoles" :key="role.id" class="nl-center">
              <a :href="withBase(role.href)" :class="['nl-role-pill', role.cls]">{{ role.short }}</a>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in filteredRows" :key="row.permission">
            <td>
              <span class="nl-perm-chip">{{ row.permission }}</span>
            </td>
            <td>
              <div style="font-weight: 500; color: var(--vp-c-text-1)">{{ row.description }}</div>
              <div style="font-size: 0.76rem; color: var(--vp-c-text-3); font-family: var(--vp-font-family-mono); margin-top: 0.15rem">
                {{ row.endpoints }}
              </div>
            </td>
            <td v-for="role in allRoles" :key="role.id" class="nl-center">
              <span v-if="row.roles.includes(role.id)" class="nl-check-yes" title="Granted">✓</span>
              <span v-else class="nl-check-no" title="Denied (HTTP 403)">—</span>
            </td>
          </tr>
          <tr v-if="!filteredRows.length">
            <td colspan="7" style="text-align: center; color: var(--vp-c-text-3); padding: 1.2rem">
              No permissions match "{{ query }}".
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
