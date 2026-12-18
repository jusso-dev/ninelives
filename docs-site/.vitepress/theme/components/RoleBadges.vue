<script setup lang="ts">
import { withBase } from 'vitepress';

defineProps<{
  roles?: string[];
  permissions?: string[];
  label?: string;
}>();

const roleMeta: Record<string, { cls: string; href: string }> = {
  SocViewer: { cls: 'nl-role-viewer', href: '/roles/soc-viewer' },
  SocAnalyst: { cls: 'nl-role-analyst', href: '/roles/soc-analyst' },
  DetonationOperator: { cls: 'nl-role-operator', href: '/roles/detonation-operator' },
  SoarAutomation: { cls: 'nl-role-soar', href: '/roles/soar-automation' },
  PlatformAdmin: { cls: 'nl-role-admin', href: '/roles/platform-admin' }
};
</script>

<template>
  <div class="nl-badge-strip">
    <span v-if="roles && roles.length" class="nl-badge-label">{{ label || 'Allowed Roles:' }}</span>
    <a
      v-for="role in roles || []"
      :key="role"
      :href="withBase(roleMeta[role]?.href || '/roles/')"
      :class="['nl-role-pill', roleMeta[role]?.cls || 'nl-role-viewer']"
    >
      {{ role }}
    </a>
    <template v-if="permissions && permissions.length">
      <span class="nl-badge-label" style="margin-left: 0.4rem">Permissions:</span>
      <span v-for="perm in permissions" :key="perm" class="nl-perm-chip">{{ perm }}</span>
    </template>
  </div>
</template>
