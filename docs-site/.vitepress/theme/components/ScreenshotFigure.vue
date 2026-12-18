<script setup lang="ts">
import { withBase } from 'vitepress';

defineProps<{
  src: string;
  alt: string;
  title: string;
  caption?: string;
  roles?: string[];
}>();

const roleClass: Record<string, string> = {
  Unauthenticated: 'nl-role-viewer',
  SocViewer: 'nl-role-viewer',
  SocAnalyst: 'nl-role-analyst',
  DetonationOperator: 'nl-role-operator',
  SoarAutomation: 'nl-role-soar',
  PlatformAdmin: 'nl-role-admin',
  'All Authenticated': 'nl-role-analyst'
};
</script>

<template>
  <figure class="nl-screenshot-figure">
    <div class="nl-screenshot-header">
      <span class="nl-screenshot-title">{{ title }}</span>
      <div v-if="roles && roles.length" style="display: flex; gap: 0.3rem; flex-wrap: wrap">
        <span
          v-for="role in roles"
          :key="role"
          :class="['nl-role-pill', roleClass[role] || 'nl-role-viewer']"
        >
          {{ role }}
        </span>
      </div>
    </div>
    <div class="nl-screenshot-img-wrap">
      <img :src="withBase(src)" :alt="alt" class="nl-screenshot-img" loading="lazy" />
    </div>
    <figcaption v-if="caption" class="nl-screenshot-caption">
      {{ caption }}
    </figcaption>
  </figure>
</template>
