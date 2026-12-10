<script setup lang="ts">
export type StatusLevel = 'good' | 'warning' | 'serious' | 'critical'

defineProps<{ level: StatusLevel }>()

const SHAPES: Record<StatusLevel, string> = {
  critical: 'M6 0l6 6-6 6-6-6z',
  serious: 'M6 0.5l6 11H0z',
  warning: 'M6 0a6 6 0 100 12A6 6 0 006 0z',
  good: 'M0 0h12v12H0z',
}
</script>

<template>
  <span class="status" :class="level">
    <svg viewBox="0 0 12 12" aria-hidden="true"><path :d="SHAPES[level]" /></svg>
    <slot />
  </span>
</template>
