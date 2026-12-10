<script setup lang="ts">
import type { Vulnerability } from '../api/client'
import { useI18n } from '../i18n'
import StatusMark, { type StatusLevel } from './StatusMark.vue'

defineProps<{ severity: Vulnerability['severity'] }>()
const { t } = useI18n()

const LEVEL: Record<Vulnerability['severity'], StatusLevel> = {
  critical: 'critical',
  high: 'serious',
  medium: 'warning',
  low: 'good',
  unknown: 'warning',
}
</script>

<template>
  <StatusMark :level="LEVEL[severity]">{{ t(`vuln.severity.${severity}`) }}</StatusMark>
</template>
