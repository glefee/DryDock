<script setup lang="ts">
import type { Job } from '../api/client'
import { messageFor, useI18n } from '../i18n'
import StatusMark, { type StatusLevel } from './StatusMark.vue'

defineProps<{ job: Job }>()
const { t } = useI18n()

const LEVEL: Record<Job['status'], StatusLevel> = {
  queued: 'warning',
  running: 'warning',
  succeeded: 'good',
  failed: 'critical',
  cancelled: 'serious',
}
</script>

<template>
  <StatusMark :level="LEVEL[job.status]">{{ t(`job.status.${job.status}`) }}</StatusMark>
  <template v-if="job.status === 'failed'"> — {{ t(messageFor('job.error', job.error) ?? 'job.error.failed') }}</template>
</template>
