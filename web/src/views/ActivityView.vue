<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'

import { ApiError, listAudit, verifyAudit, type AuditEntry, type AuditVerification } from '../api/client'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { messageFor, useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'

const PAGE = 50

const { t, dateTime } = useI18n()
const session = useSession()

const entries = ref<AuditEntry[]>([])
const loading = ref(false)
const exhausted = ref(false)
const failure = ref<MessageKey>()
const verification = ref<AuditVerification>()
const controller = new AbortController()

const LEVELS: Record<AuditEntry['outcome'], StatusLevel> = { success: 'good', denied: 'serious', failure: 'critical' }

function actionLabel(action: string): string {
  const key = messageFor('action', action)
  return key ? t(key) : action
}

function report(error: unknown) {
  if (error instanceof DOMException && error.name === 'AbortError') return
  const code = error instanceof ApiError ? error.code : 'unexpected'
  if (code === 'unauthenticated') session.expire()
  failure.value = messageFor('error', code) ?? 'error.unexpected'
}

async function loadMore() {
  loading.value = true
  failure.value = undefined
  try {
    const before = entries.value.at(-1)?.seq
    const page = await listAudit({ limit: PAGE, before }, { signal: controller.signal })
    entries.value.push(...page)
    exhausted.value = page.length < PAGE
  } catch (error) {
    report(error)
  } finally {
    loading.value = false
  }
}

async function verify() {
  failure.value = undefined
  try {
    verification.value = await verifyAudit({ signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

onBeforeUnmount(() => controller.abort())
if (session.can('operator')) void loadMore()
</script>

<template>
  <section class="zone" aria-labelledby="activity-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="activity-title" class="zone-title"><TitleHint :hint="t('activity.titleAbout')">{{ t('activity.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('activity.sub') }}</p>
    </div>

    <div class="toolbar">
      <div class="actions push">
        <RouterLink class="action" to="/activity/alerts">{{ t('activity.alerts') }}</RouterLink>
      </div>
    </div>

    <p v-if="!session.can('operator')" class="notice">{{ t('activity.restricted') }}</p>

    <template v-else>
      <div v-if="session.can('admin')" class="toolbar">
        <button class="action" type="button" @click="verify">{{ t('activity.verify') }}</button>
        <span v-if="verification" role="status" data-testid="verification">
          <StatusMark :level="verification.intact ? 'good' : 'critical'">
            {{
              verification.intact
                ? t('activity.intact', { count: verification.entries })
                : t('activity.broken', { seq: verification.brokenAt ?? 0 })
            }}
          </StatusMark>
        </span>
      </div>

      <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

      <div class="table-wrap">
        <table class="dense">
          <thead>
            <tr>
              <th class="label">{{ t('activity.when') }}</th>
              <th class="label">{{ t('activity.actor') }}</th>
              <th class="label">{{ t('activity.action') }}</th>
              <th class="label">{{ t('activity.target') }}</th>
              <th class="label">{{ t('activity.outcome') }}</th>
              <th class="label">{{ t('activity.source') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="entry in entries" :key="entry.seq" :title="entry.hash">
              <td class="num nowrap">{{ dateTime(entry.occurredAt) }}</td>
              <td>{{ entry.actor }}</td>
              <td>
                {{ actionLabel(entry.action) }}
                <small v-for="(value, key) in entry.detail" :key="key" class="detail mono">{{ key }}={{ value }}</small>
              </td>
              <td class="mono">{{ entry.target }}</td>
              <td>
                <StatusMark :level="LEVELS[entry.outcome]">{{ t(`outcome.${entry.outcome}`) }}</StatusMark>
              </td>
              <td class="mono">{{ entry.sourceIp }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <p v-if="!loading && entries.length === 0 && !failure" class="list-note">{{ t('activity.empty') }}</p>
      <button v-if="!exhausted && entries.length > 0" class="action more" type="button" :disabled="loading" @click="loadMore">
        {{ t('activity.more') }}
      </button>
    </template>
  </section>
</template>
