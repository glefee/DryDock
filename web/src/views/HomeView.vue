<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'

import { ApiError, getInfo, type Info } from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import { useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'

const { t, number } = useI18n()
const session = useSession()

type State = { kind: 'loading' } | { kind: 'ready'; info: Info } | { kind: 'failed'; reason: MessageKey }

const state = ref<State>({ kind: 'loading' })
let controller: AbortController | undefined

const KNOWN_ERRORS: Record<string, MessageKey> = {
  database_unavailable: 'error.database_unavailable',
  network: 'error.network',
}

async function refresh() {
  controller?.abort()
  controller = new AbortController()
  state.value = { kind: 'loading' }
  try {
    state.value = { kind: 'ready', info: await getInfo({ signal: controller.signal }) }
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') return
    const code = error instanceof ApiError ? error.code : ''
    if (code === 'unauthenticated') session.expire()
    state.value = { kind: 'failed', reason: KNOWN_ERRORS[code] ?? 'error.unexpected' }
  }
}

onBeforeUnmount(() => controller?.abort())
void refresh()
</script>

<template>
  <section class="zone" aria-labelledby="verdict" aria-live="polite">
    <h1 class="label">{{ t('home.eyebrow') }}</h1>

    <p v-if="state.kind === 'loading'" id="verdict" class="verdict">{{ t('home.loading') }}</p>

    <template v-else-if="state.kind === 'ready'">
      <p id="verdict" class="verdict">
        <StatusMark level="good" /> <strong>{{ t('home.up') }}</strong>
      </p>
    </template>

    <template v-else>
      <p id="verdict" class="verdict">
        <StatusMark level="critical" /> <strong>{{ t('home.down') }}</strong>
      </p>
      <p data-testid="reason">{{ t(state.reason) }}</p>
      <button class="action" type="button" @click="refresh">{{ t('home.retry') }}</button>
    </template>
  </section>

  <div v-if="state.kind === 'ready'" class="kpis three">
    <div class="kpi">
      <span class="label">{{ t('home.version') }}</span>
      <span class="kpi-value mono" data-testid="version">{{ state.info.version }}</span>
      <span class="kpi-context">{{ t('home.versionCtx') }}</span>
    </div>
    <div class="kpi">
      <span class="label">{{ t('home.schema') }}</span>
      <span class="kpi-value" data-testid="schema">{{ number(state.info.schemaVersion) }}</span>
      <span class="kpi-context">{{ t('home.schemaCtx', { count: state.info.schemaVersion }) }}</span>
    </div>
    <div class="kpi">
      <span class="label">{{ t('home.instance') }}</span>
      <span class="kpi-value mono small" data-testid="instance">{{ state.info.instanceId }}</span>
      <span class="kpi-context">{{ t('home.instanceCtx') }}</span>
    </div>
  </div>
</template>
