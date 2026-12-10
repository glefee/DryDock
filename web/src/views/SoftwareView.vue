<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { searchSoftware, type SoftwareHit } from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'

const { t } = useI18n()
const { failure, report } = useFailure()
const route = useRoute()
const router = useRouter()
const controller = new AbortController()

const query = ref(typeof route.query.q === 'string' ? route.query.q : '')
const hits = ref<SoftwareHit[]>()
const asked = ref('')
const busy = ref(false)

async function search() {
  const text = query.value.trim()
  if (busy.value || text.length < 2) return
  busy.value = true
  failure.value = undefined
  try {
    hits.value = await searchSoftware(text, { signal: controller.signal })
    asked.value = text
    // The address holds the search: it can be shared and reloaded.
    await router.replace({ query: { q: text } })
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

onBeforeUnmount(() => controller.abort())
if (query.value.trim().length >= 2) void search()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/inventory">{{ t('nav.inventory') }}</RouterLink></div>
  </div>

  <section class="zone" aria-labelledby="search-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="search-title" class="zone-title"><TitleHint :hint="t('soft.search.titleAbout')">{{ t('soft.search.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('soft.search.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <form class="form" @submit.prevent="search">
      <div class="field-row">
        <div class="field">
          <label class="label" for="software-query">{{ t('soft.search.label') }}</label>
          <input id="software-query" v-model="query" type="search" minlength="2" maxlength="100" autocomplete="off" placeholder="nginx" required />
          <div class="hint">{{ t('soft.search.hint') }}</div>
        </div>
      </div>
      <div class="actions spaced">
        <button class="action primary" type="submit" :disabled="busy || query.trim().length < 2">{{ t('soft.search.run') }}</button>
      </div>
    </form>
  </section>

  <section v-if="hits" class="zone" aria-labelledby="hits-title">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="hits-title" class="zone-title">{{ t('soft.search.results', { query: asked }) }}</h2>
      <p class="zone-sub" data-testid="hit-count">{{ t('soft.search.count', { count: hits.length }) }}</p>
    </div>
    <div v-if="hits.length > 0" class="table-wrap">
      <table data-testid="hits">
        <thead>
          <tr>
            <th class="label">{{ t('soft.search.kind') }}</th>
            <th class="label">{{ t('soft.name') }}</th>
            <th class="label">{{ t('soft.version') }}</th>
            <th class="label">{{ t('soft.search.machine') }}</th>
            <th class="label">{{ t('inv.status') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(hit, index) in hits" :key="index">
            <td>{{ t(`soft.kind.${hit.kind}`) }}</td>
            <td class="what">
              {{ hit.name }}
              <div v-if="hit.image" class="mono small">{{ t('soft.search.inImage', { image: hit.image }) }}</div>
            </td>
            <td class="mono">{{ hit.version }}</td>
            <td>
              <RouterLink :to="`/inventory/${hit.machine.id}`" class="mono">{{ hit.machine.name }}</RouterLink>
            </td>
            <td>
              <StatusMark v-if="hit.running" level="good">{{ t('soft.running') }}</StatusMark>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="list-note">{{ t('soft.search.none') }}</p>
    <p v-if="hits.length >= 500" class="hint">{{ t('soft.truncated', { count: 500 }) }}</p>
  </section>
</template>
