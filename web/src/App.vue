<script setup lang="ts">
import { computed, provide, reactive, watchEffect } from 'vue'
import { useRoute } from 'vue-router'

import TitleBlock from './components/TitleBlock.vue'
import { I18N, translate, type I18n } from './i18n'
import { load, save, type KeyValue, type Preferences } from './preferences'
import { createSessionStore, SESSION } from './session'
import LoginView from './views/LoginView.vue'
import UnavailableView from './views/UnavailableView.vue'

function storage(): KeyValue | undefined {
  try {
    return window.localStorage
  } catch {
    return undefined
  }
}

const prefs = reactive<Preferences>(
  load(storage(), {
    languages: navigator.languages,
    prefersDark: window.matchMedia('(prefers-color-scheme: dark)').matches,
  }),
)

const i18n: I18n = {
  get locale() {
    return prefs.locale
  },
  t: (key, values) => translate(prefs.locale, key, values),
  number: (value) => new Intl.NumberFormat(prefs.locale).format(value),
  dateTime: (value) => new Intl.DateTimeFormat(prefs.locale, { dateStyle: 'medium', timeStyle: 'medium' }).format(new Date(value)),
  date: (value) => new Intl.DateTimeFormat(prefs.locale, { dateStyle: 'medium' }).format(new Date(value)),
}
provide(I18N, i18n)

// The sign-in and enrolment pages show whether or not someone is signed in.
const route = useRoute()
const standalone = computed(() => route.path === '/login' || route.path === '/enroll')

const session = createSessionStore()
provide(SESSION, session)
void session.refresh()

watchEffect(() => {
  const root = document.documentElement
  root.lang = prefs.locale
  root.dataset.theme = prefs.theme
  root.dataset.density = prefs.density
  save(storage(), { ...prefs })
})

// Paper is white: print with the day theme whatever is on screen.
window.addEventListener('beforeprint', () => (document.documentElement.dataset.theme = 'light'))
window.addEventListener('afterprint', () => (document.documentElement.dataset.theme = prefs.theme))
</script>

<template>
  <TitleBlock v-model:locale="prefs.locale" v-model:theme="prefs.theme" v-model:density="prefs.density" />
  <main class="sheet">
    <RouterView v-if="standalone || session.state.kind === 'authenticated'" />
    <LoginView v-else-if="session.state.kind === 'anonymous'" />
    <UnavailableView v-else-if="session.state.kind === 'unavailable'" :code="session.state.code" />
    <footer class="sheet-foot mono">
      <span>DRYDOCK</span>
    </footer>
  </main>
</template>
