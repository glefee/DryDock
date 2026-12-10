<script setup lang="ts">
import { computed, ref } from 'vue'

import { logout } from '../api/client'
import { useI18n, type Locale } from '../i18n'
import type { Density, Theme } from '../preferences'
import { SECTIONS } from '../sections'
import { useSession } from '../session'
import CommandPalette from './CommandPalette.vue'
import SegmentedControl from './SegmentedControl.vue'

const locale = defineModel<Locale>('locale', { required: true })
const theme = defineModel<Theme>('theme', { required: true })
const density = defineModel<Density>('density', { required: true })

const { t } = useI18n()
const session = useSession()
const palette = ref<InstanceType<typeof CommandPalette>>()

const locales = [
  { value: 'fr-FR', label: 'FR' },
  { value: 'en-GB', label: 'EN' },
] as const
const themes = computed(() => [
  { value: 'light' as const, label: t('tools.light') },
  { value: 'dark' as const, label: t('tools.dark') },
])
const densities = computed(() => [
  { value: 'comfortable' as const, label: t('tools.comfortable') },
  { value: 'compact' as const, label: t('tools.compact') },
])

async function signOut() {
  try {
    await logout()
  } finally {
    window.location.assign('/')
  }
}
</script>

<template>
  <header class="titleblock">
    <div class="tb-top">
      <RouterLink class="brand" to="/" aria-label="Drydock">
        <svg viewBox="0 0 30 30" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
          <path d="M2 4v22h26V4" stroke-linecap="square" />
          <path d="M7 9h16l-2.5 9h-11z" fill="currentColor" stroke-linejoin="round" />
          <path d="M10 22.5h2.5M17.5 22.5H20" stroke-width="3" />
        </svg>
        <span class="brand-name">Drydock</span>
      </RouterLink>

      <button
        class="command"
        type="button"
        aria-haspopup="dialog"
        :disabled="session.state.kind !== 'authenticated'"
        data-testid="palette-open"
        @click="palette?.open()"
      >
        <span>{{ t('tools.command') }}</span>
        <span><kbd>Ctrl</kbd> <kbd>K</kbd></span>
      </button>

    <div v-if="session.state.kind === 'authenticated'" class="account">
      <RouterLink
        to="/account/factors"
        class="account-who"
        :title="t('account.factors')"
        :aria-label="t('account.signedInAs', { name: session.state.session.name, role: t(`role.${session.state.session.role}`) })"
      >
        <span data-testid="account-name">{{ session.state.session.name || session.state.session.email }}</span>
        <span class="tag" data-testid="account-role">{{ t(`role.${session.state.session.role}`) }}</span>
      </RouterLink>
      <RouterLink v-if="session.can('admin')" to="/access">{{ t('account.access') }}</RouterLink>
      <RouterLink v-if="session.can('admin')" to="/settings">{{ t('account.settings') }}</RouterLink>
      <RouterLink to="/account/tokens">{{ t('account.tokens') }}</RouterLink>
      <button type="button" @click="signOut">{{ t('account.logout') }}</button>
    </div>

      <div class="tools">
        <SegmentedControl v-model="locale" :label="t('tools.lang')" :options="locales" />
        <SegmentedControl v-model="theme" :label="t('tools.theme')" :options="themes" />
        <SegmentedControl id="density" v-model="density" :label="t('tools.density')" :options="densities" />
      </div>
    </div>

    <nav class="nav" :aria-label="t('nav.aria')">
      <template v-for="(section, index) in SECTIONS" :key="section.path">
        <a v-if="section.href" :href="section.href(locale)">
          <span class="mono">{{ String(index + 1).padStart(2, '0') }}</span>
          <span>{{ t(section.label) }}</span>
        </a>
        <RouterLink v-else :to="section.path">
          <span class="mono">{{ String(index + 1).padStart(2, '0') }}</span>
          <span>{{ t(section.label) }}</span>
        </RouterLink>
      </template>
</nav>
    <CommandPalette v-if="session.state.kind === 'authenticated'" ref="palette" />
  </header>
</template>
