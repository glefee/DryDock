<script setup lang="ts">
import { computed, onBeforeUnmount, provide, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

import { getAuthentication, getMail, getSettings, type Authentication, type MailSettings, type Settings } from '../api/client'
import type { StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'
import { settingsMenuKey } from '../settingsMenu'

interface Entry {
  to: string
  name: MessageKey
  sub?: boolean
  level?: StatusLevel
  status: string
  badge?: string
}

const { t } = useI18n()
const session = useSession()
const route = useRoute()
const controller = new AbortController()

const settings = ref<Settings>()
const auth = ref<Authentication>()
const mail = ref<MailSettings>()

async function load() {
  const [s, a, m] = await Promise.allSettled([
    getSettings({ signal: controller.signal }),
    getAuthentication({ signal: controller.signal }),
    getMail({ signal: controller.signal }),
  ])
  if (s.status === 'fulfilled') settings.value = s.value
  if (a.status === 'fulfilled') auth.value = a.value
  if (m.status === 'fulfilled') mail.value = m.value
}

function host(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

const general = computed<Entry[]>(() => [
  {
    to: '/settings/network',
    name: 'settings.outbound',
    level: settings.value?.webhookPrivateNetworks ? 'warning' : 'good',
    status: settings.value ? t(settings.value.webhookPrivateNetworks ? 'settings.menu.networkPrivate' : 'settings.menu.networkPublic') : '',
  },
  {
    to: '/settings/compliance',
    name: 'settings.target',
    level: settings.value ? 'good' : undefined,
    status: settings.value ? `${settings.value.complianceTarget} %` : '',
  },
])

const security = computed<Entry[]>(() => {
  const a = auth.value
  const methods: string[] = []
  if (a?.oidc.configured) methods.push(t('auth.oidc'))
  if (a?.ldap.configured) methods.push(t('auth.ldap'))
  if (a?.local.enabled) methods.push(t('auth.local'))
  const pending = a?.changes.filter((c) => c.outcome === 'pending').length ?? 0
  const m = mail.value
  return [
    {
      to: '/settings/authentication',
      name: 'settings.authentication',
      level: a ? 'good' : undefined,
      status: a ? [...methods, `${a.sessions.lifetimeHours} h / ${a.sessions.idleMinutes} min`].join(' · ') : '',
      badge: pending ? t('settings.menu.pending', { count: pending }) : undefined,
    },
    {
      to: '/settings/authentication/ldap',
      name: 'auth.ldap',
      sub: true,
      level: a ? (a.ldap.configured ? 'good' : 'warning') : undefined,
      status: a ? (a.ldap.configured && a.ldap.urls?.[0] ? host(a.ldap.urls[0]) : t('settings.menu.off')) : '',
    },
    {
      to: '/settings/mail',
      name: 'settings.mail',
      level: m ? (m.source === 'none' ? 'warning' : 'good') : undefined,
      status: m ? (m.source === 'none' ? t('settings.menu.mailNone') : `${m.host ?? ''}${m.source === 'environment' ? ' · ' + t('settings.menu.mailEnv') : ''}`) : '',
    },
  ]
})

provide(settingsMenuKey, () => void load())
watch(
  () => route.path,
  () => {
    if (session.can('admin')) void load()
  },
)
onBeforeUnmount(() => controller.abort())
if (session.can('admin')) void load()
</script>

<template>
  <p v-if="!session.can('admin')" class="notice">{{ t('settings.restricted') }}</p>
  <div v-else class="settings-layout">
    <nav class="settings-side" aria-labelledby="settings-side-title" data-testid="settings-menu">
      <h2 id="settings-side-title" class="label"><TitleHint :hint="t('settings.titleAbout')">{{ t('settings.title') }}</TitleHint></h2>
      <template v-for="group in [{ key: 'settings.menu.general', entries: general }, { key: 'settings.menu.security', entries: security }] as const" :key="group.key">
        <p class="settings-side-group label">{{ t(group.key) }}</p>
        <ul>
          <li v-for="entry in group.entries" :key="entry.to">
            <RouterLink
              :to="entry.to"
              :class="{ sub: entry.sub }"
              :aria-current="route.path === entry.to ? 'page' : undefined"
              :title="entry.status || undefined"
              :data-testid="`settings-menu-${entry.to.split('/').pop()}`"
            >
              <span class="settings-side-name">{{ t(entry.name) }}</span>
              <span v-if="entry.badge" class="settings-side-badge mono">{{ entry.badge }}</span>
              <span v-if="entry.level" class="settings-side-dot" :class="entry.level" aria-hidden="true"></span>
              <span class="settings-side-status visually-hidden">{{ entry.status }}</span>
            </RouterLink>
          </li>
        </ul>
      </template>
      <p class="settings-side-foot">{{ t('settings.menu.audit') }}</p>
    </nav>
    <div class="settings-content">
      <RouterView />
    </div>
  </div>
</template>
