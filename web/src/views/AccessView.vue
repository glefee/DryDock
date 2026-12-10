<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import { ApiError, listUsers, revokeUserAccess, unblockUser, type User } from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { messageFor, useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'

const { t, number, dateTime } = useI18n()
const session = useSession()
const controller = new AbortController()

const users = ref<User[]>([])
const failure = ref<MessageKey>()
const busy = ref(false)

const ownId = computed(() => (session.state.kind === 'authenticated' ? session.state.session.userId : ''))

function report(error: unknown) {
  if (error instanceof DOMException && error.name === 'AbortError') return
  const code = error instanceof ApiError ? error.code : 'unexpected'
  if (code === 'unauthenticated') session.expire()
  failure.value = messageFor('error', code) ?? 'error.unexpected'
}

async function refresh() {
  try {
    users.value = await listUsers({ signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

async function run(action: () => Promise<undefined>) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    await action()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
  await refresh()
}

onBeforeUnmount(() => controller.abort())
if (session.can('admin')) void refresh()
</script>

<template>
  <section class="zone" aria-labelledby="access-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="access-title" class="zone-title"><TitleHint :hint="t('access.titleAbout')">{{ t('access.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('access.sub') }}</p>
    </div>

    <p v-if="!session.can('admin')" class="notice">{{ t('access.restricted') }}</p>

    <template v-else>
      <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="label">{{ t('access.person') }}</th>
              <th class="label">{{ t('access.lastLogin') }}</th>
              <th class="label end">{{ t('access.sessions') }}</th>
              <th class="label end">{{ t('access.tokens') }}</th>
              <th class="label">{{ t('access.state') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="user in users" :key="user.id">
              <td class="what">
                {{ user.name || user.email }}
                <span v-if="user.id === ownId" class="tag">{{ t('access.you') }}</span>
                <small class="mono">{{ user.email }}</small>
              </td>
              <td class="num nowrap">{{ user.lastLoginAt ? dateTime(user.lastLoginAt) : '—' }}</td>
              <td class="end num">{{ number(user.sessions) }}</td>
              <td class="end num">{{ number(user.tokens) }}</td>
              <td>
                <StatusMark :level="user.blocked ? 'critical' : 'good'">
                  {{ t(user.blocked ? 'access.blocked' : 'access.active') }}
                </StatusMark>
              </td>
              <td class="end">
                <div class="actions end">
                  <button
                    v-if="user.blocked"
                    class="action"
                    type="button"
                    :disabled="busy"
                    @click="run(() => unblockUser(user.id))"
                  >
                    {{ t('access.unblock') }}
                  </button>
                  <template v-else>
                    <button class="action" type="button" :disabled="busy" @click="run(() => revokeUserAccess(user.id, false))">
                      {{ t('access.revoke') }}
                    </button>
                    <button
                      v-if="user.id !== ownId"
                      class="action"
                      type="button"
                      :disabled="busy"
                      @click="run(() => revokeUserAccess(user.id, true))"
                    >
                      {{ t('access.block') }}
                    </button>
                  </template>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="list-note">{{ t('access.help') }}</p>
    </template>
  </section>
</template>
