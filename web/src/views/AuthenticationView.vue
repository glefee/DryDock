<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import {
  ApiError,
  createLocalUser,
  decideAuthChange,
  deleteLocalUser,
  getAuthentication,
  resetLocalUser,
  setLocalAccounts,
  setLocalUserRole,
  setSessionPolicy,
  unlockLocalUser,
  type AuthChange,
  type AuthChangeResult,
  type Authentication,
  type LocalUser,
  type Role,
  type SessionPolicy,
} from '../api/client'
import StatusMark, { type StatusLevel } from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n, type MessageKey } from '../i18n'
import { useSession } from '../session'
import { useSettingsMenu } from '../settingsMenu'

const refreshMenu = useSettingsMenu()
const { t, dateTime } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const ROLES: Role[] = ['viewer', 'operator', 'admin']
const reauth = `/auth/login?fresh=1&return=${encodeURIComponent('/settings/authentication')}`

const view = ref<Authentication>()
const busy = ref(false)
const link = ref<{ url: string; username: string }>()
const applied = ref<MessageKey>()
const draft = ref({ name: '', username: '', email: '', role: 'viewer' as Role, directory: false })
const policy = ref<SessionPolicy>({ lifetimeHours: 8, idleMinutes: 30 })
const policyChanged = computed(
  () => !!view.value && (policy.value.lifetimeHours !== view.value.sessions.lifetimeHours || policy.value.idleMinutes !== view.value.sessions.idleMinutes),
)
const policyValid = computed(() => {
  const { lifetimeHours: h, idleMinutes: m } = policy.value
  return Number.isInteger(h) && h >= 1 && h <= 12 && Number.isInteger(m) && m >= 5 && m <= 120
})

const pending = computed(() => view.value?.changes.filter((c) => c.outcome === 'pending') ?? [])
const history = computed(() => view.value?.changes.filter((c) => c.outcome !== 'pending') ?? [])
const activeMethods = computed(() => {
  const list: MessageKey[] = []
  if (view.value?.oidc.configured) list.push('auth.oidc')
  if (view.value?.ldap.configured) list.push('auth.ldap')
  if (view.value?.local.enabled) list.push('auth.local')
  return list
})
const needsReauth = computed(() => failure.value === 'error.recent_login_required')

async function load() {
  try {
    view.value = await getAuthentication({ signal: controller.signal })
    policy.value = { ...view.value.sessions }
  } catch (error) {
    report(error)
  }
}

// run sends a change, then shows whether it applied or waits for approval.
async function run(change: () => Promise<AuthChangeResult | undefined>, username = '') {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  applied.value = undefined
  link.value = undefined
  try {
    const result = await change()
    if (result?.link) link.value = { url: result.link, username: result.change.target || username }
    if (result) applied.value = result.change.outcome === 'pending' ? 'auth.proposed' : 'auth.applied'
    await load()
    refreshMenu()
  } catch (error) {
    if (error instanceof ApiError && error.code === 'conflict') failure.value = 'auth.error.username_taken'
    else report(error)
  } finally {
    busy.value = false
  }
}

function create() {
  const { name, username, email, role } = draft.value
  const directory = draft.value.directory || !view.value?.local.enabled
  void run(async () => {
    const result = await createLocalUser({ name, username, email: email || undefined, role, directory }, { signal: controller.signal })
    draft.value = { name: '', username: '', email: '', role: 'viewer', directory: false }
    return result
  }, username)
}

function confirmDelete(user: LocalUser) {
  if (window.confirm(t('auth.user.deleteConfirm', { username: user.username }))) {
    void run(() => deleteLocalUser(user.id, { signal: controller.signal }))
  }
}

function userState(user: LocalUser): { level: StatusLevel; key: MessageKey } {
  switch (user.state) {
    case 'active':
      return { level: 'good', key: 'auth.user.state.active' }
    case 'invited':
      return { level: 'warning', key: 'auth.user.state.invited' }
    case 'locked':
      return { level: 'critical', key: 'auth.user.state.locked' }
    default:
      return { level: 'serious', key: 'auth.user.state.blocked' }
  }
}

function changeTitle(c: AuthChange): string {
  const role = c.role ? t(`role.${c.role}`) : ''
  switch (c.action) {
    case 'local_accounts':
      return t(c.enabled ? 'auth.change.enable' : 'auth.change.disable')
    case 'user.create':
      return t('auth.change.create', { username: c.target, role })
    case 'user.reset':
      return t('auth.change.reset', { username: c.target })
    case 'user.role':
      return t('auth.change.role', { username: c.target, role })
    case 'mail.server':
      return t('auth.change.mail')
    case 'mail.remove':
      return t('auth.change.mailRemove')
    case 'ldap.server':
      return t('auth.change.ldap')
    case 'ldap.remove':
      return t('auth.change.ldapRemove')
    case 'sessions.policy':
      return t('auth.change.sessions', { hours: c.sessions?.lifetimeHours ?? 0, minutes: c.sessions?.idleMinutes ?? 0 })
    default:
      return t('auth.change.delete', { username: c.target })
  }
}

async function copyLink() {
  if (link.value) await navigator.clipboard.writeText(link.value.url).catch(() => undefined)
}

onBeforeUnmount(() => controller.abort())
if (session.can('admin')) void load()
</script>

<template>
  <section class="zone" aria-labelledby="auth-title">
    <div class="zone-head">
      <span class="zone-ref">C1</span>
      <h1 id="auth-title" class="zone-title"><TitleHint :hint="t('auth.titleAbout')">{{ t('auth.title') }}</TitleHint></h1>
    </div>
    <p v-if="!session.can('admin')" class="notice">{{ t('auth.restricted') }}</p>
    <p v-if="failure" class="notice" role="alert">
      <StatusMark level="critical" /> {{ t(needsReauth ? 'auth.error.reauth' : failure) }}
      <a v-if="needsReauth" :href="reauth" data-testid="auth-reauth">{{ t('remedy.reauth') }}</a>
    </p>
    <p v-if="applied" class="notice" role="status" data-testid="auth-applied">
      <StatusMark :level="applied === 'auth.proposed' ? 'warning' : 'good'" /> {{ t(applied) }}
    </p>

    <div v-if="link" class="auth-link" role="region" aria-labelledby="link-title" data-testid="auth-link">
      <h3 id="link-title">{{ t('auth.link.title', { username: link.username }) }}</h3>
      <code>{{ link.url }}</code>
      <p class="hint">{{ t('auth.link.hint') }}</p>
      <div class="actions">
        <button class="action" type="button" @click="copyLink">{{ t('auth.link.copy') }}</button>
        <button class="action" type="button" @click="link = undefined">{{ t('auth.link.done') }}</button>
      </div>
    </div>

    <template v-if="view">
      <div
        v-for="c in pending"
        :key="c.id"
        class="auth-pending"
        role="region"
        :aria-label="changeTitle(c)"
        data-testid="auth-pending"
      >
        <h3><StatusMark level="warning" /> {{ t('auth.pending.title', { change: changeTitle(c) }) }}</h3>
        <p class="hint">{{ t('auth.pending.by', { who: c.proposer, when: dateTime(c.proposedAt), expires: dateTime(c.expiresAt) }) }}</p>
        <div class="actions">
          <button v-if="!c.mine" class="action primary" type="button" :disabled="busy" @click="run(() => decideAuthChange(c.id, true))">
            {{ t('auth.pending.approve') }}
          </button>
          <button class="action" type="button" :disabled="busy" @click="run(() => decideAuthChange(c.id, false))">
            {{ t(c.mine ? 'auth.pending.withdraw' : 'auth.pending.reject') }}
          </button>
          <span v-if="c.mine" class="hint">{{ t('auth.pending.mine') }}</span>
        </div>
      </div>

      <div v-if="!view.fourEyes" class="auth-pending solo" role="note" aria-labelledby="solo-title" data-testid="auth-solo">
        <h3 id="solo-title"><StatusMark level="warning" /> {{ t('auth.solo.title') }}</h3>
        <p class="hint">{{ t('auth.solo.text') }}</p>
        <ul class="auth-checks">
          <li><StatusMark level="good">{{ t('auth.solo.reauth') }}</StatusMark></li>
          <li><StatusMark level="good">{{ t('auth.solo.lockout') }}</StatusMark></li>
          <li><StatusMark level="good">{{ t('auth.solo.audit') }}</StatusMark></li>
          <li><StatusMark level="good">{{ t('auth.solo.recover') }}</StatusMark></li>
        </ul>
        <p class="auth-note">{{ t('auth.solo.note') }}</p>
      </div>

      <div class="auth-summary">
        <div>
          <span class="label"><TitleHint :hint="t('auth.summary.methodsAbout')">{{ t('auth.summary.methods') }}</TitleHint></span>
          <strong data-testid="auth-methods">
            <template v-if="activeMethods.length">
              <StatusMark level="good">{{ activeMethods.map((key) => t(key)).join(' · ') }}</StatusMark>
            </template>
            <template v-else><StatusMark level="critical">{{ t('auth.summary.none') }}</StatusMark></template>
          </strong>
        </div>
        <div>
          <span class="label"><TitleHint :hint="t('auth.summary.fourEyesAbout')">{{ t('auth.summary.fourEyes') }}</TitleHint></span>
          <strong data-testid="auth-four-eyes">
            <StatusMark :level="view.fourEyes ? 'good' : 'warning'">{{ t(view.fourEyes ? 'auth.summary.required' : 'auth.summary.solo') }}</StatusMark>
          </strong>
          <span class="hint">{{ t('auth.summary.administrators', { count: view.administrators }) }}</span>
        </div>
        <div>
          <span class="label"><TitleHint :hint="t('auth.summary.recoveryAbout')">{{ t('auth.summary.recovery') }}</TitleHint></span>
          <strong><code>drydock auth recover</code></strong>
          <span class="hint">{{ t('auth.summary.recoveryHint') }}</span>
        </div>
      </div>

      <div class="auth-methods">
        <article class="auth-method" :class="{ active: view.oidc.configured }" aria-labelledby="m-oidc">
          <h3 id="m-oidc">
            <TitleHint :hint="t('auth.oidcAbout')">{{ t('auth.oidc') }}</TitleHint>
            <span class="auth-state">
              <StatusMark :level="view.oidc.configured ? 'good' : 'warning'">{{ t(view.oidc.configured ? 'auth.on' : 'auth.notConfigured') }}</StatusMark>
            </span>
          </h3>
          <p class="auth-lock">{{ t('auth.oidcLock') }}</p>
        </article>

        <article class="auth-method" :class="{ active: view.ldap.configured }" aria-labelledby="m-ldap" data-testid="auth-ldap">
          <h3 id="m-ldap">
            <TitleHint :hint="t('auth.ldapAbout')">{{ t('auth.ldap') }}</TitleHint>
            <span class="auth-state">
              <StatusMark :level="view.ldap.configured ? 'good' : 'warning'">{{ t(view.ldap.configured ? 'auth.ldapOn' : 'auth.ldapOff') }}</StatusMark>
            </span>
          </h3>
          <dl class="auth-facts">
            <dt>{{ t('auth.facts.server') }}</dt>
            <dd><code>{{ view.ldap.urls?.[0] ?? '—' }}</code></dd>
            <dt>{{ t('auth.facts.encryption') }}</dt>
            <dd>{{ t('auth.facts.encryptionValue') }}</dd>
            <dt>{{ t('auth.facts.factor') }}</dt>
            <dd>{{ t('auth.facts.ldapFactorValue') }}</dd>
          </dl>
          <div class="actions">
            <RouterLink class="action" to="/settings/authentication/ldap" data-testid="auth-ldap-open">
              {{ t(view.ldap.configured ? 'auth.ldapEdit' : 'auth.ldapSetUp') }}
            </RouterLink>
          </div>
        </article>

        <article class="auth-method" :class="{ active: view.local.enabled }" aria-labelledby="m-local" data-testid="auth-local">
          <h3 id="m-local">
            <TitleHint :hint="t('auth.localAbout')">{{ t('auth.local') }}</TitleHint>
            <span class="auth-state">
              <StatusMark :level="view.local.enabled ? 'good' : 'warning'">{{ t(view.local.enabled ? 'auth.localOn' : 'auth.off') }}</StatusMark>
            </span>
          </h3>
          <dl class="auth-facts">
            <dt>{{ t('auth.facts.password') }}</dt>
            <dd>{{ t('auth.facts.passwordValue') }}</dd>
            <dt>{{ t('auth.facts.factor') }}</dt>
            <dd>{{ t('auth.facts.factorValue') }}</dd>
            <dt>{{ t('auth.facts.forgotten') }}</dt>
            <dd>{{ t('auth.facts.forgottenValue') }}</dd>
          </dl>
          <div class="actions">
            <button
              class="action"
              type="button"
              :disabled="busy || (view.local.enabled && !view.oidc.configured)"
              data-testid="auth-local-toggle"
              @click="run(() => setLocalAccounts(!view?.local.enabled, { signal: controller.signal }))"
            >
              {{ t(view.local.enabled ? 'auth.localDisable' : 'auth.localEnable') }}
            </button>
          </div>
          <p v-if="view.local.enabled && !view.oidc.configured" class="hint">{{ t('auth.localOnly') }}</p>
        </article>
      </div>
    </template>
  </section>

  <section v-if="view && (view.local.enabled || view.ldap.configured || view.users.length)" class="zone" aria-labelledby="users-title">
    <div class="zone-head">
      <span class="zone-ref">C2</span>
      <h2 id="users-title" class="zone-title"><TitleHint :hint="t('auth.users.titleAbout')">{{ t('auth.users.title') }}</TitleHint></h2>
      <p class="zone-sub">{{ t('auth.users.sub') }}</p>
    </div>
    <div class="auth-split">
      <div>
        <p v-if="!view.users.length" class="hint">{{ t('auth.users.empty') }}</p>
        <table v-else data-testid="auth-users">
          <thead>
            <tr>
              <th>{{ t('auth.users.person') }}</th>
              <th>{{ t('auth.users.role') }}</th>
              <th><TitleHint :hint="t('auth.users.stateAbout')">{{ t('auth.users.state') }}</TitleHint></th>
              <th>{{ t('auth.users.lastLogin') }}</th>
              <th class="end" :aria-label="t('auth.users.actions')"></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="user in view.users" :key="user.id">
              <td>
                {{ user.name }}<br /><span class="hint mono">{{ user.username }}</span>
                <span v-if="user.directory" class="tag" :title="t('auth.users.directoryAbout')">{{ t('auth.users.directory') }}</span>
              </td>
              <td>
                <span v-if="user.directory">{{ user.noRole ? t('auth.users.noRole') : t(`role.${user.role}`) }}</span>
                <select
                  v-else
                  :value="user.role"
                  :disabled="busy"
                  :aria-label="t('auth.users.roleOf', { username: user.username })"
                  @change="run(() => setLocalUserRole(user.id, ($event.target as HTMLSelectElement).value as Role))"
                >
                  <option v-for="role in ROLES" :key="role" :value="role">{{ t(`role.${role}`) }}</option>
                </select>
              </td>
              <td>
                <StatusMark :level="userState(user).level">{{ t(userState(user).key) }}</StatusMark>
                <div v-if="user.state === 'invited' && user.linkExpiresAt" class="hint">
                  {{ t('auth.user.linkUntil', { when: dateTime(user.linkExpiresAt) }) }}
                </div>
                <div v-if="user.state !== 'invited'" class="hint" data-testid="auth-user-factors">
                  {{ user.keys ? t('auth.user.factorsKeys', { count: user.keys }) : t('auth.user.factorsTotp') }}
                </div>
                <div v-if="user.state === 'locked' && user.lockedUntil" class="hint">
                  {{ t('auth.user.lockedUntil', { when: dateTime(user.lockedUntil), count: user.failedLogins }) }}
                </div>
              </td>
              <td>{{ user.lastLoginAt ? dateTime(user.lastLoginAt) : '—' }}</td>
              <td class="end">
                <div class="auth-row-actions">
                  <button v-if="user.state === 'locked'" class="action" type="button" :disabled="busy" @click="run(() => unlockLocalUser(user.id))">
                    {{ t('auth.user.unlock') }}
                  </button>
                  <button class="action" type="button" :disabled="busy" @click="run(() => resetLocalUser(user.id), user.username)">
                    {{ t(user.state === 'invited' ? 'auth.user.newLink' : 'auth.user.reset') }}
                  </button>
                  <button class="action danger" type="button" :disabled="busy" @click="confirmDelete(user)">{{ t('auth.user.delete') }}</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <form v-if="view.local.enabled || view.ldap.configured" class="auth-panel" aria-labelledby="add-title" @submit.prevent="create">
        <h3 id="add-title"><TitleHint :hint="t('auth.add.titleAbout')">{{ t('auth.add.title') }}</TitleHint></h3>
        <fieldset v-if="view.ldap.configured" class="auth-kind">
          <legend class="label">{{ t('auth.add.kind') }}</legend>
          <label v-if="view.local.enabled"><input v-model="draft.directory" type="radio" :value="false" /> {{ t('auth.add.kindLocal') }}</label>
          <label><input v-model="draft.directory" type="radio" :value="true" data-testid="auth-add-directory" /> {{ t('auth.add.kindDirectory') }}</label>
        </fieldset>
        <label class="field">
          <span class="label">{{ t('auth.add.name') }}</span>
          <input v-model="draft.name" required maxlength="200" autocomplete="off" />
        </label>
        <label class="field">
          <span class="label">{{ t('auth.add.username') }}</span>
          <input
            v-model="draft.username"
            required
            :pattern="draft.directory ? '[a-z0-9][a-z0-9._@\\-]{1,127}' : '[a-z0-9][a-z0-9._\\-]{1,63}'"
            autocapitalize="none"
            spellcheck="false"
            autocomplete="off"
            aria-describedby="username-hint"
          />
          <span id="username-hint" class="hint">{{ t('auth.add.usernameHint') }}</span>
        </label>
        <label class="field">
          <span class="label">{{ t('auth.add.email') }}</span>
          <input v-model="draft.email" type="email" maxlength="320" autocomplete="off" />
        </label>
        <label v-if="!draft.directory" class="field">
          <span class="label">{{ t('auth.add.role') }}</span>
          <select v-model="draft.role">
            <option v-for="role in ROLES" :key="role" :value="role">{{ t(`role.${role}`) }}</option>
          </select>
        </label>
        <div class="actions">
          <button class="action primary" type="submit" :disabled="busy">{{ t('auth.add.submit') }}</button>
        </div>
        <p class="auth-note">{{ t('auth.add.note') }}</p>
        <p v-if="view.fourEyes" class="auth-note warn">{{ t('auth.add.fourEyes') }}</p>
        <h3 v-if="!draft.directory">{{ t('auth.rules.title') }}</h3>
        <ul v-if="!draft.directory" class="auth-checks">
          <li><StatusMark level="good">{{ t('auth.rules.length') }}</StatusMark></li>
          <li><StatusMark level="good">{{ t('auth.rules.breached') }}</StatusMark></li>
          <li><StatusMark level="good">{{ t('auth.rules.hash') }}</StatusMark></li>
        </ul>
      </form>
    </div>
  </section>

  <div v-if="view" class="split">
    <section class="zone" aria-labelledby="policy-title">
      <div class="zone-head">
        <span class="zone-ref">C3</span>
        <h2 id="policy-title" class="zone-title"><TitleHint :hint="t('auth.policy.titleAbout')">{{ t('auth.policy.title') }}</TitleHint></h2>
      </div>
      <dl class="auth-policy">
        <dt><TitleHint :hint="t('auth.policy.lifetimeAbout')">{{ t('auth.policy.lifetime') }}</TitleHint></dt>
        <dd class="mono">
          <input v-model.number="policy.lifetimeHours" class="auth-policy-input" type="number" min="1" max="12" step="1" required data-testid="policy-lifetime" :aria-label="t('auth.policy.lifetime')" />
          h
        </dd>
        <dt><TitleHint :hint="t('auth.policy.idleAbout')">{{ t('auth.policy.idle') }}</TitleHint></dt>
        <dd class="mono">
          <input v-model.number="policy.idleMinutes" class="auth-policy-input" type="number" min="5" max="120" step="5" required data-testid="policy-idle" :aria-label="t('auth.policy.idle')" />
          min
        </dd>
        <dt><TitleHint :hint="t('auth.policy.recentAbout')">{{ t('auth.policy.recent') }}</TitleHint></dt>
        <dd class="mono">15 min</dd>
        <dt><TitleHint :hint="t('auth.policy.lockAbout')">{{ t('auth.policy.lock') }}</TitleHint></dt>
        <dd class="mono">{{ t('auth.policy.lockValue') }}</dd>
        <dt><TitleHint :hint="t('auth.policy.factorAbout')">{{ t('auth.policy.factor') }}</TitleHint></dt>
        <dd class="mono">{{ t('auth.policy.factorValue') }}</dd>
      </dl>
      <p class="hint">{{ t('auth.policy.bounds') }}</p>
      <div v-if="policyChanged" class="actions">
        <button
          class="action primary"
          type="button"
          data-testid="policy-save"
          :disabled="busy || !policyValid"
          @click="run(() => setSessionPolicy(policy, { signal: controller.signal }))"
        >
          {{ t(view.fourEyes ? 'auth.policy.propose' : 'auth.policy.apply') }}
        </button>
        <button class="action" type="button" :disabled="busy" @click="policy = { ...view.sessions }">{{ t('auth.policy.cancel') }}</button>
      </div>
      <p v-if="policyChanged" class="hint">{{ t(view.fourEyes ? 'auth.policy.proposeHint' : 'auth.policy.applyHint') }}</p>
    </section>

    <section class="zone" aria-labelledby="history-title">
      <div class="zone-head">
        <span class="zone-ref">C4</span>
        <h2 id="history-title" class="zone-title"><TitleHint :hint="t('auth.history.titleAbout')">{{ t('auth.history.title') }}</TitleHint></h2>
      </div>
      <p v-if="!history.length" class="hint">{{ t('auth.history.empty') }}</p>
      <table v-else data-testid="auth-history">
        <thead>
          <tr>
            <th>{{ t('auth.history.change') }}</th>
            <th>{{ t('auth.history.by') }}</th>
            <th>{{ t('auth.history.outcome') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in history" :key="c.id">
            <td>{{ changeTitle(c) }}<br /><span class="hint">{{ dateTime(c.decidedAt ?? c.proposedAt) }}</span></td>
            <td>
              {{ c.proposer }}
              <template v-if="c.decider && c.decider !== c.proposer"><br /><span class="hint">{{ t('auth.history.decider', { who: c.decider }) }}</span></template>
            </td>
            <td>{{ t(`auth.outcome.${c.outcome}`) }}</td>
          </tr>
        </tbody>
      </table>
    </section>
  </div>
</template>
