<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'

import {
  createIdentity,
  createSSHAuthority,
  deleteIdentity,
  getSSHAuthority,
  listIdentities,
  setIdentityCertified,
  type Identity,
  type SSHAuthority,
} from '../api/client'
import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'

const { t, number, dateTime } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const identities = ref<Identity[]>([])
const authority = ref<SSHAuthority>()
const loaded = ref(false)
const name = ref('')
const mode = ref<'generate' | 'import'>('generate')
const privateKey = ref('')
const busy = ref(false)
const copied = ref('')

async function refresh() {
  try {
    const [list, ca] = await Promise.all([listIdentities({ signal: controller.signal }), getSSHAuthority({ signal: controller.signal })])
    identities.value = list
    authority.value = ca
    loaded.value = true
  } catch (error) {
    report(error)
  }
}

async function run(action: () => Promise<unknown>) {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    await action()
    await refresh()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

const create = () =>
  run(async () => {
    await createIdentity(
      { name: name.value.trim(), privateKey: mode.value === 'import' ? privateKey.value : undefined },
      { signal: controller.signal },
    )
    name.value = ''
    // The pasted key is dropped from the page as soon as it is sent.
    privateKey.value = ''
  })

async function copy(id: string, publicKey: string) {
  try {
    await navigator.clipboard.writeText(publicKey)
    copied.value = id
  } catch {
    copied.value = ''
  }
}

onBeforeUnmount(() => controller.abort())
void refresh()
</script>

<template>
  <div class="machine-head">
    <div class="crumbs"><RouterLink to="/inventory">{{ t('nav.inventory') }}</RouterLink></div>
  </div>

  <section class="zone" aria-labelledby="identities-title">
    <div class="zone-head">
      <span class="zone-ref">A1</span>
      <h1 id="identities-title" class="zone-title"><TitleHint :hint="t('identity.titleAbout')">{{ t('identity.title') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('identity.sub') }}</p>
    </div>

    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>

    <article v-for="identity in identities" :key="identity.id" class="identity">
      <header>
        <strong>{{ identity.name }}</strong>
        <span class="mono">{{ identity.fingerprint }}</span>
        <span>{{ t('identity.machines') }} : {{ number(identity.machines) }}</span>
        <button
          v-if="session.can('admin')"
          class="action"
          type="button"
          :disabled="busy || identity.machines > 0"
          @click="run(() => deleteIdentity(identity.id))"
        >
          {{ t('identity.delete') }}
        </button>
      </header>
      <div class="label">{{ t('identity.publicKey') }}</div>
      <code class="mono" data-testid="public-key">{{ identity.publicKey }}</code>
      <div class="actions">
        <button class="action" type="button" @click="copy(identity.id, identity.publicKey)">
          {{ t(copied === identity.id ? 'common.copied' : 'common.copy') }}
        </button>
        <span class="hint">{{ t('identity.installHint') }}</span>
      </div>
      <div class="actions centered" data-testid="identity-certificate">
        <span>{{ t('identity.certified') }} : {{ t(identity.certified ? 'identity.certifiedOn' : 'identity.certifiedOff') }}</span>
        <button
          v-if="session.can('admin') && (authority || identity.certified)"
          class="action"
          type="button"
          :disabled="busy"
          @click="run(() => setIdentityCertified(identity.id, !identity.certified))"
        >
          {{ t(identity.certified ? 'identity.uncertify' : 'identity.certify') }}
        </button>
      </div>
    </article>
    <p v-if="loaded && identities.length === 0" class="list-note">{{ t('identity.empty') }}</p>
  </section>

  <section class="zone" aria-labelledby="authority-title">
    <div class="zone-head">
      <span class="zone-ref">A2</span>
      <h2 id="authority-title" class="zone-title"><TitleHint :hint="t('authority.titleAbout')">{{ t('authority.title') }}</TitleHint></h2>
      <p class="zone-sub">{{ t('authority.sub') }}</p>
    </div>
    <article v-if="authority" class="identity" data-testid="authority">
      <header>
        <span class="mono">{{ authority.fingerprint }}</span>
        <span>{{ t('authority.created', { who: authority.createdBy, when: dateTime(authority.createdAt) }) }}</span>
      </header>
      <div class="label">{{ t('authority.publicKey') }}</div>
      <code class="mono" data-testid="authority-key">{{ authority.publicKey }}</code>
      <div class="actions">
        <button class="action" type="button" @click="copy('authority', authority.publicKey)">
          {{ t(copied === 'authority' ? 'common.copied' : 'common.copy') }}
        </button>
        <span class="hint">{{ t('authority.installHint') }}</span>
      </div>
    </article>
    <template v-else-if="loaded">
      <p class="list-note">{{ t('authority.none') }}</p>
      <div v-if="session.can('admin')" class="actions">
        <button class="action" type="button" :disabled="busy" @click="run(() => createSSHAuthority())">
          {{ t('authority.create') }}
        </button>
      </div>
      <p v-else class="notice">{{ t('authority.restricted') }}</p>
    </template>
  </section>

  <section class="zone" aria-labelledby="new-identity">
    <div class="zone-head">
      <span class="zone-ref">A3</span>
      <h2 id="new-identity" class="zone-title">{{ t('identity.new') }}</h2>
    </div>
    <p v-if="!session.can('admin')" class="notice">{{ t('identity.restricted') }}</p>
    <form v-else class="form" novalidate @submit.prevent="create">
      <div class="field">
        <label class="label" for="identity-name">{{ t('identity.name') }}</label>
        <input id="identity-name" v-model="name" type="text" maxlength="80" autocomplete="off" />
      </div>
      <fieldset class="field">
        <label class="choice"><input v-model="mode" type="radio" value="generate" /> {{ t('identity.generate') }}</label>
        <label class="choice"><input v-model="mode" type="radio" value="import" /> {{ t('identity.import') }}</label>
      </fieldset>
      <div v-if="mode === 'import'" class="field">
        <label class="label" for="identity-key">{{ t('identity.privateKey') }}</label>
        <textarea id="identity-key" v-model="privateKey" rows="6" spellcheck="false" autocomplete="off"></textarea>
      </div>
      <div class="actions">
        <button class="action primary" type="submit" :disabled="busy || !name.trim() || (mode === 'import' && !privateKey.trim())">
          {{ t('identity.create') }}
        </button>
      </div>
    </form>
  </section>
</template>
