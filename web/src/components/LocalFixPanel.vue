<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import { createLocalFix, listLocalFixes, type LocalFix, type Rule } from '../api/client'
import { useFailure } from '../failure'
import { useI18n } from '../i18n'
import { useSession } from '../session'
import StatusMark from './StatusMark.vue'

const props = defineProps<{ baselineId: string; rule: Rule }>()

const { t } = useI18n()
const session = useSession()
const { failure, report } = useFailure()
const controller = new AbortController()

const fixes = ref<LocalFix[]>([])
const code = ref('')
const note = ref('')
const busy = ref(false)

const pending = computed(() => fixes.value.find((fix) => fix.state === 'pending'))
// A local fix only stands in where the baseline has no Ansible fix.
const allowed = computed(() => !props.rule.hasAnsible)

async function load() {
  try {
    fixes.value = await listLocalFixes({ baseline: props.baselineId, rule: props.rule.id }, { signal: controller.signal })
  } catch (error) {
    report(error)
  }
}

async function propose() {
  if (busy.value) return
  busy.value = true
  failure.value = undefined
  try {
    await createLocalFix({ baselineId: props.baselineId, ruleId: props.rule.id, code: code.value, note: note.value }, { signal: controller.signal })
    code.value = ''
    note.value = ''
    await load()
  } catch (error) {
    report(error)
  } finally {
    busy.value = false
  }
}

watch(() => props.rule.id, load, { immediate: true })
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <div v-if="allowed" class="waiver" data-testid="local-fix">
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
    <p v-if="rule.localFix" class="hint" data-testid="local-fix-active">
      <StatusMark level="good">{{ t('localfix.active', { version: rule.localFix.version, by: rule.localFix.approvedBy }) }}</StatusMark>
    </p>
    <template v-if="pending">
      <p class="label">{{ t('localfix.pendingTitle', { version: pending.version }) }}</p>
      <pre class="code" tabindex="0">{{ pending.code }}</pre>
      <p class="hint" data-testid="local-fix-pending">
        <StatusMark level="warning">{{ t('localfix.pending', { by: pending.createdBy }) }}</StatusMark>
        <RouterLink to="/compliance">{{ t('localfix.review') }}</RouterLink>
      </p>
    </template>
    <form v-else-if="session.can('admin')" class="form" @submit.prevent="propose">
      <p class="label">{{ t(rule.localFix ? 'localfix.proposeNext' : 'localfix.propose') }}</p>
      <div class="field">
        <label class="label" for="local-fix-code">{{ t('localfix.code') }}</label>
        <textarea id="local-fix-code" v-model="code" class="mono" rows="8" maxlength="65536" spellcheck="false" aria-describedby="local-fix-code-hint"></textarea>
        <div id="local-fix-code-hint" class="hint">{{ t('localfix.codeHint') }}</div>
      </div>
      <div class="field">
        <label class="label" for="local-fix-note">{{ t('localfix.note') }}</label>
        <textarea id="local-fix-note" v-model.trim="note" rows="2" maxlength="2000"></textarea>
      </div>
      <div class="actions spaced">
        <button class="action" type="submit" :disabled="busy || !code.startsWith('- ') || note.length < 10">{{ t('localfix.submit') }}</button>
      </div>
    </form>
  </div>
</template>
