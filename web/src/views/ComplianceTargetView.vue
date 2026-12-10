<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'

import StatusMark from '../components/StatusMark.vue'
import TitleHint from '../components/TitleHint.vue'
import { useI18n } from '../i18n'
import { useInstanceSettings } from '../settingsStore'

const { t } = useI18n()
const controller = new AbortController()
const { settings, busy, failure, load, save } = useInstanceSettings(controller.signal)
const target = ref<number>()

watch(settings, (s) => (target.value = s?.complianceTarget))
onBeforeUnmount(() => controller.abort())
void load()
</script>

<template>
  <section class="zone" aria-labelledby="target-title">
    <div class="zone-head">
      <span class="zone-ref">B2</span>
      <h1 id="target-title" class="zone-title"><TitleHint :hint="t('settings.targetAbout')">{{ t('settings.target') }}</TitleHint></h1>
      <p class="zone-sub">{{ t('settings.targetSub') }}</p>
    </div>
    <p v-if="failure" class="notice" role="alert"><StatusMark level="critical" /> {{ t(failure) }}</p>
    <template v-if="settings">
      <form class="toolbar" @submit.prevent="target !== undefined && save({ complianceTarget: target })">
        <div class="field inline">
          <label class="label" for="compliance-target">{{ t('settings.targetLabel') }}</label>
          <input
            id="compliance-target"
            v-model.number="target"
            type="number"
            min="50"
            max="100"
            step="1"
            required
            aria-describedby="target-hint"
            data-testid="compliance-target"
          />
        </div>
        <button class="action" type="submit" :disabled="busy || target === settings.complianceTarget">{{ t('settings.targetSave') }}</button>
      </form>
      <div id="target-hint" class="hint">{{ t('settings.targetHint') }}</div>
    </template>
  </section>
</template>
