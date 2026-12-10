<script setup lang="ts">
import { computed } from 'vue'

import { useI18n } from '../i18n'

// Hours between two scheduled evaluations; 0 for none.
defineProps<{ id: string; disabled?: boolean }>()
const model = defineModel<number>({ required: true })
const { t } = useI18n()

const usual = [24, 168, 720]
const custom = computed(() => (model.value > 0 && !usual.includes(model.value) ? model.value : undefined))
</script>

<template>
  <select :id="id" v-model.number="model" :disabled="disabled">
    <option :value="0">{{ t('period.none') }}</option>
    <option :value="24">{{ t('period.daily') }}</option>
    <option :value="168">{{ t('period.weekly') }}</option>
    <option :value="720">{{ t('period.monthly') }}</option>
    <option v-if="custom" :value="custom">{{ t('period.hours', { count: custom }) }}</option>
  </select>
</template>
