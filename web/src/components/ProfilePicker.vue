<script setup lang="ts">
import type { AssignmentRequest, Baseline } from '../api/client'

// The value is "<baseline id>|<profile id>", or '' for no profile.
defineProps<{ id: string; baselines: Baseline[]; none: string; disabled?: boolean }>()
const model = defineModel<string>({ required: true })
</script>

<script lang="ts">
export function toChoice(ref?: { baselineId: string; profileId: string }): string {
  return ref ? `${ref.baselineId}|${ref.profileId}` : ''
}

export function fromChoice(choice: string): AssignmentRequest {
  const [baselineId, profileId] = choice.split('|')
  return baselineId && profileId ? { baselineId, profileId } : {}
}
</script>

<template>
  <select :id="id" v-model="model" :disabled="disabled">
    <option value="">{{ none }}</option>
    <optgroup v-for="baseline in baselines" :key="baseline.id" :label="baseline.name">
      <option v-for="profile in baseline.profiles" :key="profile.id" :value="`${baseline.id}|${profile.id}`">
        {{ profile.title }}
      </option>
    </optgroup>
  </select>
</template>
