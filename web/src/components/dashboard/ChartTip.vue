<script setup lang="ts">
import type { Tip } from '../../dashboard/useChart'

defineProps<{ tip?: Tip }>()
</script>

<template>
  <Teleport to="body">
    <div v-if="tip" class="tooltip dash-tip" role="tooltip" :style="{ left: `${tip.x}px`, top: `${tip.y}px` }">
      <span class="dash-tip-title">{{ tip.title }}</span>
      <span v-for="line in tip.lines" :key="line.label" class="dash-tip-line">
        <i v-if="line.colour" class="dash-key" :style="{ background: line.colour }"></i>{{ line.label }} <b>{{ line.value }}</b>
      </span>
    </div>
  </Teleport>
</template>
