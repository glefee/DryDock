<script setup lang="ts">
import { ref, useId } from 'vue'

// A title that presents its zone on hover or focus. The bubble lives in the
// body, so neither the heading's name nor a scrolling parent is affected.
defineProps<{ hint: string }>()

const id = useId()
const term = ref<HTMLElement>()
const open = ref(false)
const at = ref({ x: 0, y: 0 })

function show() {
  const box = term.value?.getBoundingClientRect()
  if (!box) return
  at.value = { x: box.left, y: box.bottom + 6 }
  open.value = true
}

function hide() {
  open.value = false
}
</script>

<template>
  <span
    ref="term"
    class="title-term"
    tabindex="0"
    :aria-describedby="id"
    @mouseenter="show"
    @mouseleave="hide"
    @focus="show"
    @blur="hide"
    @keydown.escape="hide"
    ><slot
  /></span>
  <Teleport to="body">
    <span :id="id" role="tooltip" class="tooltip title-tip" :hidden="!open" :style="{ left: `${at.x}px`, top: `${at.y}px` }">{{ hint }}</span>
  </Teleport>
</template>
