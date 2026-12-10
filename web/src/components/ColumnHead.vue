<script setup lang="ts">
import { ref, useId } from 'vue'

import type { Direction } from '../sort'

// A column heading that can explain itself on hover or focus, and sort the
// table when clicked. The bubble is fixed to the viewport, so the horizontal
// scrolling of the table does not clip it.
defineProps<{ hint?: string; sort?: Direction | 'none'; end?: boolean }>()
const emit = defineEmits<{ sort: [] }>()

const id = useId()
const term = ref<HTMLElement>()
const open = ref(false)
const at = ref({ x: 0, y: 0 })

const ARROW: Record<Direction | 'none', string> = { ascending: '↑', descending: '↓', none: '↕' }

function show() {
  const box = term.value?.getBoundingClientRect()
  if (!box) return
  at.value = { x: box.left + box.width / 2, y: box.bottom + 6 }
  open.value = true
}

function hide() {
  open.value = false
}
</script>

<template>
  <th class="label" :class="{ end }" :aria-sort="sort === undefined || sort === 'none' ? undefined : sort" @mouseenter="show" @mouseleave="hide">
    <button
      v-if="sort !== undefined"
      ref="term"
      type="button"
      class="col-sort"
      :class="{ on: sort !== 'none' }"
      :aria-describedby="hint ? id : undefined"
      @click="emit('sort')"
      @focus="show"
      @blur="hide"
      @keydown.escape="hide"
    >
      <slot />
      <span class="col-arrow" aria-hidden="true">{{ ARROW[sort] }}</span>
    </button>
    <span v-else-if="hint" ref="term" class="col-term" tabindex="0" :aria-describedby="id" @focus="show" @blur="hide" @keydown.escape="hide"><slot /></span>
    <slot v-else />
    <span v-if="hint" :id="id" role="tooltip" class="tooltip col-tip" :hidden="!open" :style="{ left: `${at.x}px`, top: `${at.y}px` }">{{ hint }}</span>
  </th>
</template>

<style scoped>
.col-sort {
  display: inline-flex;
  align-items: baseline;
  gap: 4px;
  padding: 0;
  border: 0;
  background: none;
  font: inherit;
  letter-spacing: inherit;
  text-transform: inherit;
  color: inherit;
  cursor: pointer;
}

.col-sort:hover,
.col-sort.on {
  color: var(--ink);
}

.col-arrow {
  opacity: 0.4;
}

.col-sort.on .col-arrow {
  opacity: 1;
}

.col-term {
  text-decoration: underline dotted;
  text-decoration-thickness: 1px;
  text-underline-offset: 3px;
  cursor: help;
}

.col-sort:focus-visible,
.col-term:focus-visible {
  outline: 2px solid var(--ink);
  outline-offset: 2px;
}

.col-tip {
  position: fixed;
  z-index: 20;
  transform: translate(-50%, 0);
  max-inline-size: 32ch;
  white-space: normal;
  text-align: start;
  font-stretch: 100%;
  font-weight: 400;
  letter-spacing: normal;
  text-transform: none;
}
</style>
