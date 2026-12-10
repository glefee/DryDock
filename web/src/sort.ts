import { ref } from 'vue'

export type Direction = 'ascending' | 'descending'
export type SortValue = string | number | boolean | undefined
export type Columns<T, K extends string> = Record<K, (item: T) => SortValue>

// useSort orders a list by one of its columns when asked to. Without a
// request the list keeps the order the server gave it, which is the one
// that matters: a third click on the same column comes back to it.
export function useSort<T, K extends string>(columns: Columns<T, K>) {
  const key = ref<K>()
  const direction = ref<Direction>('ascending')

  function by(column: K, items: T[]) {
    if (key.value !== column) {
      key.value = column
      direction.value = firstDirection(columns[column], items)
    } else if (direction.value === firstDirection(columns[column], items)) {
      direction.value = direction.value === 'ascending' ? 'descending' : 'ascending'
    } else {
      key.value = undefined
    }
  }

  function state(column: K): Direction | 'none' {
    return key.value === column ? direction.value : 'none'
  }

  function apply(items: T[]): T[] {
    const column = key.value
    if (column === undefined) return items
    const get = columns[column]
    const sign = direction.value === 'ascending' ? 1 : -1
    return [...items].sort((a, b) => {
      const left = get(a)
      const right = get(b)
      // What is unknown goes last whichever the direction.
      if (left === undefined || right === undefined) return left === undefined ? (right === undefined ? 0 : 1) : -1
      return sign * compare(left, right)
    })
  }

  return { by, state, apply }
}

// firstDirection puts the largest numbers first, as a reader expects of a
// score, and words in alphabetical order.
function firstDirection<T>(get: (item: T) => SortValue, items: T[]): Direction {
  const sample = items.map(get).find((value) => value !== undefined)
  return typeof sample === 'string' ? 'ascending' : 'descending'
}

function compare(a: Exclude<SortValue, undefined>, b: Exclude<SortValue, undefined>): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b
  if (typeof a === 'boolean' && typeof b === 'boolean') return Number(a) - Number(b)
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' })
}
