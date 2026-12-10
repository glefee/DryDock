import { describe, expect, it } from 'vitest'

import { useSort } from './sort'

type Row = { id: string; score: number; epss?: number; fixable: boolean }

const rows: Row[] = [
  { id: 'CVE-2026-0002', score: 7.5, epss: 0.1, fixable: false },
  { id: 'CVE-2026-0010', score: 9.8, fixable: true },
  { id: 'CVE-2026-0001', score: 9.8, epss: 0.9, fixable: true },
]

function sorter() {
  return useSort<Row, 'id' | 'score' | 'epss' | 'fixable'>({
    id: (row) => row.id,
    score: (row) => row.score,
    epss: (row) => row.epss,
    fixable: (row) => row.fixable,
  })
}

describe('useSort', () => {
  it('keeps the order of the server until a column is chosen', () => {
    const sort = sorter()
    expect(sort.apply(rows)).toBe(rows)
    expect(sort.state('score')).toBe('none')
  })

  it('puts the largest numbers first, then reverses, then lets go', () => {
    const sort = sorter()
    sort.by('score', rows)
    expect(sort.state('score')).toBe('descending')
    expect(sort.apply(rows).map((row) => row.id)).toEqual(['CVE-2026-0010', 'CVE-2026-0001', 'CVE-2026-0002'])
    sort.by('score', rows)
    expect(sort.state('score')).toBe('ascending')
    expect(sort.apply(rows).map((row) => row.id)).toEqual(['CVE-2026-0002', 'CVE-2026-0010', 'CVE-2026-0001'])
    sort.by('score', rows)
    expect(sort.state('score')).toBe('none')
    expect(sort.apply(rows)).toBe(rows)
  })

  it('sorts words alphabetically first, with numbers in their natural order', () => {
    const sort = sorter()
    sort.by('id', rows)
    expect(sort.state('id')).toBe('ascending')
    expect(sort.apply(rows).map((row) => row.id)).toEqual(['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0010'])
  })

  it('leaves what is unknown last in both directions', () => {
    const sort = sorter()
    sort.by('epss', rows)
    expect(sort.apply(rows).map((row) => row.id)).toEqual(['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0010'])
    sort.by('epss', rows)
    expect(sort.apply(rows).map((row) => row.id)).toEqual(['CVE-2026-0002', 'CVE-2026-0001', 'CVE-2026-0010'])
  })

  it('switches column without going through the reversed order', () => {
    const sort = sorter()
    sort.by('score', rows)
    sort.by('fixable', rows)
    expect(sort.state('score')).toBe('none')
    expect(sort.state('fixable')).toBe('descending')
    expect(sort.apply(rows).at(-1)?.id).toBe('CVE-2026-0002')
  })
})
