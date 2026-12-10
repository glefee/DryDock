import { describe, expect, it } from 'vitest'

import { defaults, load, save, type KeyValue } from './preferences'

const env = { languages: ['fr-CA'], prefersDark: false }

function memory(initial?: string): KeyValue & { value: string | null } {
  return {
    value: initial ?? null,
    getItem() {
      return this.value
    },
    setItem(_key, value) {
      this.value = value
    },
  }
}

describe('preferences', () => {
  it('derive defaults from the browser', () => {
    expect(defaults(env)).toEqual({ locale: 'fr-FR', theme: 'light', density: 'comfortable' })
    expect(defaults({ languages: ['en-US'], prefersDark: true }).theme).toBe('dark')
  })

  it('round-trip through storage', () => {
    const storage = memory()
    save(storage, { locale: 'en-GB', theme: 'dark', density: 'compact' })
    expect(load(storage, env)).toEqual({ locale: 'en-GB', theme: 'dark', density: 'compact' })
  })

  it.each([
    ['not json', '{oops'],
    ['wrong type', '"dark"'],
    ['null', 'null'],
    ['array', '[1,2]'],
  ])('fall back to defaults on %s', (_name, raw) => {
    expect(load(memory(raw), env)).toEqual(defaults(env))
  })

  it('ignore invalid fields one by one', () => {
    const raw = JSON.stringify({ locale: 'xx-XX', theme: 'dark', density: '<script>' })
    expect(load(memory(raw), env)).toEqual({ locale: 'fr-FR', theme: 'dark', density: 'comfortable' })
  })

  it('survive a storage that throws', () => {
    const broken: KeyValue = {
      getItem() {
        throw new Error('blocked')
      },
      setItem() {
        throw new Error('blocked')
      },
    }
    expect(load(broken, env)).toEqual(defaults(env))
    expect(() => save(broken, defaults(env))).not.toThrow()
  })

  it('work without storage at all', () => {
    expect(load(undefined, env)).toEqual(defaults(env))
  })
})
