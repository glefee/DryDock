import { isLocale, matchLocale, type Locale } from './i18n'

export type Theme = 'light' | 'dark'
export type Density = 'comfortable' | 'compact'

export interface Preferences {
  locale: Locale
  theme: Theme
  density: Density
}

export interface KeyValue {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
}

const STORAGE_KEY = 'drydock.preferences'

export interface Environment {
  languages: readonly string[]
  prefersDark: boolean
}

export function defaults(env: Environment): Preferences {
  return {
    locale: matchLocale(env.languages),
    theme: env.prefersDark ? 'dark' : 'light',
    density: 'comfortable',
  }
}

// Storage is untrusted: invalid fields are ignored one by one.
export function load(storage: KeyValue | undefined, env: Environment): Preferences {
  const prefs = defaults(env)
  let saved: unknown
  try {
    saved = JSON.parse(storage?.getItem(STORAGE_KEY) ?? 'null')
  } catch {
    return prefs
  }
  if (typeof saved !== 'object' || saved === null) return prefs

  const { locale, theme, density } = saved as Record<string, unknown>
  if (isLocale(locale)) prefs.locale = locale
  if (theme === 'light' || theme === 'dark') prefs.theme = theme
  if (density === 'comfortable' || density === 'compact') prefs.density = density
  return prefs
}

export function save(storage: KeyValue | undefined, prefs: Preferences): void {
  try {
    storage?.setItem(STORAGE_KEY, JSON.stringify(prefs))
  } catch {
  }
}
