import type { Locale, MessageKey } from './i18n'

export interface Section {
  path: string
  label: MessageKey
  href?: (locale: Locale) => string
}

function documentation(locale: Locale): string {
  return `/docs/${locale.split('-')[0]}/drydock/`
}

export const SECTIONS: readonly Section[] = [
  { path: '/dashboard', label: 'nav.dashboard' },
  { path: '/urgent', label: 'nav.urgent' },
  { path: '/compliance', label: 'nav.compliance' },
  { path: '/vulnerabilities', label: 'nav.vulns' },
  { path: '/lifecycle', label: 'nav.lifecycle' },
  { path: '/inventory', label: 'nav.inventory' },
  { path: '/activity', label: 'nav.activity' },
  { path: '/docs', label: 'nav.docs', href: documentation },
]
