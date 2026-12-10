import { describe, expect, it } from 'vitest'

import { cveIn, fold, matches, searchDocs, type DocPage } from './search'

const INDEX: DocPage[] = [
  {
    t: 'Accès SSH et sudo',
    u: '/drydock/security/sudo.html',
    s: [
      { h: '', a: '', x: 'Drydock se connecte sans être root.' },
      { h: 'La règle sudo', a: '_la_regle_sudo', x: 'Le compte drydock lance un seul script, en lecture.' },
    ],
  },
  {
    t: 'Installer Drydock',
    u: '/drydock/operations/install.html',
    s: [{ h: 'Prérequis', a: '_prerequis', x: 'Une base PostgreSQL et un compte sudo restreint sur chaque machine.' }],
  },
]

describe('fold', () => {
  it('keeps one character for each one it reads', () => {
    const text = 'Évaluer la règle ÉLEVÉE'
    expect(fold(text)).toBe('evaluer la regle elevee')
    expect(fold(text)).toHaveLength(text.length)
  })
})

describe('matches', () => {
  it('wants every word at the start of a word, accents aside', () => {
    expect(matches('vuln', 'Vulnérabilités')).toBe(true)
    expect(matches('regl conf', 'Conformité des règles')).toBe(true)
    expect(matches('abilit', 'Vulnérabilités')).toBe(false)
    expect(matches('  ', 'Tableau de bord')).toBe(false)
  })
})

describe('searchDocs', () => {
  it('ranks a heading above the body and marks the words found', () => {
    const hits = searchDocs(INDEX, 'sudo', 10)
    expect(hits.map((hit) => hit.page.u)).toEqual([
      '/drydock/security/sudo.html',
      '/drydock/security/sudo.html',
      '/drydock/operations/install.html',
    ])
    expect(hits[0]?.section.a).toBe('_la_regle_sudo')
    const marked = hits[2]?.parts.filter((part) => part.mark).map((part) => part.text)
    expect(marked).toEqual(['sudo'])
  })

  it('finds a section only when it holds every word', () => {
    expect(searchDocs(INDEX, 'postgresql sudo', 10)).toHaveLength(1)
    expect(searchDocs(INDEX, 'postgresql kerberos', 10)).toHaveLength(0)
  })

  it('marks the original text, accents kept', () => {
    const hits = searchDocs(INDEX, 'etre', 10)
    expect(hits[0]?.parts.find((part) => part.mark)?.text).toBe('être')
  })

  it('stops at the limit', () => {
    expect(searchDocs(INDEX, 'drydock', 1)).toHaveLength(1)
  })
})

describe('cveIn', () => {
  it('recognises a CVE identifier and nothing else', () => {
    expect(cveIn(' cve-2024-3094 ')).toBe('CVE-2024-3094')
    expect(cveIn('CVE-2024-12345')).toBe('CVE-2024-12345')
    expect(cveIn('CVE-2024')).toBeUndefined()
    expect(cveIn('openssl')).toBeUndefined()
  })
})
