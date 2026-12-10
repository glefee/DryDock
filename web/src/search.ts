// The search of the documentation, as docs/ui/js/search.js does it in the
// documentation site, over the index that docs/extensions/search-index.js
// publishes.

export interface DocSection {
  h: string
  a: string
  x: string
}

export interface DocPage {
  t: string
  u: string
  s: DocSection[]
}

export interface SnippetPart {
  text: string
  mark?: boolean
}

export interface DocHit {
  page: DocPage
  section: DocSection
  parts: SnippetPart[]
  before: boolean
  after: boolean
}

const SNIPPET = 80

// fold drops case and accents, keeping one character for each one it reads,
// so that positions in the folded text are positions in the original.
export function fold(value: string): string {
  return value.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
}

export function tokens(value: string): string[] {
  return fold(value)
    .split(/[^\p{L}\p{N}]+/u)
    .filter((token) => token !== '')
}

function escape(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

// matcher finds a token at the start of a word.
function matcher(token: string): RegExp {
  return new RegExp(`(^|[^\\p{L}\\p{N}])${escape(token)}`, 'gu')
}

function count(expression: RegExp, haystack: string): number {
  let n = 0
  expression.lastIndex = 0
  while (expression.exec(haystack)) n++
  return n
}

// matches tells whether every word of the query starts a word of the text.
export function matches(query: string, text: string): boolean {
  const terms = tokens(query)
  const folded = fold(text)
  return terms.length > 0 && terms.every((term) => count(matcher(term), folded) > 0)
}

export function searchDocs(index: DocPage[], query: string, limit: number): DocHit[] {
  const expressions = tokens(query).map(matcher)
  if (expressions.length === 0) return []
  const found: { page: DocPage; section: DocSection; score: number; folded: string }[] = []
  for (const page of index) {
    const title = fold(page.t)
    page.s.forEach((section, position) => {
      const heading = fold(section.h)
      const body = fold(section.x)
      let score = 0
      let inSection = 0
      for (const expression of expressions) {
        const inTitle = count(expression, title)
        const inHeading = count(expression, heading)
        const inBody = count(expression, body)
        if (inTitle + inHeading + inBody === 0) return
        inSection += inHeading + inBody
        score += inTitle * 8 + inHeading * 4 + Math.min(inBody, 5)
      }
      // A page found by its title alone is listed once, by its introduction.
      if (inSection === 0 && position > 0) return
      found.push({ page, section, score, folded: body })
    })
  }
  found.sort((a, b) => b.score - a.score || a.page.u.localeCompare(b.page.u))
  return found.slice(0, limit).map((hit) => ({ page: hit.page, section: hit.section, ...snippet(hit.section.x, hit.folded, expressions) }))
}

// snippet cuts the text around the first match and marks every match in it.
function snippet(text: string, folded: string, expressions: RegExp[]) {
  let first = -1
  for (const expression of expressions) {
    expression.lastIndex = 0
    const match = expression.exec(folded)
    if (match && (first === -1 || match.index < first)) first = match.index
  }
  let start = first === -1 ? 0 : Math.max(0, first - SNIPPET / 2)
  if (start > 0) {
    const space = folded.indexOf(' ', start)
    if (space !== -1 && space < first) start = space + 1
  }
  const end = Math.min(text.length, start + SNIPPET * 2)
  const hits: [number, number][] = []
  for (const expression of expressions) {
    expression.lastIndex = start
    let match: RegExpExecArray | null
    while ((match = expression.exec(folded)) && match.index < end) {
      const from = match.index + (match[1] ?? '').length
      hits.push([from, match.index + match[0].length])
    }
  }
  hits.sort((a, b) => a[0] - b[0])
  const parts: SnippetPart[] = []
  let at = start
  for (const [from, to] of hits) {
    if (from < at) continue
    parts.push({ text: text.slice(at, from) }, { text: text.slice(from, to), mark: true })
    at = to
  }
  parts.push({ text: text.slice(at, end) })
  return { parts: parts.filter((part) => part.text !== ''), before: start > 0, after: end < text.length }
}

const CVE = /^cve-\d{4}-\d{4,}$/i

// cveIn returns the CVE identifier the query is, if it is one.
export function cveIn(query: string): string | undefined {
  const trimmed = query.trim()
  return CVE.test(trimmed) ? trimmed.toUpperCase() : undefined
}
