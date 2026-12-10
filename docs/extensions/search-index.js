'use strict'

// Publishes search-index.json at the root of the site: every page, split by
// heading, as plain text. The theme's search.js reads it in the browser, so
// the search works offline and without any script the policy would refuse.

const HEADING = /<h([23])\b[^>]*\bid="([^"]*)"[^>]*>([\s\S]*?)<\/h\1>/g
const TAG = /<[^>]+>/g
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }

function text(html) {
  return html
    .replace(/<(script|style)\b[\s\S]*?<\/\1>/g, ' ')
    .replace(TAG, ' ')
    .replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, code) => {
      if (code[0] !== '#') return ENTITIES[code] ?? match
      return String.fromCodePoint(parseInt(code[1] === 'x' ? code.slice(2) : code.slice(1), code[1] === 'x' ? 16 : 10))
    })
    .replace(/\s+/g, ' ')
    .trim()
}

// sections cuts a page into its introduction and one entry per heading.
function sections(html) {
  const out = []
  let last = 0
  let current = { h: '', a: '' }
  for (const match of html.matchAll(HEADING)) {
    out.push({ ...current, x: text(html.slice(last, match.index)) })
    current = { h: text(match[3]), a: match[2] }
    last = match.index + match[0].length
  }
  out.push({ ...current, x: text(html.slice(last)) })
  return out.filter((section) => section.h !== '' || section.x !== '')
}

module.exports.register = function () {
  const entries = []

  this.on('documentsConverted', ({ contentCatalog }) => {
    for (const page of contentCatalog.getPages((candidate) => candidate.out)) {
      entries.push({
        t: text(page.asciidoc?.doctitle ?? page.src.stem),
        u: page.pub.url,
        s: sections(page.contents.toString()),
      })
    }
    entries.sort((a, b) => a.u.localeCompare(b.u))
  })

  this.on('beforePublish', ({ siteCatalog }) => {
    siteCatalog.addFile({
      mediaType: 'application/json',
      contents: Buffer.from(JSON.stringify(entries)),
      src: { stem: 'search-index', basename: 'search-index.json', extname: '.json' },
      out: { path: 'search-index.json' },
      pub: { url: '/search-index.json', rootPath: '' },
    })
  })
}
