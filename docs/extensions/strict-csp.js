'use strict'

// Asciidoctor emits inline styles, which the content security policy forbids.
const TAG = /<(?:col|colgroup|table|td|th|div|span|p|img)\b[^>]*>/g
const STYLE = / style="[^"]*"/g

module.exports.register = function () {
  this.on('documentsConverted', ({ contentCatalog }) => {
    for (const page of contentCatalog.getPages((candidate) => candidate.out)) {
      const html = page.contents.toString()
      const cleaned = html.replace(TAG, (tag) => tag.replace(STYLE, ''))
      if (cleaned !== html) page.contents = Buffer.from(cleaned)
    }
  })
}
