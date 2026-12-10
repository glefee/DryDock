'use strict'

// Kroki sizes label boxes with narrower fonts than browsers use: let labels overflow.
const RULE = '<style>foreignObject{overflow:visible}</style>'

module.exports.register = function () {
  this.on('documentsConverted', ({ contentCatalog }) => {
    for (const file of contentCatalog.getFiles()) {
      if (file.src.family !== 'image' || !file.out || !file.out.path.endsWith('.svg')) continue
      const svg = file.contents.toString()
      if (svg.includes(RULE)) continue
      file.contents = Buffer.from(svg.replace(/<svg\b[^>]*>/, (open) => open + RULE))
    }
  })
}
