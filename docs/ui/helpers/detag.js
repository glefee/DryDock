'use strict'

// Strips tags until none is left, then escapes what remains, as the result is output raw.
module.exports = (html) => {
  if (!html) return ''
  let text = String(html)
  for (let previous; previous !== text; ) {
    previous = text
    text = text.replace(/<[^>]*>/g, '')
  }
  return text.replace(/</g, '&lt;').replace(/>/g, '&gt;')
}
