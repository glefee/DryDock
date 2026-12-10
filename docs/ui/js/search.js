// Searches the documentation in the browser, from the index that
// docs/extensions/search-index.js publishes. The results are built with DOM
// calls only: the content security policy refuses HTML strings.
;(function () {
  'use strict'

  var LIMIT = 12
  var SNIPPET = 80

  document.addEventListener('DOMContentLoaded', function () {
    var dialog = document.getElementById('docs-search')
    var opener = document.getElementById('docs-search-open')
    var input = document.getElementById('docs-search-input')
    var results = document.getElementById('docs-search-results')
    if (!dialog || !opener || !input || !results || typeof dialog.showModal !== 'function') return

    var index = null
    var loading = null

    function fold(value) {
      return value.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase()
    }

    function tokens(value) {
      return fold(value).split(/[^\p{L}\p{N}]+/u).filter(function (token) {
        return token !== ''
      })
    }

    function escape(value) {
      return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    }

    // matcher finds a token at the start of a word.
    function matcher(token) {
      return new RegExp('(^|[^\\p{L}\\p{N}])' + escape(token), 'gu')
    }

    function count(expression, haystack) {
      var n = 0
      expression.lastIndex = 0
      while (expression.exec(haystack)) n++
      return n
    }

    function search(query) {
      var terms = tokens(query)
      if (terms.length === 0) return []
      var expressions = terms.map(matcher)
      var found = []
      index.forEach(function (page) {
        var title = fold(page.t)
        page.s.forEach(function (section, position) {
          var heading = fold(section.h)
          var body = fold(section.x)
          var score = 0
          var inSection = 0
          for (var i = 0; i < expressions.length; i++) {
            var inTitle = count(expressions[i], title)
            var inHeading = count(expressions[i], heading)
            var inBody = count(expressions[i], body)
            if (inTitle + inHeading + inBody === 0) return
            inSection += inHeading + inBody
            score += inTitle * 8 + inHeading * 4 + Math.min(inBody, 5)
          }
          // A page found by its title alone is listed once, by its introduction.
          if (inSection === 0 && position > 0) return
          found.push({ page: page, section: section, score: score, folded: body })
        })
      })
      found.sort(function (a, b) {
        return b.score - a.score || a.page.u.localeCompare(b.page.u)
      })
      return found.slice(0, LIMIT).map(function (hit) {
        return { page: hit.page, section: hit.section, snippet: snippet(hit.section.x, hit.folded, expressions) }
      })
    }

    // snippet cuts the text around the first match and marks every match in it.
    function snippet(text, folded, expressions) {
      var first = -1
      expressions.forEach(function (expression) {
        expression.lastIndex = 0
        var match = expression.exec(folded)
        if (match && (first === -1 || match.index < first)) first = match.index
      })
      var start = first === -1 ? 0 : Math.max(0, first - SNIPPET / 2)
      if (start > 0) {
        var space = folded.indexOf(' ', start)
        if (space !== -1 && space < first) start = space + 1
      }
      var end = Math.min(text.length, start + SNIPPET * 2)
      var parts = []
      var at = start
      var hits = []
      expressions.forEach(function (expression) {
        expression.lastIndex = start
        var match
        while ((match = expression.exec(folded)) && match.index < end) {
          var from = match.index + match[1].length
          hits.push([from, from + match[0].length - match[1].length])
        }
      })
      hits.sort(function (a, b) {
        return a[0] - b[0]
      })
      hits.forEach(function (hit) {
        if (hit[0] < at) return
        parts.push({ text: text.slice(at, hit[0]) })
        parts.push({ text: text.slice(hit[0], hit[1]), mark: true })
        at = hit[1]
      })
      parts.push({ text: text.slice(at, end) })
      return { parts: parts, before: start > 0, after: end < text.length }
    }

    function clear(node) {
      while (node.firstChild) node.removeChild(node.firstChild)
    }

    function status(message) {
      clear(results)
      var item = document.createElement('li')
      item.className = 'search-status'
      item.textContent = message
      results.appendChild(item)
    }

    function render(hits) {
      clear(results)
      if (hits.length === 0) {
        status(dialog.dataset.none)
        return
      }
      hits.forEach(function (hit) {
        var item = document.createElement('li')
        var link = document.createElement('a')
        link.href = dialog.dataset.root + hit.page.u + (hit.section.a ? '#' + hit.section.a : '')
        var page = document.createElement('span')
        page.className = 'search-page'
        page.textContent = hit.page.t
        link.appendChild(page)
        if (hit.section.h) {
          var section = document.createElement('span')
          section.className = 'search-section'
          section.textContent = hit.section.h
          link.appendChild(section)
        }
        var text = document.createElement('p')
        text.className = 'search-snippet'
        if (hit.snippet.before) text.appendChild(document.createTextNode('… '))
        hit.snippet.parts.forEach(function (part) {
          if (part.text === '') return
          var node = part.mark ? document.createElement('mark') : document.createTextNode(part.text)
          if (part.mark) node.textContent = part.text
          text.appendChild(node)
        })
        if (hit.snippet.after) text.appendChild(document.createTextNode(' …'))
        link.appendChild(text)
        item.appendChild(link)
        results.appendChild(item)
      })
    }

    function load() {
      if (index) return Promise.resolve(index)
      if (!loading) {
        loading = fetch(dialog.dataset.index, { credentials: 'same-origin' })
          .then(function (response) {
            if (!response.ok) throw new Error('search index: ' + response.status)
            return response.json()
          })
          .then(function (data) {
            index = data
            return index
          })
          .catch(function (error) {
            loading = null
            throw error
          })
      }
      return loading
    }

    function update() {
      var query = input.value.trim()
      if (query === '') {
        clear(results)
        return
      }
      load().then(
        function () {
          render(search(query))
        },
        function () {
          status(dialog.dataset.failed)
        },
      )
    }

    function open() {
      if (dialog.open) return
      dialog.showModal()
      input.focus()
      input.select()
      update()
    }

    opener.disabled = false
    opener.addEventListener('click', open)
    document.addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        open()
      }
    })
    input.addEventListener('input', update)
    input.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        // A search field would only clear itself on the first press.
        event.preventDefault()
        dialog.close()
      } else if (event.key === 'Enter') {
        event.preventDefault()
        var first = results.querySelector('a')
        if (first) first.click()
      } else if (event.key === 'ArrowDown') {
        event.preventDefault()
        var link = results.querySelector('a')
        if (link) link.focus()
      }
    })
    results.addEventListener('keydown', function (event) {
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
      var links = Array.prototype.slice.call(results.querySelectorAll('a'))
      var at = links.indexOf(document.activeElement)
      if (at === -1) return
      event.preventDefault()
      if (event.key === 'ArrowUp' && at === 0) input.focus()
      else if (event.key === 'ArrowUp') links[at - 1].focus()
      else if (at < links.length - 1) links[at + 1].focus()
    })
    dialog.addEventListener('click', function (event) {
      // A click on the backdrop lands on the dialog itself.
      if (event.target === dialog) dialog.close()
    })
  })
})()
