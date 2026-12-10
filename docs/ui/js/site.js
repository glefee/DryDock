// Applies the Drydock theme, density and language preferences before first paint.
;(function () {
  'use strict'

  var KEY = 'drydock.preferences'
  var root = document.documentElement

  function read() {
    var prefs = {
      theme: window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light',
      density: 'comfortable',
    }
    try {
      var saved = JSON.parse(window.localStorage.getItem(KEY) || 'null')
      if (saved && typeof saved === 'object') {
        if (saved.theme === 'light' || saved.theme === 'dark') prefs.theme = saved.theme
        if (saved.density === 'comfortable' || saved.density === 'compact') prefs.density = saved.density
        if (saved.locale === 'fr-FR' || saved.locale === 'en-GB') prefs.locale = saved.locale
      }
    } catch (error) {
    }
    return prefs
  }

  function write(prefs) {
    try {
      window.localStorage.setItem(KEY, JSON.stringify(prefs))
    } catch (error) {
    }
  }

  function apply(prefs) {
    root.dataset.theme = prefs.theme
    root.dataset.density = prefs.density
    var buttons = document.querySelectorAll('button[data-pref]')
    for (var i = 0; i < buttons.length; i++) {
      var button = buttons[i]
      button.setAttribute('aria-pressed', String(prefs[button.dataset.pref] === button.dataset.value))
    }
  }

  var prefs = read()
  apply(prefs)

  document.addEventListener('DOMContentLoaded', function () {
    apply(prefs)
    document.addEventListener('click', function (event) {
      var button = event.target.closest('button[data-pref]')
      if (button) {
        prefs[button.dataset.pref] = button.dataset.value
        write(prefs)
        apply(prefs)
        return
      }
      var link = event.target.closest('a[data-locale]')
      if (link) {
        prefs.locale = link.dataset.locale
        write(prefs)
      }
    })
  })
})()
