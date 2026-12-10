// Authentication settings mock-up: fictional data, one state per ?state=.
;(() => {
  const states = (document.body.dataset.states ?? 'overview ldap pending solo local keys login loginkey').split(' ')
  const asked = new URLSearchParams(location.search).get('state')
  const state = states.includes(asked) ? asked : 'overview'
  for (const el of document.querySelectorAll('[data-state]')) el.hidden = !el.dataset.state.split(' ').includes(state)
  for (const link of document.querySelectorAll('.states a')) {
    if (link.getAttribute('href') === `?state=${state}`) link.setAttribute('aria-current', 'page')
  }

  const theme = document.getElementById('theme')
  theme.onclick = () => {
    const dark = document.documentElement.dataset.theme === 'dark'
    document.documentElement.dataset.theme = dark ? 'light' : 'dark'
    theme.textContent = dark ? 'Nuit' : 'Jour'
  }

  const tip = Object.assign(document.createElement('div'), { className: 'tip', role: 'tooltip' })
  document.body.append(tip)
  for (const term of document.querySelectorAll('[data-tip]')) {
    term.tabIndex = 0
    const show = (x, y) => {
      tip.textContent = term.dataset.tip
      tip.style.display = 'block'
      tip.style.left = `${Math.min(x + 12, innerWidth - 360)}px`
      tip.style.top = `${y + 14}px`
    }
    term.addEventListener('mousemove', (e) => show(e.clientX, e.clientY))
    term.addEventListener('focus', () => {
      const box = term.getBoundingClientRect()
      show(box.left, box.bottom)
    })
    for (const name of ['mouseleave', 'blur']) term.addEventListener(name, () => (tip.style.display = 'none'))
  }
  addEventListener('keydown', (e) => e.key === 'Escape' && (tip.style.display = 'none'))
})()
