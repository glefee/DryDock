// Dashboard mock-up: fictional data, drawn as plain SVG.
;(() => {
  const params = new URLSearchParams(location.search)
  const editing = params.get('state') === 'edit'
  document.body.classList.toggle('editing', editing)
  const link = document.getElementById('state-link')
  link.textContent = editing ? 'Mode lecture' : 'Mode personnalisation'
  link.href = editing ? '?' : '?state=edit'
  const themeButton = document.getElementById('theme')
  themeButton.onclick = () => {
    const dark = document.documentElement.dataset.theme === 'dark'
    document.documentElement.dataset.theme = dark ? 'light' : 'dark'
    themeButton.textContent = dark ? 'Nuit' : 'Jour'
  }

  const SEV = [
    ['Critique', 'var(--status-critical)'],
    ['Élevée', 'var(--status-serious)'],
    ['Moyenne', 'var(--status-warning)'],
    ['Faible', 'var(--ink-3)'],
  ]
  const fr = (n, d = 0) => n.toLocaleString('fr-FR', { minimumFractionDigits: d, maximumFractionDigits: d })
  const tip = Object.assign(document.createElement('div'), { className: 'tip' })
  document.body.append(tip)
  const hover = (el, text) => {
    el.addEventListener('mousemove', (e) => {
      tip.style.display = 'block'
      tip.style.left = `${e.clientX + 12}px`
      tip.style.top = `${e.clientY + 12}px`
      tip.textContent = text
    })
    el.addEventListener('mouseleave', () => (tip.style.display = 'none'))
  }
  const svg = (w, h, body) => `<svg viewBox="0 0 ${w} ${h}" width="100%" role="img">${body}</svg>`
  const legend = (items) =>
    `<div class="legend">${items.map(([l, c, dash]) => `<span><span class="mark" style="background:${dash ? 'repeating-linear-gradient(45deg,' + c + ' 0 2px,transparent 2px 4px)' : c}"></span>${l}</span>`).join('')}</div>`

  // Days of the period, and a slowly improving compliance.
  const days = 30
  const measured = Array.from({ length: days }, (_, i) => 76.3 + i * 0.07 + Math.sin(i / 3) * 0.5)
  measured[days - 1] = 78.4
  const waived = measured.map((v) => v + 5.7)

  function line() {
    const W = 640, H = 220, L = 34, B = 24
    const x = (i) => L + (i * (W - L - 60)) / (days - 1)
    const y = (v) => H - B - ((v - 60) * (H - B - 10)) / 40
    let g = ''
    for (const t of [60, 70, 80, 90, 100]) g += `<line class="grid-line" x1="${L}" x2="${W - 60}" y1="${y(t)}" y2="${y(t)}"/><text x="${L - 6}" y="${y(t) + 4}" text-anchor="end">${t}</text>`
    g += `<line x1="${L}" x2="${W - 60}" y1="${y(85)}" y2="${y(85)}" stroke="var(--ink)" stroke-dasharray="2 3"/><text x="${L + 4}" y="${y(85) - 5}">objectif 85</text>`
    const path = (s) => s.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('')
    g += `<path d="${path(waived)}" fill="none" stroke="var(--series)" stroke-width="2" stroke-dasharray="5 4"/>`
    g += `<path d="${path(measured)}" fill="none" stroke="var(--series)" stroke-width="2"/>`
    g += `<text class="value" x="${x(days - 1) + 6}" y="${y(waived[days - 1]) + 4}">84,1</text><text class="value" x="${x(days - 1) + 6}" y="${y(78.4) + 4}">78,4</text>`
    for (const [i, l] of [[0, '10 nov.'], [14, '24 nov.'], [29, '9 déc.']]) g += `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${l}</text>`
    return svg(W, H, g) + legend([['Conformité mesurée', 'var(--series)'], ['Avec dérogations', 'var(--series)', true]])
  }

  function donut(counts) {
    const total = counts.reduce((a, b) => a + b, 0)
    const R = 70, r = 46, C = 90
    let a = -Math.PI / 2, g = ''
    counts.forEach((c, i) => {
      const da = (c / total) * Math.PI * 2
      const a2 = a + da - 0.03
      const p = (rad, ang) => `${C + rad * Math.cos(ang)},${C + rad * Math.sin(ang)}`
      const large = da > Math.PI ? 1 : 0
      g += `<path data-t="${SEV[i][0]} : ${c} CVE (${fr((c * 100) / total, 0)} %)" d="M${p(R, a)} A${R},${R} 0 ${large} 1 ${p(R, a2)} L${p(r, a2)} A${r},${r} 0 ${large} 0 ${p(r, a)}Z" fill="${SEV[i][1]}"/>`
      a += da
    })
    g += `<text class="value" x="${C}" y="${C + 2}" text-anchor="middle" style="font-size:22px">${total}</text><text x="${C}" y="${C + 18}" text-anchor="middle">CVE ouvertes</text>`
    const side = counts.map((c, i) => `<tr><td><span class="mark" style="background:${SEV[i][1]}"></span>${SEV[i][0]}</td><td class="n">${c}</td><td class="n">${fr((c * 100) / total)} %</td></tr>`).join('')
    return `<div style="display:grid;grid-template-columns:180px 1fr;gap:16px;align-items:center">${svg(180, 180, g)}<table>${side}</table></div>`
  }

  const machines = [
    ['srv-web-03', [4, 9, 14, 6], 'Production web'],
    ['srv-db-01', [3, 7, 11, 4], 'Production données'],
    ['srv-web-01', [2, 8, 12, 9], 'Production web'],
    ['bastion-dmz', [2, 5, 6, 2], 'DMZ'],
    ['srv-app-07', [1, 6, 10, 5], 'Production applis'],
    ['srv-ci-02', [1, 4, 13, 8], 'Intégration'],
    ['srv-mail-01', [1, 3, 7, 3], 'Production applis'],
    ['srv-web-02', [0, 5, 9, 6], 'Production web'],
    ['srv-mon-01', [0, 4, 8, 2], 'Supervision'],
    ['srv-dev-11', [0, 2, 12, 11], 'Développement'],
  ]

  function stacked(rows, { width = 560, label = 110 } = {}) {
    const max = Math.max(...rows.map(([, c]) => c.reduce((a, b) => a + b, 0)))
    const H = rows.length * 24 + 8
    let g = ''
    rows.forEach(([name, c], k) => {
      const y = 4 + k * 24
      let x = label
      g += `<text x="${label - 8}" y="${y + 13}" text-anchor="end" style="font-family:var(--font-mono)">${name}</text>`
      c.forEach((v, i) => {
        if (!v) return
        const w = (v * (width - label - 40)) / max
        g += `<rect data-t="${name} · ${SEV[i][0]} : ${v}" x="${x}" y="${y}" width="${Math.max(w - 2, 1)}" height="16" fill="${SEV[i][1]}" rx="${i === c.length - 1 ? 2 : 0}"/>`
        x += w
      })
      g += `<text class="value" x="${x + 4}" y="${y + 13}">${c.reduce((a, b) => a + b, 0)}</text>`
    })
    return svg(width, H, g) + legend(SEV.map(([l, c]) => [l, c]))
  }

  function area() {
    const W = 560, H = 210, L = 34, B = 24
    const series = SEV.map((_, s) => Array.from({ length: days }, (_, i) => [14, 53, 102, 56][s] + [0.1, 0.45, 0.7, 0.3][s] * (days - 1 - i) + (i < days - 1 ? Math.sin(i / (2 + s)) * [0.6, 2, 3, 2][s] : 0)))
    const tops = Array.from({ length: days }, (_, i) => series.reduce((a, s) => a + s[i], 0))
    const max = 300
    const x = (i) => L + (i * (W - L - 10)) / (days - 1)
    const y = (v) => H - B - (v * (H - B - 10)) / max
    let g = ''
    for (const t of [0, 100, 200, 300]) g += `<line class="grid-line" x1="${L}" x2="${W - 10}" y1="${y(t)}" y2="${y(t)}"/><text x="${L - 6}" y="${y(t) + 4}" text-anchor="end">${t}</text>`
    const base = Array(days).fill(0)
    series.forEach((s, k) => {
      const top = base.map((b, i) => b + s[i])
      const d = top.map((v, i) => `${i ? 'L' : 'M'}${x(i)},${y(v)}`).join('') + base.map((v, i) => `L${x(days - 1 - i)},${y(base[days - 1 - i])}`).join('') + 'Z'
      g += `<path d="${d}" fill="${SEV[k][1]}" opacity="0.85" stroke="var(--paper)" stroke-width="1.5"/>`
      top.forEach((v, i) => (base[i] = v))
    })
    g += `<text class="value" x="${W - 12}" y="${y(tops[days - 1]) - 6}" text-anchor="end">${Math.round(tops[days - 1])} ouvertes · −${Math.round(tops[0] - tops[days - 1])} en 30 j</text>`
    for (const [i, l, a] of [[0, '10 nov.', 'start'], [14, '24 nov.', 'middle'], [29, '9 déc.', 'end']]) g += `<text x="${x(i)}" y="${H - 6}" text-anchor="${a}">${l}</text>`
    return svg(W, H, g) + legend(SEV.map(([l, c]) => [l, c]))
  }

  function bars(rows, { unit = '', target, width = 380, label = 130, max = 100, color = 'var(--series)' } = {}) {
    const H = rows.length * 26 + 18
    const sx = (v) => label + (v * (width - label - 56)) / max
    let g = ''
    rows.forEach(([name, v, c], k) => {
      const y = 4 + k * 26
      g += `<text x="${label - 8}" y="${y + 13}" text-anchor="end">${name}</text><rect data-t="${name} : ${fr(v, unit === ' %' ? 1 : 0)}${unit}" x="${label}" y="${y}" width="${sx(v) - label}" height="16" fill="${c || color}" rx="2"/><text class="value" x="${width}" y="${y + 13}" text-anchor="end">${fr(v, unit === ' %' ? 1 : 0)}${unit}</text>`
    })
    if (target !== undefined) g += `<line x1="${sx(target)}" x2="${sx(target)}" y1="0" y2="${H - 14}" stroke="var(--ink)" stroke-dasharray="2 3"/><text x="${sx(target)}" y="${H - 2}" text-anchor="middle">${target}${unit}</text>`
    return svg(width, H, g)
  }

  function columns(rows, { width = 380, slaIndex } = {}) {
    const H = 170, B = 36, max = Math.max(...rows.map((r) => r[1]))
    const bw = (width - 20) / rows.length
    let g = ''
    rows.forEach(([name, v, c], k) => {
      const h = (v * (H - B - 20)) / max
      const x = 10 + k * bw
      g += `<rect data-t="${name} : ${v}" x="${x + 6}" y="${H - B - h}" width="${bw - 12}" height="${h}" fill="${c}" rx="2"/><text class="value" x="${x + bw / 2}" y="${H - B - h - 5}" text-anchor="middle">${v}</text><text x="${x + bw / 2}" y="${H - B + 14}" text-anchor="middle">${name}</text>`
    })
    if (slaIndex !== undefined) {
      const x = 10 + slaIndex * bw
      g += `<line x1="${x}" x2="${x}" y1="6" y2="${H - B}" stroke="var(--ink)" stroke-dasharray="2 3"/><text x="${x + 4}" y="14">délai cible dépassé →</text>`
    }
    return svg(width, H, g)
  }

  const kpi = (value, unit, delta, cls) => `<div class="big num">${value}<small>${unit}</small></div><div class="delta ${cls}">${delta}</div>`

  const cards = [
    { w: 2, ref: 'A1', t: 'Conformité mesurée', sub: '', body: kpi('78,4', '%', '▲ 2,1 pts sur 30 j', 'good') },
    { w: 2, ref: 'A2', t: 'CVE exploitées', sub: '', body: kpi('3', 'KEV', '7 machines touchées', 'bad') },
    { w: 2, ref: 'A3', t: 'Délai de correction', sub: '', body: kpi('12', 'j', 'médiane critiques · cible 15 j', 'good') },
    { w: 2, ref: 'A4', t: 'Hors délai', sub: '', body: kpi('9', 'CVE', 'critiques ou élevées au-delà de la cible', 'bad') },
    { w: 2, ref: 'A5', t: 'Systèmes non maintenus', sub: '', body: kpi('4', '/ 142', '11 en fin de support sous 6 mois', '') },
    { w: 2, ref: 'A6', t: 'Couverture', sub: '', body: kpi('96', '%', 'évaluées depuis moins de 7 j', '') },
    { w: 8, ref: 'B1', t: 'Tendance de la conformité', sub: '30 jours · ANSSI BP-028', body: line() },
    { w: 4, ref: 'B2', t: 'Répartition des CVE par sévérité', sub: 'aujourd’hui', body: donut([14, 53, 102, 56]) },
    { w: 6, ref: 'C1', t: 'Machines les plus exposées', sub: '10 premières · CVE ouvertes', body: stacked(machines) },
    { w: 6, ref: 'C2', t: 'Évolution des CVE ouvertes', sub: '30 jours', body: area() },
    {
      w: 4, ref: 'D1', t: 'Conformité par groupe', sub: 'objectif 85 %',
      body: bars([['Production web', 88.2], ['Production données', 81.5], ['DMZ', 79.0], ['Production applis', 74.6], ['Intégration', 68.3], ['Développement', 61.9]], { unit: ' %', target: 85 }),
    },
    {
      w: 4, ref: 'D2', t: 'Ancienneté des CVE critiques et élevées', sub: 'jours depuis la détection',
      body: columns([['0–7', 21, 'var(--series)'], ['8–15', 18, 'var(--series)'], ['16–30', 15, 'var(--status-serious)'], ['31–90', 9, 'var(--status-critical)'], ['> 90', 4, 'var(--status-critical)']], { slaIndex: 2 }),
    },
    {
      w: 4, ref: 'D3', t: 'Fins de support à venir', sub: 'machines par trimestre',
      body: columns([['Échu', 4, 'var(--status-critical)'], ['T1 2027', 3, 'var(--status-serious)'], ['T2 2027', 8, 'var(--status-warning)'], ['T3 2027', 0, 'var(--series)'], ['T4 2027', 12, 'var(--series)']]),
    },
    {
      w: 8, ref: 'E1', t: 'CVE à traiter en priorité', sub: 'exploitées d’abord, puis EPSS',
      body: `<table><thead><tr><th>CVE</th><th>Composant</th><th></th><th class="n">EPSS</th><th class="n">CVSS</th><th class="n">Machines</th><th class="n">Ouverte depuis</th></tr></thead><tbody>
        <tr><td class="mono">CVE-2026-31337</td><td>openssh-server</td><td><span class="kev">KEV</span></td><td class="n">94 %</td><td class="n">9,8</td><td class="n">5</td><td class="n">4 j</td></tr>
        <tr><td class="mono">CVE-2026-28810</td><td>glibc</td><td><span class="kev">KEV</span></td><td class="n">71 %</td><td class="n">8,8</td><td class="n">2</td><td class="n">19 j</td></tr>
        <tr><td class="mono">CVE-2026-19044</td><td>nginx</td><td><span class="kev">KEV</span></td><td class="n">63 %</td><td class="n">7,5</td><td class="n">1</td><td class="n">33 j</td></tr>
        <tr><td class="mono">CVE-2026-40211</td><td>kernel</td><td></td><td class="n">42 %</td><td class="n">7,8</td><td class="n">38</td><td class="n">6 j</td></tr>
        <tr><td class="mono">CVE-2026-37720</td><td>openssl</td><td></td><td class="n">18 %</td><td class="n">7,4</td><td class="n">61</td><td class="n">11 j</td></tr></tbody></table>`,
    },
    {
      w: 4, ref: 'E2', t: 'Exceptions qui arrivent à échéance', sub: '30 prochains jours',
      body: `<table><thead><tr><th>Objet</th><th>Type</th><th class="n">Échéance</th></tr></thead><tbody>
        <tr><td>Règle auditd sur srv-db-01</td><td>Dérogation</td><td class="n">12 déc.</td></tr>
        <tr><td>CVE-2026-11902 · srv-ci-02</td><td>Risque accepté</td><td class="n">18 déc.</td></tr>
        <tr><td>Groupe DMZ · SELinux</td><td>Dérogation</td><td class="n">2 janv.</td></tr>
        <tr><td>CVE-2025-48211 · srv-mail-01</td><td>Risque accepté</td><td class="n">5 janv.</td></tr></tbody></table>`,
    },
  ]
  if (editing) cards.push({ w: 6, add: true })

  document.getElementById('grid').innerHTML = cards
    .map((c) =>
      c.add
        ? `<section class="card add" style="--w:${c.w}"><div><strong>+ Ajouter une carte</strong><br><span class="hint">Choisissez une donnée, un regroupement et une visualisation</span></div></section>`
        : `<section class="card${c.w === 2 ? ' kpi' : ''}" style="--w:${c.w}">
            <div class="card-head"><span class="zone-ref">${c.ref}</span><h3 title="Infobulle : ce que montre la carte et comment elle est calculée">${c.t}</h3><span class="sub">${c.sub}</span>
            <span class="tools"><span class="grip" title="Déplacer">⋮⋮</span><button type="button" title="Largeur">↔</button><button type="button" title="Modifier">✎</button><button type="button" title="Retirer">×</button></span></div>${c.body}</section>`,
    )
    .join('')

  if (editing) {
    const sources = [
      ['Vulnérabilités', 'CVE ouvertes, KEV, EPSS'],
      ['Conformité', 'scores et règles'],
      ['Machines', 'états, systèmes, groupes'],
      ['Logiciels', 'paquets, conteneurs'],
      ['Exceptions', 'dérogations, risques'],
      ['Opérations', 'évaluations, remédiations'],
    ]
    document.getElementById('sources').innerHTML = sources.map(([s, d], i) => `<button type="button" class="${i ? '' : 'on'}">${s}<small>${d}</small></button>`).join('')
    const viz = [
      ['Indicateur', '<text x="6" y="17" style="font-size:14px;fill:var(--ink-2);stroke:none">42</text>'],
      ['Courbe', '<path d="M2 18 L12 10 L22 13 L34 4"/>'],
      ['Aire', '<path d="M2 20 L12 10 L22 13 L34 6 L34 20Z"/>'],
      ['Barres', '<path d="M2 5 H28 M2 11 H20 M2 17 H12"/>'],
      ['Colonnes', '<path d="M6 20 V8 M14 20 V4 M22 20 V12 M30 20 V9"/>'],
      ['Anneau', '<circle cx="18" cy="11" r="8"/><circle cx="18" cy="11" r="4"/>'],
      ['Tableau', '<path d="M2 4 H34 M2 10 H34 M2 16 H34 M14 2 V20"/>'],
      ['Carte de chaleur', '<path d="M2 2 H34 V20 H2Z M2 9 H34 M2 15 H34 M12 2 V20 M23 2 V20"/>'],
    ]
    document.getElementById('viz').innerHTML = viz.map(([n, p], i) => `<button type="button" class="${i === 3 ? 'on' : ''}"><svg viewBox="0 0 36 22">${p}</svg>${n}</button>`).join('')
    document.getElementById('preview').innerHTML = stacked(machines.filter((m) => m[2].startsWith('Production')).map(([n, c]) => [n, [c[0], c[1], 0, 0]]), { width: 380, label: 100 })
  }

  for (const el of document.querySelectorAll('[data-t]')) hover(el, el.dataset.t)
})()
