import { expect, signIn, test } from './fixtures'

test('shows the status of the running server', async ({ page }) => {
  await signIn(page)
  const info = await (await page.request.get('/api/v1/info')).json()

  await expect(page.getByText('Drydock est en service.')).toBeVisible()
  await expect(page.getByTestId('version')).toHaveText(info.version)
  await expect(page.getByTestId('instance')).toHaveText(info.instanceId)
  await expect(page.getByTestId('schema')).toHaveText(String(info.schemaVersion))
  await expect(page.getByText(`${info.schemaVersion} migrations appliquées`)).toBeVisible()
})

test('switches language and remembers it', async ({ page }) => {
  await signIn(page)
  await expect(page.locator('html')).toHaveAttribute('lang', 'fr-FR')

  await page.getByRole('group', { name: 'Langue' }).getByRole('button', { name: 'EN' }).click()

  await expect(page.locator('html')).toHaveAttribute('lang', 'en-GB')
  await expect(page.getByText('Drydock is up and running.')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Compliance' }).first()).toBeVisible()

  await page.reload()
  await expect(page.getByText('Drydock is up and running.')).toBeVisible()
})

test('follows the browser language on a first visit', async ({ browser }) => {
  const context = await browser.newContext({ locale: 'en-US' })
  const page = await context.newPage()
  await page.goto('/')
  await expect(page.locator('html')).toHaveAttribute('lang', 'en-GB')
  await expect(page.getByRole('link', { name: 'Sign in' })).toBeVisible()
  await context.close()
})

test('switches theme and density and remembers them', async ({ page }) => {
  await signIn(page)
  const html = page.locator('html')
  await expect(html).toHaveAttribute('data-theme', 'light')

  await page.getByRole('group', { name: 'Thème' }).getByRole('button', { name: 'Nuit' }).click()
  await page.getByRole('group', { name: 'Densité' }).getByRole('button', { name: 'Dense' }).click()

  await expect(html).toHaveAttribute('data-theme', 'dark')
  await expect(html).toHaveAttribute('data-density', 'compact')
  await expect(page.locator('body')).toHaveCSS('background-color', 'rgb(13, 19, 24)')

  await page.reload()
  await expect(html).toHaveAttribute('data-theme', 'dark')
  await expect(html).toHaveAttribute('data-density', 'compact')
})

test('navigates to the dashboard of the fleet', async ({ page }) => {
  await signIn(page)
  const nav = page.getByRole('navigation', { name: 'Sections' })

  await nav.getByRole('link', { name: 'Tableau de bord' }).click()

  await expect(page).toHaveURL('/dashboard')
  await expect(page.getByRole('heading', { name: 'Vue direction' })).toBeVisible()
  await expect(nav.getByRole('link', { name: 'Tableau de bord' })).toHaveAttribute('aria-current', 'page')
  await expect(page.getByTestId('dash-grid').locator('.dash-card')).toHaveCount(15)

  // A card title is a plain noun phrase; hovering it explains the card.
  const trend = page.getByRole('heading', { name: 'Évolution de la conformité' })
  await trend.locator('.title-term').hover()
  await expect(page.getByRole('tooltip')).toContainText('jour par jour')
  await page.keyboard.press('Escape')
  await page.mouse.move(0, 0)
  await expect(page.getByRole('tooltip')).toHaveCount(0)
})

test('searches the pages and the documentation from any screen', async ({ page, problems }) => {
  // The CVE is not known to this database: its page answers 404.
  problems.expected.push('404 (Not Found)')
  await signIn(page, 'admin', '/dashboard')
  const dialog = page.getByRole('dialog', { name: 'Rechercher ou lancer une commande' })
  // The palette listens once the session is known.
  await expect(page.getByTestId('palette-open')).toBeEnabled()
  await page.keyboard.press('Control+k')
  await expect(dialog).toBeVisible()
  const search = dialog.getByRole('searchbox')
  await expect(search).toBeFocused()

  await search.fill('reseau')
  await expect(dialog.getByRole('link').first()).toContainText('Scan réseau')
  await search.press('Enter')
  await expect(page).toHaveURL('/inventory/scan')
  await expect(dialog).toBeHidden()

  await page.getByTestId('palette-open').click()
  await search.fill('cve-2026-0001')
  await expect(dialog.getByRole('link').first()).toContainText('Ouvrir la fiche CVE-2026-0001')
  await search.press('Enter')
  await expect(page).toHaveURL('/vulnerabilities/CVE-2026-0001')

  await page.keyboard.press('Control+k')
  await search.fill('rétroporté')
  const doc = dialog.getByRole('link').filter({ hasText: 'Pourquoi un correctif rétroporté' }).first()
  await expect(doc.locator('.search-kind')).toHaveText('Doc')
  await expect(doc.locator('.search-page')).toHaveText('Savoir quelles vulnérabilités traiter d’abord')
  await expect(dialog.locator('mark').first()).toHaveText(/^rétroport/)
  await search.fill('xyzzy')
  await expect(dialog.getByText('Rien ne correspond à ces mots.')).toBeVisible()
  await search.press('Escape')
  await expect(dialog).toBeHidden()
})

test('offers a viewer only the pages a viewer may open', async ({ page }) => {
  await signIn(page, 'viewer', '/dashboard')
  await page.getByTestId('palette-open').click()
  const dialog = page.getByRole('dialog', { name: 'Rechercher ou lancer une commande' })
  await expect(dialog.getByRole('link', { name: /Tableau de bord/ })).toBeVisible()
  await expect(dialog.getByRole('link', { name: /Scan réseau/ })).toHaveCount(0)
  await expect(dialog.getByRole('link', { name: /Réglages/ })).toHaveCount(0)
})

test('survives a reload on a client-side route', async ({ page }) => {
  await signIn(page)
  await page.goto('/dashboard?board=technical')
  await expect(page.getByRole('heading', { name: 'Vue technique' })).toBeVisible()
})

test('explains an unknown address', async ({ page }) => {
  await signIn(page)
  await page.goto('/no/such/page')
  await expect(page.getByText('Cette adresse ne correspond à aucune page de Drydock.')).toBeVisible()
})

test('reports an unavailable database and recovers on retry', async ({ page, problems }) => {
  problems.expected.push('503')
  await signIn(page)
  let healthy = false
  await page.route('**/api/v1/info', async (route) => {
    if (healthy) return route.continue()
    await route.fulfill({
      status: 503,
      contentType: 'application/json',
      body: JSON.stringify({ code: 'database_unavailable', message: 'secret internal detail' }),
    })
  })

  await page.reload()
  await expect(page.getByText('Le serveur Drydock ne répond pas correctement.')).toBeVisible()
  await expect(page.getByTestId('reason')).toHaveText('La base de données est indisponible.')
  await expect(page.getByText('secret internal detail')).toHaveCount(0)

  healthy = true
  await page.getByRole('button', { name: 'Réessayer' }).click()
  await expect(page.getByText('Drydock est en service.')).toBeVisible()
})

test('renders hostile server data as text', async ({ page }) => {
  await signIn(page)
  const hostile = '<img src=x onerror="window.pwned=true"><script>window.pwned=true</script>'
  await page.route('**/api/v1/info', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ version: hostile, instanceId: hostile, schemaVersion: 1 }),
    }),
  )

  await page.reload()

  await expect(page.getByTestId('version')).toHaveText(hostile)
  await expect(page.getByTestId('version').locator('img, script')).toHaveCount(0)
  expect(await page.evaluate(() => (window as unknown as { pwned?: boolean }).pwned)).toBeUndefined()
})

test('serves the interface under a strict content security policy', async ({ request }) => {
  const response = await request.get('/')
  const csp = response.headers()['content-security-policy'] ?? ''

  expect(csp).toContain("default-src 'none'")
  expect(csp).toContain("script-src 'self'")
  expect(csp).toContain("require-trusted-types-for 'script'")
  expect(csp).not.toContain('unsafe-inline')
  expect(csp).not.toContain('unsafe-eval')
  expect(response.headers()['x-frame-options']).toBe('DENY')
})

test('blocks an injected inline script', async ({ page, problems }) => {
  problems.expected.push('CSP violation', 'Content Security Policy', 'TrustedScript')
  await signIn(page)
  await expect(page.getByTestId('version')).toBeVisible()

  await page
    .evaluate(() => {
      const script = document.createElement('script')
      script.textContent = 'window.injected = true'
      document.body.append(script)
    })
    .catch(() => undefined)

  expect(await page.evaluate(() => (window as unknown as { injected?: boolean }).injected)).toBeUndefined()
})

test('fits a phone screen without horizontal scrolling', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 })
  await signIn(page)
  await expect(page.getByTestId('version')).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
})

for (const width of [1280, 1440, 1920]) {
  test(`keeps the title block free of overlaps at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 })
    await signIn(page)
    const boxes = await page.locator('.tb-top > *').evaluateAll((nodes) =>
      nodes.map((node) => {
        const { left, right } = node.getBoundingClientRect()
        return { left, right, overflow: node.scrollWidth - node.clientWidth }
      }),
    )
    boxes.slice(1).forEach((box, i) => {
      expect(box.left).toBeGreaterThanOrEqual((boxes[i]?.right ?? 0) - 1)
    })
    expect(boxes.every((box) => box.overflow <= 1)).toBe(true)
  })
}
