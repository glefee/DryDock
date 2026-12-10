import { expect, signIn, test } from './fixtures'

test('sends an anonymous reader to the sign-in, then back to the page', async ({ page }) => {
  await page.goto('/docs/fr/drydock/dev/plan.html')
  await page.getByRole('link', { name: 'Alice Martin' }).click()
  await expect(page).toHaveURL('/docs/fr/drydock/dev/plan.html')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Plan de développement')
})

test('opens from the interface with the same look', async ({ page }) => {
  await signIn(page)
  await page.getByRole('group', { name: 'Thème' }).getByRole('button', { name: 'Nuit' }).click()

  const nav = page.getByRole('navigation', { name: 'Sections' })
  await nav.getByRole('link', { name: 'Documentation' }).click()

  await expect(page).toHaveURL('/docs/fr/drydock/')
  await expect(page.getByRole('heading', { level: 1, name: 'Drydock' })).toBeVisible()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.locator('body')).toHaveCSS('background-color', 'rgb(13, 19, 24)')
  await expect(page.locator('body')).toHaveCSS('font-family', /Archivo/)
  await expect(nav.getByRole('link', { name: 'Documentation' })).toHaveAttribute('aria-current', 'page')
})

test('follows the language of the interface', async ({ page }) => {
  await signIn(page)
  await page.getByRole('group', { name: 'Langue' }).getByRole('button', { name: 'EN' }).click()
  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Documentation' }).click()
  await expect(page).toHaveURL('/docs/en/drydock/')
  await expect(page.locator('html')).toHaveAttribute('lang', 'en-GB')
})

test('switches language on the same page and carries it back to the interface', async ({ page }) => {
  await signIn(page)
  await page.goto('/docs/fr/drydock/dev/plan.html')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Plan de développement')

  await page.getByRole('group', { name: 'Langue' }).getByRole('link', { name: 'EN' }).click()

  await expect(page).toHaveURL('/docs/en/drydock/dev/plan.html')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Development plan')

  await page.getByRole('link', { name: 'Drydock', exact: true }).click()
  await expect(page.getByText('Drydock is up and running.')).toBeVisible()
})

test('navigates between pages and renders diagrams', async ({ page }) => {
  await signIn(page)
  await page.goto('/docs/fr/drydock/')
  await page
    .getByRole('navigation', { name: 'Sommaire de la documentation' })
    .getByRole('link', { name: 'Architecture', exact: true })
    .click()

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Architecture')
  const diagram = page.locator('.imageblock img').first()
  await expect(diagram).toBeVisible()
  expect(await diagram.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBeGreaterThan(0)
})

test('lists the operations of the API from the OpenAPI document', async ({ page }) => {
  await signIn(page)
  await page.goto('/docs/fr/drydock/reference/api.html')
  await expect(page.getByRole('cell', { name: '/api/v1/audit/verification' })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'cross_site_request' })).toBeVisible()
})

test('redirects to the language of the browser', async ({ browser }) => {
  const context = await browser.newContext({ locale: 'en-US' })
  const page = await context.newPage()
  await signIn(page)
  await page.goto('/docs')
  await expect(page).toHaveURL('/docs/en/drydock/')
  await context.close()
})

test('answers an unknown page with a localised message', async ({ page, problems }) => {
  problems.expected.push('404')
  await signIn(page)
  const response = await page.goto('/docs/fr/drydock/nope.html')
  expect(response?.status()).toBe(404)
  await expect(page.getByText('Cette adresse ne correspond à aucune page de la documentation.')).toBeVisible()
})

test('searches every page and opens the result at its section', async ({ page }) => {
  await signIn(page)
  await page.goto('/docs/fr/drydock/')
  await page.getByRole('button', { name: 'Rechercher dans la documentation' }).click()
  const dialog = page.getByRole('dialog', { name: 'Rechercher dans la documentation' })
  await dialog.getByRole('searchbox').fill('rétroporté')
  const first = dialog.getByRole('link').first()
  await expect(first).toContainText('Savoir quelles vulnérabilités traiter d’abord')
  await expect(first).toContainText('Pourquoi un correctif rétroporté')
  await first.click()
  await expect(page).toHaveURL(/\/docs\/fr\/drydock\/guides\/vulnerabilities\.html#_pourquoi/)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Savoir quelles vulnérabilités traiter d’abord')

  await page.keyboard.press('Control+k')
  await expect(dialog).toBeVisible()
  await dialog.getByRole('searchbox').fill('xyzzy')
  await expect(dialog.getByText('Aucune page ne contient ces mots.')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
})

test('has no inline style or script on any page', async ({ page }) => {
  await signIn(page)
  for (const path of ['/docs/fr/drydock/', '/docs/fr/drydock/dev/plan.html', '/docs/en/drydock/dev/conventions.html']) {
    const html = await (await page.request.get(path)).text()
    expect(html, path).not.toMatch(/<[^>]+\sstyle="/)
    expect(html, path).not.toMatch(/<script(?![^>]*\ssrc=)[^>]*>/)
    expect(html, path).not.toMatch(/\son[a-z]+="/)
  }
})
