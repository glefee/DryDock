import { expect, signIn, test } from './fixtures'

test('builds a dashboard of its own and shares it', async ({ page, browser }) => {
  await signIn(page, 'admin', '/dashboard')
  await expect(page.getByTestId('card-compliance')).toBeVisible()
  // A default dashboard is copied, never changed in place.
  await expect(page.getByTestId('dash-customise')).toHaveCount(0)
  await page.getByTestId('dash-duplicate').click()

  await expect(page.getByTestId('dash-name')).toHaveValue('Copie de Vue direction')
  await page.getByTestId('dash-name').fill('Suivi du parc')
  await page.getByTestId('card-expiring').getByTestId('card-remove').click()
  await expect(page.getByTestId('card-expiring')).toHaveCount(0)
  await page.getByTestId('card-severities').getByTestId('card-widen').click()
  await expect(page.getByTestId('card-severities').getByTestId('card-widen')).toContainText('6')

  await page.getByTestId('dash-add').click()
  const editor = page.getByTestId('card-editor')
  await editor.getByTestId('dataset-machines').click()
  await editor.getByLabel('3 · Regrouper par').selectOption({ label: 'Système' })
  // A line needs days: it is offered only for a trend.
  await expect(editor.getByTestId('visual-line')).toBeDisabled()
  await editor.getByTestId('visual-donut').click()
  await editor.getByTestId('card-title').fill('Systèmes du parc')
  await expect(editor.locator('.dash-preview .dash-donut, .dash-preview .list-note').first()).toBeVisible()
  await editor.getByTestId('card-save').click()
  await expect(editor).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Systèmes du parc' })).toBeVisible()

  await page.getByTestId('dash-shared').check()
  await page.getByTestId('dash-save').click()
  await expect(page).toHaveURL(/board=[0-9a-f-]{36}/)
  await expect(page.getByRole('heading', { name: 'Suivi du parc' })).toBeVisible()
  await expect(page.getByTestId('dash-board').locator('option:checked')).toHaveText('Suivi du parc — partagé par Alice Martin')
  await expect(page.getByTestId('card-expiring')).toHaveCount(0)
  const shared = page.url()

  // A second, private dashboard.
  await page.getByTestId('dash-new').click()
  await page.getByTestId('dash-name').fill('Brouillon personnel')
  await page.getByTestId('dash-save').click()
  await expect(page.getByRole('heading', { name: 'Brouillon personnel' })).toBeVisible()
  const draft = page.url()

  // Another user reads the shared dashboard but cannot change it, and never sees the private one.
  const context = await browser.newContext({ locale: 'fr-FR' })
  const other = await context.newPage()
  await signIn(other, 'operator', '/dashboard')
  await expect(other.getByTestId('dash-board')).toContainText('Suivi du parc — partagé par Alice Martin')
  await expect(other.getByTestId('dash-board')).not.toContainText('Brouillon personnel')
  await other.goto(shared.replace(/^https?:\/\/[^/]+/, ''))
  await expect(other.getByRole('heading', { name: 'Systèmes du parc' })).toBeVisible()
  await expect(other.getByTestId('dash-customise')).toHaveCount(0)
  await expect(other.getByTestId('dash-duplicate')).toBeVisible()
  const response = await other.request.put(`/api/v1/dashboards/${new URL(shared).searchParams.get('board')}`, {
    headers: { 'Sec-Fetch-Site': 'same-origin' },
    data: { name: 'Pris', shared: true, cards: [] },
  })
  expect(response.status()).toBe(403)
  await context.close()

  // The owner deletes the private one.
  await page.goto(draft)
  await page.getByTestId('dash-customise').click()
  await page.getByTestId('dash-delete').click()
  await page.getByTestId('dash-delete-confirm').click()
  await expect(page).toHaveURL('/dashboard')
  await expect(page.getByTestId('dash-board')).not.toContainText('Brouillon personnel')
})

test('shows the operations view', async ({ page }) => {
  await signIn(page, 'viewer', '/dashboard?board=technical')
  await expect(page.getByRole('heading', { name: 'Vue technique' })).toBeVisible()
  await expect(page.getByTestId('dash-verdict')).toHaveCount(0)
  for (const id of ['failing', 'jobs', 'status', 'packages', 'groupSeverity', 'failingMachines']) {
    await expect(page.getByTestId(`card-${id}`)).toBeVisible()
  }
  await expect(page.getByTestId('dash-grid').getByText('Cette carte ne peut pas être calculée.')).toHaveCount(0)
})
