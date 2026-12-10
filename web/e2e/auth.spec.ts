import { expect, signIn, test } from './fixtures'

test('asks an anonymous visitor to sign in', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByText('Drydock délègue la connexion')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Se connecter' })).toBeVisible()
  await expect(page.getByTestId('version')).toHaveCount(0)
  expect((await page.request.get('/api/v1/info')).status()).toBe(401)
})

test('signs in and shows who is connected', async ({ page, context }) => {
  await signIn(page, 'operator')

  await expect(page.getByTestId('account-name')).toHaveText('Oscar Petit')
  await expect(page.getByTestId('account-role')).toHaveText('Opérateur')
  await expect(page.getByText('Drydock est en service.')).toBeVisible()

  const session = (await context.cookies()).find((cookie) => cookie.name.endsWith('drydock_session'))
  expect(session?.httpOnly).toBe(true)
  expect(session?.sameSite).toBe('Strict')
  expect(await page.evaluate(() => document.cookie)).not.toContain('drydock_session')
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain('dds_')
})

test('returns to the page that was asked for', async ({ page }) => {
  await signIn(page, 'admin', '/activity')
  await expect(page).toHaveURL('/activity')
  await expect(page.getByRole('heading', { name: 'Journal d’activité' })).toBeVisible()
})

test('refuses a user whose groups give no role', async ({ page }) => {
  await signIn(page, 'outsider')
  await expect(page.getByRole('alert')).toContainText('aucun de vos groupes ne donne accès à Drydock')
  await expect(page.getByTestId('account-name')).toHaveCount(0)
  expect((await page.request.get('/api/v1/session')).status()).toBe(401)
})

test('signs out', async ({ page }) => {
  await signIn(page)
  await page.getByRole('button', { name: 'Se déconnecter' }).click()

  await expect(page.getByRole('link', { name: 'Se connecter' })).toBeVisible()
  expect((await page.request.get('/api/v1/session')).status()).toBe(401)
})

test('keeps the audit log from a viewer', async ({ page, problems }) => {
  problems.expected.push('403')
  await signIn(page, 'viewer')
  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Activité' }).click()

  await expect(page.getByText('Le journal d’audit est réservé aux opérateurs et aux administrateurs.')).toBeVisible()
  await expect(page.getByRole('table')).toHaveCount(0)
  expect((await page.request.get('/api/v1/audit')).status()).toBe(403)
  expect((await page.request.get('/api/v1/audit/verification')).status()).toBe(403)
})

test('shows the audit log to an operator, without the verification', async ({ page }) => {
  await signIn(page, 'operator')
  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Activité' }).click()

  const first = page.getByRole('row').nth(1)
  await expect(first).toContainText('oscar@drydock.test')
  await expect(first).toContainText('Connexion')
  await expect(first).toContainText('Réussi')
  await expect(page.getByRole('button', { name: 'Vérifier l’intégrité du journal' })).toHaveCount(0)
})

test('lets an administrator verify the audit log', async ({ page }) => {
  await signIn(page, 'admin')
  await page.goto('/activity')
  await page.getByRole('button', { name: 'Vérifier l’intégrité du journal' }).click()
  await expect(page.getByTestId('verification')).toContainText(/Journal intact : \d+ entrées? vérifiées?\./)
})

test('records a refused access in the audit log', async ({ page, browser, problems }) => {
  problems.expected.push('403')
  const viewer = await browser.newContext({ locale: 'fr-FR' })
  const viewerPage = await viewer.newPage()
  await signIn(viewerPage, 'viewer')
  expect((await viewerPage.request.get('/api/v1/audit')).status()).toBe(403)
  await viewer.close()

  await signIn(page, 'admin')
  await page.goto('/activity')
  const refused = page.getByRole('row').filter({ hasText: 'Accès refusé' }).first()
  await expect(refused).toContainText('victor@drydock.test')
  await expect(refused).toContainText('Refusé')
  await expect(refused).toContainText('ListAudit')
})

test('creates an API token, shows it once, and revokes it', async ({ page, playwright, baseURL }) => {
  await signIn(page, 'operator')
  await page.getByRole('link', { name: 'Jetons d’API' }).click()
  await expect(page.getByText('Vous n’avez aucun jeton actif.').or(page.getByRole('row').nth(1))).toBeVisible()

  const create = page.getByRole('button', { name: 'Créer le jeton' })
  await expect(create).toBeDisabled()
  await page.getByLabel('Usage').fill('test de bout en bout')
  await expect(page.getByLabel('Rôle', { exact: true }).getByRole('option')).toHaveText(['Lecture', 'Opérateur'])
  await page.getByLabel('Rôle', { exact: true }).selectOption('viewer')
  await page.getByLabel('Durée de validité, en jours').fill('7')
  await create.click()

  const secret = (await page.getByTestId('token-secret').textContent()) ?? ''
  expect(secret).toMatch(/^ddk_[A-Za-z0-9_-]{43}$/)
  const row = page.getByRole('row').filter({ hasText: 'test de bout en bout' })
  await expect(row).toContainText('Lecture')
  await expect(row).toContainText('Jamais')

  const api = await playwright.request.newContext({ baseURL, extraHTTPHeaders: { Authorization: `Bearer ${secret}` } })
  const who = await api.get('/api/v1/session')
  expect(who.status()).toBe(200)
  expect(await who.json()).toMatchObject({ email: 'oscar@drydock.test', role: 'viewer', via: 'token' })
  expect((await api.get('/api/v1/audit')).status()).toBe(403)

  await page.getByRole('button', { name: 'J’ai copié le jeton' }).click()
  await expect(page.getByTestId('token-secret')).toHaveCount(0)
  await page.reload()
  expect(await page.content()).not.toContain(secret)

  await page.getByRole('row').filter({ hasText: 'test de bout en bout' }).getByRole('button', { name: 'Révoquer' }).click()
  await expect(page.getByRole('row').filter({ hasText: 'test de bout en bout' })).toHaveCount(0)
  expect((await api.get('/api/v1/session')).status()).toBe(401)
  await api.dispose()
})

test('refuses a state-changing request from another site', async ({ page, playwright, baseURL, context }) => {
  await signIn(page, 'admin')
  const session = (await context.cookies()).filter((cookie) => cookie.name.endsWith('drydock_session'))
  const forged = await playwright.request.newContext({
    baseURL,
    extraHTTPHeaders: { 'Sec-Fetch-Site': 'cross-site', Cookie: session.map((c) => `${c.name}=${c.value}`).join('; ') },
  })
  const response = await forged.post('/api/v1/tokens', { data: { name: 'forged', role: 'admin', expiresInDays: 365 } })
  expect(response.status()).toBe(403)
  expect((await response.json()).code).toBe('cross_site_request')
  expect((await forged.post('/auth/logout')).status()).toBe(403)
  await forged.dispose()

  const tokens = await (await page.request.get('/api/v1/tokens')).json()
  expect(tokens.filter((token: { name: string }) => token.name === 'forged')).toHaveLength(0)
})

test('lets an administrator cut and block access at once', async ({ page, browser, problems }) => {
  problems.expected.push('401')
  const operator = await browser.newContext({ locale: 'fr-FR' })
  const operatorPage = await operator.newPage()
  await signIn(operatorPage, 'operator')

  await signIn(page, 'admin')
  await page.getByRole('link', { name: 'Accès', exact: true }).click()
  const row = page.getByRole('row').filter({ hasText: 'oscar@drydock.test' })
  await expect(row).toContainText('Autorisé')

  await row.getByRole('button', { name: 'Couper l’accès' }).click()
  await expect(row.getByRole('cell').nth(2)).toHaveText('0')
  expect((await operatorPage.request.get('/api/v1/session')).status()).toBe(401)

  await row.getByRole('button', { name: 'Bloquer' }).click()
  await expect(row).toContainText('Bloqué')
  await signIn(operatorPage, 'operator')
  await expect(operatorPage.getByRole('alert')).toContainText('aucun de vos groupes ne donne accès')

  await row.getByRole('button', { name: 'Débloquer' }).click()
  await expect(row).toContainText('Autorisé')
  await signIn(operatorPage, 'operator')
  await expect(operatorPage.getByTestId('account-name')).toHaveText('Oscar Petit')
  await operator.close()

  // An administrator cannot lock themselves out.
  const own = page.getByRole('row').filter({ hasText: 'alice@drydock.test' })
  await expect(own.getByRole('button', { name: 'Bloquer' })).toHaveCount(0)
})

test('keeps access management from an operator', async ({ page, problems }) => {
  problems.expected.push('403')
  await signIn(page, 'operator')
  await expect(page.getByRole('link', { name: 'Accès', exact: true })).toHaveCount(0)
  await page.goto('/access')
  await expect(page.getByText('La gestion des accès est réservée aux administrateurs.')).toBeVisible()
  expect((await page.request.get('/api/v1/users')).status()).toBe(403)
})
