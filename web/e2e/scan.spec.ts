import { expect, signIn, test } from './fixtures'

test('a scan proposes the SSH servers it finds and registers none by itself', async ({ page, problems }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('scan')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'scan' })).toBeVisible()

  await page.goto('/inventory')
  await page.getByRole('link', { name: 'Scan réseau' }).click()

  problems.expected.push('400')
  await page.getByLabel('Plage d’adresses').fill('192.0.2.0/24')
  await page.getByRole('button', { name: 'Chercher' }).click()
  await expect(page.getByRole('alert')).toContainText('hors des réseaux')

  await page.getByLabel('Plage d’adresses').fill('127.0.0.0/29')
  await page.getByLabel('Port').fill('18424')
  await page.getByRole('button', { name: 'Chercher' }).click()
  await expect(page.getByTestId('scan-verdict')).toHaveText('6 adresses essayées, 1 serveur SSH, aucun déjà enregistré.')
  const row = page.getByTestId('scan-127.0.0.2')
  await expect(row).toContainText('SSH-2.0-')

  await page.goto('/inventory')
  await expect(page.getByRole('link', { name: 'scan-found-01' })).toHaveCount(0)
  await page.goBack()
  await page.getByLabel('Plage d’adresses').fill('127.0.0.0/29')
  await page.getByLabel('Port').fill('18424')
  await page.getByRole('button', { name: 'Chercher' }).click()

  const register = page.getByRole('button', { name: /^Enregistrer/ })
  await expect(register).toBeDisabled()
  await row.getByRole('checkbox').check()
  await row.getByLabel('Nom de 127.0.0.2').fill('scan-found-01')
  await page.getByLabel('Clé SSH').selectOption({ label: 'scan' })
  await page.getByRole('button', { name: 'Enregistrer 1 machine' }).click()
  await expect(row).toContainText('Déjà enregistrée')
  await row.getByRole('link', { name: 'scan-found-01' }).click()
  await expect(page.getByTestId('machine-name')).toHaveText('scan-found-01')
  await expect(page.getByLabel('Adresse', { exact: true })).toHaveValue('127.0.0.2')

  await page.goto('/inventory/scan')
  await page.getByLabel('Plage d’adresses').fill('127.0.0.0/29')
  await page.getByLabel('Port').fill('18424')
  await page.getByRole('button', { name: 'Chercher' }).click()
  await expect(page.getByTestId('scan-verdict')).toHaveText('6 adresses essayées, 1 serveur SSH, 1 déjà enregistré.')
  await expect(page.getByTestId('scan-127.0.0.2').getByRole('checkbox')).toHaveCount(0)
})

test('an operator cannot scan', async ({ page }) => {
  await signIn(page, 'operator', '/inventory')
  await expect(page.getByRole('link', { name: 'Scan réseau' })).toHaveCount(0)
  await page.goto('/inventory/scan')
  await expect(page.getByText('Le scan d’un plan d’adressage est réservé aux administrateurs.')).toBeVisible()
  // Sent as the interface would: the refusal is about the role.
  const refused = await page.request.post('/api/v1/scans', { headers: { 'Sec-Fetch-Site': 'same-origin' }, data: { range: '127.0.0.0/29' } })
  expect(refused.status()).toBe(403)
  expect(await refused.json()).toMatchObject({ code: 'forbidden' })
})
