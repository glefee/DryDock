import { expect, signIn, test } from './fixtures'

const JUSTIFICATION = 'Mot de passe géré par le coffre : longueur imposée ailleurs.'

test('detects a regression, then waives a rule with a second person', async ({ page, browser, problems }) => {
  await signIn(page, 'operator', '/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-drift-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.2')
  await page.getByLabel('Port', { exact: true }).fill('18424')
  await page.getByLabel('Clé SSH').selectOption({ label: 'conformite' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  await page.getByLabel('Profil', { exact: true }).selectOption({ label: 'High level' })
  await page.getByRole('button', { name: 'Affecter le profil' }).click()
  await expect(page.getByTestId('machine-profile')).toContainText('High level')

  const history = page.getByTestId('report-history')
  await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
  await expect(history.getByRole('row')).toHaveCount(2)
  await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
  await expect(history.getByRole('row')).toHaveCount(3)

  // The fake machine fails another rule the second time.
  await history.getByRole('link').first().click()
  await expect(page.getByTestId('report-drift')).toContainText('1 régression, 1 correction')
  const rules = page.getByTestId('rules')
  const failing = rules.getByRole('row').filter({ hasText: 'Set the minimum password length' })
  await expect(failing).toContainText('régression')
  const report = page.url()

  await failing.getByRole('button').click()
  const submit = page.getByRole('button', { name: 'Demander la dérogation' })
  await expect(submit).toBeDisabled()
  await page.getByLabel('Justification').fill('court')
  await expect(submit).toBeDisabled()
  await page.getByLabel('Justification').fill(JUSTIFICATION)
  await submit.click()
  await expect(page.getByTestId('waiver-pending')).toContainText('en attente d’approbation')
  // A request alone changes nothing.
  await expect(page.getByTestId('report-waived')).toHaveText('0')
  await expect(page.getByTestId('report-failed')).toHaveText('1')

  problems.expected.push('400')
  const refused = await page.request.post('/api/v1/waivers', {
    headers: { 'Sec-Fetch-Site': 'same-origin' },
    data: { baselineId: '00000000-0000-0000-0000-000000000000', ruleId: 'r', machineId: '00000000-0000-0000-0000-000000000000', expiresAt: '2099-01-01T00:00:00Z' },
  })
  expect(refused.status()).toBe(400)

  await page.goto('/compliance')
  const row = page.getByTestId('waivers').getByRole('row').filter({ hasText: JUSTIFICATION })
  await expect(row).toContainText('À approuver')
  await expect(row.getByRole('button', { name: 'Approuver' })).toHaveCount(0)

  const context = await browser.newContext({ locale: 'fr-FR' })
  const admin = await context.newPage()
  await signIn(admin, 'admin', '/compliance')
  const adminRow = admin.getByTestId('waivers').getByRole('row').filter({ hasText: JUSTIFICATION })
  await adminRow.getByRole('button', { name: 'Approuver' }).click()
  await expect(adminRow).toContainText('En vigueur')
  await expect(adminRow).toContainText('approuvée par')

  await admin.goto(report)
  await expect(admin.getByTestId('report-waived')).toHaveText('1')
  await expect(admin.getByTestId('report-failed')).toHaveText('0')
  await expect(admin.getByTestId('report-score')).toHaveText('100%')
  await expect(admin.getByText('Score OpenSCAP sans les dérogations')).toBeVisible()
  await admin.getByLabel('Résultat').selectOption('waived')
  const waived = admin.getByTestId('rules').getByRole('row').filter({ hasText: 'Set the minimum password length' })
  await expect(waived).toContainText('Dérogée')
  await waived.getByRole('button').click()
  await expect(admin.getByTestId('waiver')).toContainText(JUSTIFICATION)

  await admin.goto('/compliance')
  await adminRow.getByRole('button', { name: 'Mettre fin' }).click()
  await expect(adminRow).toContainText('Terminée')
  await admin.goto(report)
  await expect(admin.getByTestId('report-waived')).toHaveText('0')
  await expect(admin.getByTestId('report-failed')).toHaveText('1')
  await context.close()
})
