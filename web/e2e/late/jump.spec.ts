import { expect, signIn, test } from '../fixtures'

test('reaches a machine through a jump host whose key is trusted', async ({ page, problems }) => {
  problems.expected.push('409')
  await signIn(page, 'admin', '/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('bastion-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18430')
  await page.getByLabel('Clé SSH').selectOption({ label: 'conformite' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByTestId('machine-name')).toHaveText('bastion-01')
  const bastion = page.url()

  // The machine behind has an address only the jump host can resolve.
  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-behind-01')
  await page.getByLabel('Adresse', { exact: true }).fill('srv-behind')
  await page.getByLabel('Clé SSH').selectOption({ label: 'conformite' })
  await page.getByLabel('Rebond SSH').selectOption({ label: 'bastion-01' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByTestId('machine-jump')).toHaveText('bastion-01')
  const behind = page.url()

  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await expect(page.getByRole('alert')).toContainText('Validez d’abord la clé d’hôte de la machine de rebond.')

  await page.goto(bastion)
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')

  await page.goto(behind)
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  await expect(page.getByTestId('machine-sudo')).toHaveText('Audit')

  // A jump host is reached directly, and stays while machines go through it.
  await page.goto(bastion)
  await expect(page.getByTestId('machine-jump-for')).toHaveText('1 machine')
  await expect(page.getByLabel('Rebond SSH')).toBeDisabled()
  await page.getByRole('button', { name: 'Archiver la machine' }).click()
  await expect(page.getByRole('alert')).toContainText('Encore utilisé')
})
