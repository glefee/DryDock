import { expect, signIn, test } from './fixtures'
import type { Page } from '@playwright/test'

const INVENTORY = `[web]
src-web-01 ansible_host=192.0.2.11
src-web-02 ansible_host=192.0.2.12 ansible_port=2222
SRC-MANUAL ansible_host=192.0.2.14

[db]
src-db-01 ansible_host=192.0.2.21 ansible_user=root ansible_password=hunter2
src-twin ansible_host=192.0.2.13
bad_name! ansible_host=192.0.2.99

[prod:children]
web
db
`

async function prepare(page: Page) {
  await page.goto('/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('sources')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'sources' })).toBeVisible()

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('src-manual')
  await page.getByLabel('Adresse', { exact: true }).fill('192.0.2.13')
  await page.getByLabel('Clé SSH').selectOption({ label: 'sources' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByTestId('machine-name')).toHaveText('src-manual')
}

const count = (page: Page, key: string) => page.getByTestId('source-ansible-prod').getByTestId(`count-${key}`)

test('an uploaded Ansible inventory feeds the inventory without duplicates', async ({ page }) => {
  await signIn(page, 'admin')
  await prepare(page)

  await page.goto('/inventory')
  await page.getByRole('link', { name: 'Sources' }).click()
  await expect(page.getByText('Aucune source.')).toBeVisible()

  await page.getByLabel('Nom', { exact: true }).fill('ansible-prod')
  await page.getByLabel('Inventaire', { exact: true }).fill(INVENTORY)
  await page.getByLabel('Clé SSH').selectOption({ label: 'sources' })
  await page.getByRole('button', { name: 'Ajouter la source' }).click()

  const source = page.getByTestId('source-ansible-prod')
  await expect(source.getByTestId('source-status')).toContainText('Jamais synchronisée')
  // Accounts and passwords of the inventory are not kept.
  expect(await (await page.request.get('/api/v1/sources')).text()).not.toContain('hunter2')

  await source.getByRole('button', { name: 'Synchroniser' }).click()
  await expect(source.getByTestId('source-status')).toContainText('Synchronisée')
  await expect(count(page, 'created')).toHaveText('3')
  await expect(source.getByTestId('conflicts')).toContainText('SRC-MANUAL')
  await expect(source.getByTestId('conflicts')).toContainText('nom déjà pris')
  await expect(source.getByTestId('conflicts')).toContainText('src-twin')
  await expect(source.getByTestId('conflicts')).toContainText('adresse déjà prise')
  await expect(source.getByTestId('rejected')).toContainText('bad_name!')

  await source.getByRole('button', { name: 'Synchroniser' }).click()
  await expect(count(page, 'unchanged')).toHaveText('3')
  await expect(count(page, 'created')).toHaveText('0')

  await source.getByRole('link', { name: '3 machines' }).click()
  await expect(page.getByTestId('machine-count')).toHaveText('3 machines')
  const row = page.getByRole('row').filter({ hasText: 'src-web-02' })
  await expect(row).toContainText('192.0.2.12:2222')
  await expect(row).toContainText('prod')
  await expect(row).toContainText('web')

  await row.getByRole('link', { name: 'src-web-02' }).click()
  await expect(page.getByTestId('machine-source')).toHaveText('Source : ansible-prod')
  await expect(page.getByTestId('managed-hint')).toBeVisible()
  await expect(page.getByLabel('Machine', { exact: true })).toBeDisabled()
  await expect(page.getByLabel('Adresse', { exact: true })).toBeDisabled()
  await expect(page.getByLabel('Compte')).toHaveValue('drydock')
})

test('a machine removed from the source is flagged, not deleted', async ({ page }) => {
  await signIn(page, 'admin')
  await page.goto('/inventory/sources')
  const source = page.getByTestId('source-ansible-prod')
  await source.getByRole('button', { name: 'Modifier' }).click()
  await expect(page.getByRole('heading', { name: 'Modifier la source ansible-prod' })).toBeVisible()
  await page.getByLabel('Inventaire', { exact: true }).fill(INVENTORY.replace(/^src-web-02.*\n/m, ''))
  await page.getByRole('button', { name: 'Enregistrer' }).click()
  await expect(page.getByRole('heading', { name: 'Ajouter une source' })).toBeVisible()

  await source.getByRole('button', { name: 'Synchroniser' }).click()
  await expect(count(page, 'missing')).toHaveText('1')
  await expect(count(page, 'unchanged')).toHaveText('2')

  await page.goto('/inventory')
  const row = page.getByRole('row').filter({ hasText: 'src-web-02' })
  await expect(row).toContainText('Absente de sa source')
  await row.getByRole('link', { name: 'src-web-02' }).click()
  await expect(page.getByTestId('machine-missing')).toContainText('Sa source ne liste plus cette machine')
})

test('a viewer reads the sources and changes nothing', async ({ page }) => {
  await signIn(page, 'viewer', '/inventory/sources')
  const source = page.getByTestId('source-ansible-prod')
  await expect(source).toBeVisible()
  await expect(source.getByRole('button')).toHaveCount(0)
  await expect(page.getByText('L’ajout et la modification des sources sont réservés aux administrateurs.')).toBeVisible()
})

test('an operator synchronises but cannot change a source', async ({ page }) => {
  await signIn(page, 'operator', '/inventory/sources')
  const source = page.getByTestId('source-ansible-prod')
  await expect(source.getByRole('button', { name: 'Synchroniser' })).toBeVisible()
  await expect(source.getByRole('button', { name: 'Modifier' })).toHaveCount(0)
  await source.getByRole('button', { name: 'Synchroniser' }).click()
  await expect(source.getByTestId('source-status')).toContainText('Synchronisée')
})

test('a source address must use https', async ({ page, problems }) => {
  problems.expected.push('400')
  await signIn(page, 'admin', '/inventory/sources')
  await page.getByLabel('Type').selectOption('netbox')
  await page.getByLabel('Nom', { exact: true }).fill('netbox')
  await page.getByLabel('Adresse', { exact: true }).fill('http://netbox.example.com')
  await page.getByLabel('Jeton d’accès').fill('0123456789abcdef')
  await page.getByLabel('Clé SSH').selectOption({ label: 'sources' })
  await page.getByRole('button', { name: 'Ajouter la source' }).click()
  await expect(page.getByRole('alert')).toContainText('adresse en https')
  await expect(page.getByTestId('source-netbox')).toHaveCount(0)
})
