import { expect, signIn, test } from './fixtures'
import type { Page } from '@playwright/test'

async function createKey(page: Page, name: string) {
  await page.goto('/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill(name)
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: name })).toBeVisible()
}

async function addMachine(page: Page, name: string, port: number, extra?: (page: Page) => Promise<void>) {
  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill(name)
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill(String(port))
  await extra?.(page)
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByTestId('machine-name')).toHaveText(name)
}

test('creates an SSH key without ever showing the private part', async ({ page }) => {
  await signIn(page, 'admin')
  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Inventaire' }).click()
  await expect(page.getByText('Aucune machine n’est encore enregistrée.')).toBeVisible()

  await page.getByRole('link', { name: 'Clés SSH' }).click()
  await page.getByLabel('Nom', { exact: true }).fill('production')
  await page.getByRole('button', { name: 'Créer la clé' }).click()

  const key = page.getByRole('article').filter({ hasText: 'production' })
  await expect(key.getByTestId('public-key')).toHaveText(/^ssh-ed25519 \S+ drydock:production$/)
  await expect(key).toContainText('SHA256:')
  expect(await page.content()).not.toContain('PRIVATE KEY')
  const listed = await (await page.request.get('/api/v1/identities')).text()
  expect(listed).not.toContain('PRIVATE KEY')
  expect(listed).not.toContain('privateKey')
})

test('registers a machine, verifies its host key and probes it', async ({ page }) => {
  await signIn(page, 'admin')
  await createKey(page, 'parcours')
  await addMachine(page, 'srv-web-01', 18422, async (p) => {
    await p.getByLabel('Étiquettes').fill('prod web')
  })

  await expect(page.getByTestId('machine-status')).toContainText('Non vérifiée')
  await expect(page.getByText('Aucune clé d’hôte n’est encore connue.')).toBeVisible()

  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Clé d’hôte à valider')
  await expect(page.getByTestId('presented-key')).toHaveText(/^SHA256:/)
  // Nothing is read from a machine whose key has not been verified.
  await expect(page.getByTestId('machine-system')).toHaveCount(0)
  await expect(page.getByTestId('machine-sudo')).toHaveText('Aucun')

  const fingerprint = await page.getByTestId('presented-key').textContent()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()

  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  await expect(page.getByTestId('trusted-key')).toHaveText(fingerprint ?? '')
  await expect(page.getByTestId('machine-system')).toHaveText('Rocky Linux 9.8')
  await expect(page.getByTestId('machine-sudo')).toHaveText('Audit')

  await page.getByRole('link', { name: 'Inventaire' }).first().click()
  const row = page.getByRole('row').filter({ hasText: 'srv-web-01' })
  await expect(row).toContainText('Rocky Linux 9.8')
  await expect(row).toContainText('Joignable')
  await expect(row).toContainText('prod')
})

test('refuses a machine whose host key has changed', async ({ page }) => {
  await signIn(page, 'admin')
  await createKey(page, 'changement')
  await addMachine(page, 'srv-db-01', 18422)
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  const trusted = await page.getByTestId('trusted-key').textContent()

  // The same address now answers with another host key.
  await page.getByLabel('Port', { exact: true }).fill('18423')
  await page.getByRole('button', { name: 'Enregistrer', exact: true }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()

  await expect(page.getByTestId('machine-status')).toContainText('Clé d’hôte modifiée')
  await expect(page.getByRole('alert')).toContainText('Drydock refuse de s’y connecter')
  await expect(page.getByTestId('trusted-key')).toHaveText(trusted ?? '')
  await expect(page.getByTestId('presented-key')).not.toHaveText(trusted ?? '')
  // The last known state is kept: the profile is not replaced by the impostor's.
  await expect(page.getByTestId('machine-sudo')).toHaveText('Audit')
})

test('never accepts root or a crafted address', async ({ page, problems }) => {
  problems.expected.push('400')
  await signIn(page, 'admin')
  await createKey(page, 'validation')
  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-bad')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')

  await page.getByLabel('Compte', { exact: true }).fill('root')
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByRole('alert')).toContainText('jamais root')

  await page.getByLabel('Compte', { exact: true }).fill('drydock')
  await page.getByLabel('Adresse', { exact: true }).fill('-oProxyCommand=id')
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByRole('alert')).toContainText('nom d’hôte ou une adresse IP')
  await expect(page).toHaveURL('/inventory/new')
})

test('filters the inventory and groups machines', async ({ page }) => {
  await signIn(page, 'admin')
  await createKey(page, 'filtres')
  await page.goto('/inventory/groups')
  await page.getByLabel('Groupe', { exact: true }).fill('Bases de données')
  await page.getByRole('button', { name: 'Créer le groupe' }).click()
  await expect(page.getByRole('row').filter({ hasText: 'Bases de données' })).toBeVisible()

  await addMachine(page, 'filtre-alpha', 18422, async (p) => {
    await p.getByLabel('Étiquettes').fill('alpha')
    await p.getByLabel('Bases de données').check()
  })
  await addMachine(page, 'filtre-beta', 18422, async (p) => {
    await p.getByLabel('Étiquettes').fill('beta')
  })

  await page.goto('/inventory')
  await page.getByLabel('Rechercher').fill('filtre-')
  await expect(page.getByRole('row').filter({ hasText: 'filtre-' })).toHaveCount(2)
  await page.getByLabel('Étiquette', { exact: true }).selectOption('alpha')
  await expect(page.getByRole('row').filter({ hasText: 'filtre-' })).toHaveCount(1)
  await expect(page.getByRole('row').filter({ hasText: 'filtre-alpha' })).toContainText('Bases de données')
  await page.getByLabel('Étiquette', { exact: true }).selectOption('')
  await page.getByLabel('Groupe', { exact: true }).selectOption({ label: 'Bases de données' })
  await expect(page.getByRole('row').filter({ hasText: 'filtre-' })).toHaveCount(1)
  await page.getByLabel('Rechercher').fill('zzz-rien')
  await expect(page.getByText('Aucune machine ne correspond.')).toBeVisible()
})

test('lets a viewer read the inventory without changing it', async ({ page, browser, problems }) => {
  problems.expected.push('403')
  const admin = await browser.newContext({ locale: 'fr-FR' })
  const adminPage = await admin.newPage()
  await signIn(adminPage, 'admin')
  await createKey(adminPage, 'lecture')
  await addMachine(adminPage, 'srv-lecture', 18422)
  const url = adminPage.url()
  await admin.close()

  await signIn(page, 'viewer')
  await page.goto('/inventory')
  await expect(page.getByRole('link', { name: 'Ajouter une machine' })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Clés SSH' })).toHaveCount(0)

  await page.goto(url)
  await expect(page.getByTestId('machine-name')).toHaveText('srv-lecture')
  await expect(page.getByRole('button', { name: 'Tester la connexion' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Archiver la machine' })).toHaveCount(0)

  const id = new URL(url).pathname.split('/').pop()
  expect((await page.request.post(`/api/v1/machines/${id}/probe`, { headers: { 'Sec-Fetch-Site': 'same-origin' } })).status()).toBe(403)
  expect((await page.request.get('/api/v1/identities')).status()).toBe(403)
})

test('archives a machine', async ({ page }) => {
  await signIn(page, 'admin')
  await createKey(page, 'archivage')
  await addMachine(page, 'srv-a-archiver', 18422)
  await page.getByRole('button', { name: 'Archiver la machine' }).click()
  await expect(page).toHaveURL('/inventory')
  await page.getByLabel('Rechercher').fill('srv-a-archiver')
  await expect(page.getByText('Aucune machine ne correspond.')).toBeVisible()
})
