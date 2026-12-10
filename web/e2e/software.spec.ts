import { expect, signIn, test } from './fixtures'

test('collects the software of a machine and finds it across the fleet', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('logiciels')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'logiciels' })).toBeVisible()

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-soft-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'logiciels' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')

  await page.getByRole('button', { name: 'Relever maintenant' }).click()
  await expect(page.getByTestId('software-date')).toContainText('relevés le')
  const stacks = page.getByTestId('stacks')
  await expect(stacks.getByRole('row').filter({ hasText: 'nginx' })).toContainText('1:1.20.1-14.el9_2.1')
  await expect(stacks.getByRole('row').filter({ hasText: 'nginx' })).toContainText('En service')
  await expect(stacks.getByRole('row').filter({ hasText: 'PostgreSQL' })).toContainText('Installé')
  await expect(page.getByTestId('containers').getByRole('row').filter({ hasText: 'grafana' })).toContainText('docker.io/grafana/grafana:11.3.0')
  await expect(page.getByTestId('software-counts')).toHaveText('8 paquets, 3 services actifs, 3 images de conteneur.')

  // A rootless container of another account, and what is inside an image.
  await expect(page.getByTestId('containers').getByRole('row').filter({ hasText: 'cache' })).toContainText('appli')
  const image = page.getByTestId('images').getByRole('row').filter({ hasText: 'docker.io/grafana/grafana:11.3.0' })
  await expect(image).toContainText('alpine, 3 paquets')
  await expect(page.getByTestId('images').getByRole('row').filter({ hasText: 'redis' })).toContainText('Non lu')
  const imageDownload = page.waitForEvent('download')
  await image.getByRole('link', { name: 'SBOM' }).click()
  const imageFile = await imageDownload
  expect(imageFile.suggestedFilename()).toBe('docker.io-grafana-grafana.cdx.json')
  const imageBom = JSON.parse((await (await imageFile.createReadStream()).toArray()).join(''))
  expect(imageBom.metadata.component.type).toBe('container')
  expect(imageBom.components.some((c: { purl?: string }) => c.purl === 'pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64')).toBe(true)

  await page.getByRole('button', { name: 'Afficher les paquets' }).click()
  await expect(page.getByTestId('package-count')).toHaveText('8 sur 8')
  await page.getByLabel('Rechercher').fill('open')
  await expect(page.getByTestId('package-count')).toHaveText('2 sur 8')
  await expect(page.getByTestId('packages')).toContainText('openssl-libs')

  const download = page.waitForEvent('download')
  await page.getByRole('link', { name: 'Télécharger le SBOM (CycloneDX)' }).click()
  const file = await download
  expect(file.suggestedFilename()).toBe('srv-soft-01.cdx.json')
  const bom = JSON.parse((await (await file.createReadStream()).toArray()).join(''))
  expect(bom.bomFormat).toBe('CycloneDX')
  expect(bom.components.some((c: { purl?: string }) => c.purl === 'pkg:rpm/rocky/bash@5.1.8-9.el9?arch=x86_64')).toBe(true)

  await page.goto('/inventory')
  await page.getByRole('link', { name: 'Logiciels' }).click()
  await page.getByLabel('Nom du logiciel').fill('NGINX')
  await page.getByRole('button', { name: 'Chercher' }).click()
  const hits = page.getByTestId('hits')
  await expect(hits.getByRole('row').filter({ hasText: 'srv-soft-01' })).toHaveCount(2)
  await expect(hits.getByRole('row').filter({ hasText: 'srv-soft-01' }).first()).toContainText('Pile logicielle')
  await expect(page).toHaveURL(/\/inventory\/software\?q=NGINX$/)
  await page.reload()
  await expect(page.getByTestId('hits').getByRole('row').filter({ hasText: 'srv-soft-01' })).toHaveCount(2)

  await page.getByLabel('Nom du logiciel').fill('libcrypto')
  await page.getByRole('button', { name: 'Chercher' }).click()
  await expect(page.getByRole('heading', { name: 'Résultats pour « libcrypto »' })).toBeVisible()
  const inside = page.getByTestId('hits').getByRole('row').filter({ hasText: 'srv-soft-01' }).filter({ hasText: 'libcrypto3' })
  await expect(inside).toContainText('Paquet d’une image')
  await expect(inside).toContainText('dans l’image docker.io/grafana/grafana:11.3.0')

  await page.getByLabel('Nom du logiciel').fill('introuvable')
  await page.getByRole('button', { name: 'Chercher' }).click()
  await expect(page.getByTestId('hit-count')).toHaveText('Aucun résultat')

  await page.goto('/activity')
  await expect(page.getByText('Relevé des logiciels').first()).toBeVisible()
})

test('a viewer reads the software and collects nothing', async ({ page }) => {
  await signIn(page, 'viewer', '/inventory')
  await page.getByRole('link', { name: 'srv-soft-01' }).click()
  await expect(page.getByTestId('stacks')).toContainText('nginx')
  await expect(page.getByRole('button', { name: 'Relever maintenant' })).toHaveCount(0)
})
