import { expect, signIn, test } from './fixtures'

test('tells which machines wait for a reboot and which releases are no longer maintained', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('cycle')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'cycle' })).toBeVisible()

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-life-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'cycle' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  await page.getByRole('button', { name: 'Relever maintenant' }).click()
  await expect(page.getByTestId('software-date')).toContainText('relevés le')

  await page.goto('/vulnerabilities')
  await page.getByRole('button', { name: 'Relire les avis maintenant' }).click()
  await expect(page.getByTestId('feeds')).toContainText('Relecture demandée')

  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Cycle de vie' }).click()
  const row = page.getByTestId('lifecycle').getByRole('row').filter({ hasText: 'srv-life-01' })
  await expect(async () => {
    await page.reload()
    await expect(row).toContainText('jusqu’au', { timeout: 2000 })
  }).toPass({ timeout: 30_000 })
  await expect(row).toContainText('Rocky Linux 9.8')
  await expect(row).toContainText('Maintenue')
  await expect(row).toContainText('jusqu’au 31 mai 2032')
  // The fake machine runs an older kernel than the newest installed.
  await expect(row).toContainText('Redémarrage requis')
  await expect(row).toContainText('noyau 5.14.0-427.13.1.el9_4.x86_64 en service, 5.14.0-503.11.1.el9_5.x86_64 installé')
  await expect(row).toContainText('2 services')
  await expect(row).toContainText('nginx, sshd')
  // Its Grafana image is built on Alpine 3.20, no longer maintained in the frozen dates.
  await expect(row).toContainText('Image docker.io/grafana/grafana:11.3.0 (alpine 3.20.3) : Plus maintenue')
  await expect(page.getByTestId('lifecycle-summary')).toContainText('machine')
  // The summary counts every machine of the bench, not this one only.
  await expect(page.getByTestId('lifecycle-summary')).toContainText(/images? hors support/)
})

test('updates the packages that have a security fix, as a remediation', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('maj')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'maj' })).toBeVisible()

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-maj-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18429')
  await page.getByLabel('Clé SSH').selectOption({ label: 'maj' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  await page.getByRole('button', { name: 'Relever maintenant' }).click()
  await expect(page.getByTestId('software-date')).toContainText('relevés le')
  await page.goto('/vulnerabilities')
  await page.getByRole('button', { name: 'Relire les avis maintenant' }).click()

  await page.goto('/lifecycle')
  const prepare = page.getByRole('button', { name: 'Préparer la mise à jour — srv-maj-01' })
  await expect(async () => {
    await page.reload()
    await expect(prepare).toBeVisible({ timeout: 2000 })
  }).toPass({ timeout: 30_000 })
  await prepare.click()

  await expect(page.getByRole('heading', { name: 'Mise à jour — srv-maj-01' })).toBeVisible()
  await expect(page.getByTestId('remedy-status')).toContainText('2 paquets mis à jour')
  const packages = page.getByTestId('update-packages')
  await expect(packages.getByRole('row').filter({ hasText: 'nginx' })).toContainText('1:1.20.1-22.el9_6')
  await expect(packages.getByRole('row').filter({ hasText: 'bash' })).toContainText('CVE-2026-0003, CVE-2026-0005')
  // Packages inside images are not part of it.
  await expect(packages).not.toContainText('libcrypto3')
  await expect(page.getByTestId('remedy-playbook')).toContainText('ansible.builtin.dnf:')
  await expect(page.getByTestId('remedy-playbook')).toContainText('update_only: true')

  await page.getByRole('button', { name: 'Simuler' }).click()
  await expect(page.getByTestId('remedy-run').first()).toContainText('Terminée')
  await page.getByLabel(/J’ai lu le playbook ci-dessous/).check()
  await page.getByRole('button', { name: 'Appliquer' }).click()
  await expect(page.getByTestId('remedy-status')).toContainText('Appliquée', { timeout: 20_000 })
  await expect(page.getByTestId('remedy-next')).toContainText('Les logiciels sont relevés après chaque application')

  await page.goto('/compliance')
  await expect(page.getByTestId('remediations').getByRole('row').filter({ hasText: 'srv-maj-01' })).toContainText('Mise à jour')
})
