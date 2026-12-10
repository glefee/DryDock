import { expect, signIn, test } from './fixtures'

test('a maintenance window holds back an application and a batch goes one machine first', async ({ page, problems }) => {
  test.setTimeout(90_000)
  // The baseline and the "maj" key come from the earlier test files.
  await signIn(page, 'admin', '/inventory/groups')
  await page.getByLabel('Groupe', { exact: true }).fill('fenetre')
  await page.getByRole('button', { name: 'Créer le groupe' }).click()
  await page.getByLabel('Profil de conformité — fenetre').selectOption({ label: 'High level' })

  // A closed window: one hour, the day after tomorrow, in the middle of the night.
  const day = ((new Date().getUTCDay() + 2) % 7 || 7) as number
  const zone = page.locator('#windows-title').locator('xpath=ancestor::section')
  await zone.getByLabel('Fenêtres du groupe').selectOption({ label: 'fenetre' })
  await expect(zone.getByText('Aucune fenêtre')).toBeVisible()
  const names = ['', 'lun.', 'mar.', 'mer.', 'jeu.', 'ven.', 'sam.', 'dim.']
  await zone.getByLabel(names[day] as string, { exact: true }).check()
  await zone.getByLabel('Début').fill('03:00')
  await zone.getByLabel('Durée (heures)').fill('1')
  await zone.getByLabel('Fuseau horaire').fill('UTC')
  await zone.getByRole('button', { name: 'Ajouter la fenêtre' }).click()
  await expect(zone.getByTestId('windows')).toContainText(`Fermée ${names[day]} · 03:00 pendant 1 h (UTC)`)

  for (const name of ['srv-win-01', 'srv-win-02']) {
    await page.goto('/inventory/new')
    await page.getByLabel('Machine', { exact: true }).fill(name)
    await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
    await page.getByLabel('Port', { exact: true }).fill('18429')
    await page.getByLabel('Clé SSH').selectOption({ label: 'maj' })
    await page.getByLabel('fenetre', { exact: true }).check()
    await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
    await page.getByRole('button', { name: 'Tester la connexion' }).click()
    await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
    await expect(page.getByTestId('machine-status')).toContainText('Joignable')
    await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
    await expect(page.getByTestId('report-history')).toContainText('66,7 %')
  }

  await page.goto('/inventory/groups')
  await page.getByRole('button', { name: 'Corriger les échecs — fenetre' }).click()
  await expect(page.getByTestId('batch-canary')).toContainText('d’abord sur une seule machine')
  const batch = page.url()
  await page.getByLabel(/J’ai lu chaque playbook distinct/).check()
  problems.expected.push('409')
  await page.getByRole('button', { name: /Appliquer d’abord sur srv-win-0/ }).click()
  await expect(page.getByTestId('batch')).toContainText('La machine ne peut être modifiée que pendant les fenêtres de maintenance de ses groupes.')
  await expect(page.getByTestId('batch').getByRole('row').filter({ has: page.getByText('Appliquée', { exact: true }) })).toHaveCount(0)

  // Open the group all week: the first machine goes, then the other.
  await page.goto('/inventory/groups')
  await zone.getByLabel('Fenêtres du groupe').selectOption({ label: 'fenetre' })
  await zone.getByRole('button', { name: 'Retirer' }).click()
  await expect(zone.getByText('Aucune fenêtre')).toBeVisible()
  await page.goto(batch)
  await page.getByLabel(/J’ai lu chaque playbook distinct/).check()
  await page.getByRole('button', { name: /Appliquer d’abord sur srv-win-0/ }).click()
  const rows = page.getByTestId('batch').getByRole('row')
  await expect(rows.filter({ has: page.getByText('Appliquée', { exact: true }) })).toHaveCount(1, { timeout: 20_000 })
  await page.getByLabel(/J’ai lu chaque playbook distinct|J’ai lu le playbook/).check()
  await page.getByRole('button', { name: 'Appliquer sur la machine restante' }).click()
  await expect(rows.filter({ has: page.getByText('Appliquée', { exact: true }) })).toHaveCount(2, { timeout: 20_000 })
})
