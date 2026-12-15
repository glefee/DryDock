import { expect, signIn, test } from './fixtures'

test('finds the vulnerabilities of a machine, the exploited one first', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('vulns')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'vulns' })).toBeVisible()

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-vuln-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'vulns' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  await page.getByRole('button', { name: 'Relever maintenant' }).click()
  await expect(page.getByTestId('software-date')).toContainText('relevés le')

  // The advisories are read once the release of the machine is known.
  await page.goto('/vulnerabilities')
  await page.getByRole('button', { name: 'Relire les avis maintenant' }).click()
  await expect(page.getByTestId('feeds')).toContainText('Relecture demandée')
  await expect(page.getByRole('alert')).toHaveCount(0)
  const rows = page.getByTestId('vulns').getByRole('row')
  await expect(async () => {
    await page.reload()
    await expect(rows.filter({ hasText: 'CVE-2026-0001' })).toHaveCount(1, { timeout: 2000 })
  }).toPass({ timeout: 30_000 })
  await expect(page.getByTestId('feeds')).toContainText('Avis lus le')

  // Known exploited first; the CVE fixed by a backport is not there.
  await expect(rows.nth(1)).toContainText('CVE-2026-0001')
  await expect(rows.nth(1)).toContainText('Exploitée, rançongiciel')
  await expect(rows.nth(1)).toContainText('Critique')
  await expect(rows.nth(1)).toContainText('94,2 %')
  await expect(rows.nth(2)).toContainText('CVE-2026-0004')
  await expect(page.getByTestId('vulns')).not.toContainText('CVE-2025-0002')

  // The headings explain their column and sort it; the machine count opens the machines.
  const epss = page.getByTestId('vulns').getByRole('columnheader', { name: 'EPSS' })
  await epss.getByRole('button').hover()
  await expect(page.getByRole('tooltip')).toContainText('30 jours')
  const id = page.getByTestId('vulns').getByRole('columnheader', { name: 'Vulnérabilité' })
  await id.getByRole('button').click()
  await expect(id).toHaveAttribute('aria-sort', 'ascending')
  await expect(rows.nth(1)).toContainText('CVE-2026-0001')
  await id.getByRole('button').click()
  await expect(id).toHaveAttribute('aria-sort', 'descending')
  await expect(rows.nth(1)).not.toContainText('CVE-2026-0001')
  await id.getByRole('button').click()
  await expect(id).not.toHaveAttribute('aria-sort', /./)
  await expect(rows.nth(1)).toContainText('CVE-2026-0001')
  await rows.nth(1).getByRole('link', { name: /^\d+ machines? touchées?, voir (laquelle|lesquelles)$/ }).click()
  await expect(page).toHaveURL(/\/vulnerabilities\/CVE-2026-0001#affected$/)
  await expect(page.getByTestId('affected')).toBeInViewport()
  await page.goBack()
  await expect(rows.nth(1)).toContainText('CVE-2026-0001')

  // The CVE List describes each CVE; the stacks sort them by system and application.
  await expect(async () => {
    await page.reload()
    await expect(rows.nth(1).getByTestId('cve-gist')).toContainText('nginx: heap overflow in the HTTP/2 module', { timeout: 2000 })
  }).toPass({ timeout: 30_000 })
  const stacks = page.getByTestId('stacks').getByRole('row')
  await expect(stacks.filter({ hasText: 'nginx' }).first()).toContainText('Application')
  await stacks.getByRole('link', { name: 'docker.io/grafana/grafana:11.3.0' }).click()
  await expect(page.getByTestId('stack-scope')).toContainText('docker.io/grafana/grafana:11.3.0')
  await expect(page.getByTestId('vulns')).toContainText('CVE-2026-0004')
  await expect(page.getByTestId('vulns')).not.toContainText('CVE-2026-0001')
  await page.getByRole('link', { name: 'Toutes les piles' }).click()
  await expect(page.getByTestId('stack-scope')).toHaveCount(0)
  // A reading of the feeds rebuilds the findings: the list may be empty for a moment.
  await expect(async () => {
    await page.reload()
    await expect(page.getByTestId('vulns')).toContainText('CVE-2026-0001', { timeout: 2000 })
  }).toPass({ timeout: 30_000 })

  await page.getByLabel('Rechercher').fill('bash')
  await page.getByLabel('Rechercher').press('Enter')
  await expect(rows).toHaveCount(3)
  await page.getByLabel('Rechercher').fill('')
  await page.getByLabel('Rechercher').press('Enter')
  await expect(rows).not.toHaveCount(3)
  await page.getByLabel('Exploitées seulement').check()
  await expect(rows).toHaveCount(2)

  await rows.nth(1).getByRole('link', { name: 'CVE-2026-0001' }).click()
  await expect(page.getByRole('heading', { name: 'CVE-2026-0001' })).toBeVisible()
  await expect(page.getByTestId('vuln-verdict')).toContainText('Exploitée dans la nature, y compris par des rançongiciels.')
  await expect(page.getByTestId('vuln-kev')).toContainText('nginx Remote Code Execution Vulnerability')
  const affected = page.getByTestId('affected').getByRole('row').filter({ hasText: 'srv-vuln-01' })
  await expect(affected).toContainText('1:1.20.1-14.el9_2.1')
  await expect(affected).toContainText('1:1.20.1-22.el9_6')
  await expect(page.getByTestId('advisory')).toContainText('RLSA-2026:0101')
  await expect(page.getByRole('link', { name: 'Lire l’avis de la distribution' })).toHaveAttribute('href', 'https://errata.rockylinux.org/RLSA-2026:0101')
  const record = page.getByTestId('cve-record')
  await expect(record.getByTestId('cve-description')).toContainText('A fictional heap-based buffer overflow')
  await expect(record.getByTestId('cwe')).toHaveText(['CWE-122 · Heap-based Buffer Overflow', 'CWE-787 · Out-of-bounds Write'])
  // The javascript: reference of the record is dropped.
  await expect(record.getByTestId('cve-references').getByRole('link')).toHaveCount(2)
  await expect(record.getByRole('link', { name: 'nginx advisory' })).toHaveAttribute('rel', 'noopener noreferrer nofollow')
  await expect(record.getByTestId('cve-org')).toHaveAttribute('href', 'https://www.cve.org/CVERecord?id=CVE-2026-0001')

  // A CVE the list does not know.
  await page.goto('/vulnerabilities/CVE-2026-0005')
  await expect(page.getByTestId('cve-record-none')).toBeVisible()

  // A package inside a container image.
  await page.goto('/vulnerabilities/CVE-2026-0004')
  await expect(page.getByTestId('affected').getByRole('row').filter({ hasText: 'srv-vuln-01' })).toContainText('dans l’image docker.io/grafana/grafana:11.3.0')

  await page.goto('/urgent')
  await expect(page.getByRole('heading', { name: 'Vulnérabilités urgentes' })).toBeVisible()
  const urgent = page.getByTestId('vulns').getByRole('row')
  await expect(urgent.filter({ hasText: 'CVE-2026-0001' })).toHaveCount(1)
  await expect(urgent.filter({ hasText: 'CVE-2026-0003' })).toHaveCount(0)

  await page.goto('/inventory')
  await page.getByRole('link', { name: 'srv-vuln-01' }).click()
  await expect(page.getByTestId('machine-vulns')).toContainText('4 vulnérabilités, dont 1 exploitée')
  await page.getByRole('link', { name: 'Voir les 4 vulnérabilités de cette machine' }).click()
  await expect(page.getByTestId('vuln-scope')).toContainText('srv-vuln-01')
})

test('a risk is accepted by two persons and leaves the count', async ({ page, browser, problems }) => {
  await signIn(page, 'admin', '/vulnerabilities/CVE-2026-0003')
  await expect(page.getByTestId('vuln-verdict')).toContainText(/\d+ machines? à traiter/)

  await page.getByLabel('Machine', { exact: true }).selectOption({ label: 'srv-vuln-01' })
  await page.getByLabel('Justification').fill('Machine sans compte local autre que les administrateurs.')
  await page.getByRole('button', { name: 'Demander l’acceptation' }).click()
  const risk = page.getByTestId('risks').getByRole('row').filter({ hasText: 'srv-vuln-01' })
  await expect(risk).toContainText('À approuver')

  problems.expected.push('403')
  await risk.getByRole('button', { name: 'Approuver' }).click()
  await expect(page.getByRole('alert')).toContainText('L’approbation revient à une autre personne que l’auteur.')

  const context = await browser.newContext({ locale: 'fr-FR' })
  const reviewer = await context.newPage()
  await signIn(reviewer, 'reviewer', '/vulnerabilities/CVE-2026-0003')
  await reviewer.getByTestId('risks').getByRole('row').filter({ hasText: 'srv-vuln-01' }).getByRole('button', { name: 'Approuver' }).click()
  await expect(reviewer.getByTestId('risks').getByRole('row').filter({ hasText: 'srv-vuln-01' })).toContainText('En vigueur')
  await context.close()

  await page.reload()
  await expect(page.getByTestId('affected').getByRole('row').filter({ hasText: 'srv-vuln-01' })).toContainText('Risque accepté')
  // The count is read with the list it summarises: a refresh of the advisories may still be matching other machines.
  const text = await page.getByTestId('vuln-verdict').innerText()
  const counted = text.includes('Aucune machine') ? 0 : Number(text.match(/(\d+) machines? à traiter/)?.[1])
  const open = await page
    .getByTestId('affected')
    .locator('tbody tr')
    .evaluateAll((rows) => new Set(rows.filter((row) => !row.querySelector('td .hint')).map((row) => row.querySelector('td a')?.textContent)).size)
  expect(counted).toBe(open)
  await expect(page.getByTestId('vuln-verdict')).toContainText('1 risque accepté')
})

test('a viewer reads vulnerabilities and decides nothing', async ({ page }) => {
  await signIn(page, 'viewer', '/vulnerabilities')
  await expect(page.getByTestId('vulns')).toContainText('CVE-2026-0001')
  await expect(page.getByRole('button', { name: 'Relire les avis maintenant' })).toHaveCount(0)
  await page.goto('/vulnerabilities/CVE-2026-0001')
  await expect(page.getByTestId('affected')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Demander l’acceptation' })).toHaveCount(0)
})
