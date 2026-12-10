import type { Browser } from '@playwright/test'

import { expect, signIn, test } from './fixtures'
import { totp } from './totp'
import { approve } from './approve'

async function adminPage(browser: Browser, user: 'admin' | 'reviewer') {
  const context = await browser.newContext({ locale: 'fr-FR' })
  const page = await context.newPage()
  await signIn(page, user, '/settings/authentication')
  return page
}

test('enrols a local account under four eyes and signs it in with a second factor', async ({ page, browser }) => {
  const username = `lea.${Date.now() % 1_000_000}`
  const password = 'une phrase assez longue pour Drydock'
  // Two administrators of the identity provider: every change waits for the other one.
  const zoe = await adminPage(browser, 'reviewer')
  await signIn(page, 'admin', '/settings/authentication')
  await expect(page.getByTestId('auth-four-eyes')).toContainText('Exigés')

  const toggle = page.getByTestId('auth-local-toggle')
  if ((await toggle.textContent())?.includes('Activer')) {
    await toggle.click()
    await expect(page.getByTestId('auth-applied')).toContainText('Changement proposé')
    await expect(page.getByTestId('auth-pending')).toContainText('activer les comptes internes')
    await expect(page.getByTestId('auth-pending').getByRole('button', { name: 'Approuver' })).toHaveCount(0)
    await approve(zoe, /^(?!.*désactiver).*activer les comptes internes/)
    await page.reload()
  }
  await expect(page.getByTestId('auth-methods')).toContainText('Comptes internes')

  await page.getByLabel('Nom', { exact: true }).fill('Léa Moreau')
  await page.getByLabel('Identifiant').fill(username)
  await page.getByRole('combobox', { name: 'Rôle', exact: true }).selectOption('operator')
  await page.getByRole('button', { name: 'Créer le lien d’inscription' }).click()
  await expect(page.getByTestId('auth-applied')).toContainText('Changement proposé')
  await expect(page.getByTestId('auth-link')).toHaveCount(0)

  // The link goes to the administrator who approves, and only once.
  await approve(zoe, `créer le compte ${username}`)
  const link = (await zoe.getByTestId('auth-link').locator('code').textContent()) ?? ''
  expect(link).toMatch(/\/enroll#ddl_[A-Za-z0-9_-]{43}$/)
  await zoe.reload()
  await expect(zoe.getByTestId('auth-link')).toHaveCount(0)
  await expect(zoe.getByTestId('auth-users').getByRole('row').filter({ hasText: username })).toContainText('Inscription en cours')

  const lea = await (await browser.newContext({ locale: 'fr-FR' })).newPage()
  await lea.goto(new URL(link).pathname + new URL(link).hash)
  await expect(lea.getByRole('heading', { name: 'Inscription' })).toBeVisible()
  // The secret leaves the address bar at once.
  expect(lea.url()).not.toContain('#')
  const secret = (await lea.getByTestId('enroll-secret').textContent()) ?? ''
  await lea.getByLabel('Mot de passe', { exact: true }).fill('passwordpassword')
  await lea.getByLabel('Confirmation').fill('passwordpassword')
  await lea.getByLabel('Code affiché par l’application').fill(totp(secret))
  await lea.getByRole('button', { name: 'Enregistrer' }).click()
  await expect(lea.getByRole('alert')).toContainText('listes de mots de passe compromis')

  await lea.getByLabel('Mot de passe', { exact: true }).fill(password)
  await lea.getByLabel('Confirmation').fill(password)
  await lea.getByLabel('Code affiché par l’application').fill(totp(secret))
  await lea.getByRole('button', { name: 'Enregistrer' }).click()
  await expect(lea.getByTestId('enroll-done')).toContainText('Vos identifiants sont enregistrés')

  // Sign in: a wrong password, then the password and the code of the next step.
  await lea.goto('/login')
  await lea.getByLabel('Identifiant').fill(username)
  await lea.getByLabel('Mot de passe').fill('pas le bon mot de passe')
  await lea.getByRole('button', { name: 'Continuer' }).click()
  await expect(lea.getByRole('alert')).toContainText('Identifiant ou mot de passe incorrect')
  await lea.getByLabel('Mot de passe').fill(password)
  await lea.getByRole('button', { name: 'Continuer' }).click()
  await lea.getByLabel('Code de votre application d’authentification').fill(totp(secret, Date.now() + 30_000))
  await lea.getByRole('button', { name: 'Vérifier' }).click()
  await expect(lea.getByTestId('account-name')).toHaveText('Léa Moreau')
  await expect(lea.getByTestId('account-role')).toHaveText('Opérateur')
  await lea.context().close()

  // Clean up: delete the account, then turn local accounts off again.
  page.once('dialog', (dialog) => void dialog.accept())
  await page.reload()
  await page.getByTestId('auth-users').getByRole('row').filter({ hasText: username }).getByRole('button', { name: 'Supprimer' }).click()
  await expect(page.getByTestId('auth-applied')).toContainText('Changement proposé')
  await approve(zoe, `supprimer le compte ${username}`)
  await page.reload()
  await page.getByTestId('auth-local-toggle').click()
  await approve(zoe, 'désactiver les comptes internes')
  await page.reload()
  await expect(page.getByTestId('auth-local')).toContainText('Désactivés')
  await zoe.context().close()
})
