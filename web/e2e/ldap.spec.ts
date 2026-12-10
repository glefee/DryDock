import type { Page } from '@playwright/test'

import { expect, signIn, test } from './fixtures'
import { totp } from './totp'

const CA = 'http://127.0.0.1:18453/ca.pem'
const BASE = 'dc=drydock,dc=test'

async function approve(page: Page, path: string, testid: string, about = '') {
  await page.goto(path)
  const pending = page.getByTestId(testid).filter({ hasText: about }).first()
  await pending.getByRole('button', { name: 'Approuver' }).click()
}

test('turns the directory on under four eyes, then a person of it enrols and signs in', async ({ page, browser, request }) => {
  const zoe = await (await browser.newContext({ locale: 'fr-FR' })).newPage()
  await signIn(zoe, 'reviewer', '/settings/authentication')
  await signIn(page, 'admin', '/settings/authentication')
  await expect(page.getByTestId('auth-ldap')).toContainText('Désactivé')
  await page.getByTestId('auth-ldap-open').click()
  await expect(page.getByTestId('ldap-state')).toContainText('Désactivé')

  await page.getByTestId('ldap-urls').fill('ldaps://127.0.0.1:18452')
  await page.getByTestId('ldap-ca').fill(await (await request.get(CA)).text())
  await page.getByTestId('ldap-bind-dn').fill(`uid=svc-drydock,ou=services,${BASE}`)
  await page.getByTestId('ldap-bind-password').fill('devldap-service')
  await page.getByTestId('ldap-user-base').fill(`ou=people,${BASE}`)
  await page.getByTestId('ldap-user-filter').fill('(objectClass=inetOrgPerson)')
  await page.getByTestId('ldap-admin-group').fill(`cn=drydock-admins,ou=groups,${BASE}`)
  await page.getByTestId('ldap-operator-group').fill(`cn=exploitation,ou=groups,${BASE}`)
  await expect(page.getByTestId('ldap-save')).toBeDisabled()

  await page.getByTestId('ldap-test-username').fill('o.petit')
  await page.getByTestId('ldap-test-password').fill('pas le bon')
  await page.getByTestId('ldap-test').click()
  await expect(page.getByTestId('ldap-result')).toContainText('Mot de passe refusé')
  await page.getByTestId('ldap-test-password').fill('devldap-oscar')
  await page.getByTestId('ldap-test').click()
  await expect(page.getByTestId('ldap-result')).toContainText('Rôle donné : Administrateur')
  await expect(page.getByTestId('ldap-result')).toContainText('Groupes : drydock-admins, exploitation')
  await page.getByTestId('ldap-save').click()
  await expect(page.getByTestId('ldap-applied')).toContainText('Changement proposé')

  await approve(zoe, '/settings/authentication/ldap', 'ldap-pending')
  await expect(zoe.getByTestId('ldap-applied')).toContainText('Changement appliqué')
  await expect(zoe.getByTestId('ldap-state')).toContainText('Activé')
  await expect(zoe.getByTestId('ldap-password-stored')).toBeVisible()

  // The first sign-in records the person; without a second factor it goes no further.
  const oscar = await (await browser.newContext({ locale: 'fr-FR' })).newPage()
  await oscar.goto('/login')
  await expect(oscar.getByTestId('signin-local')).toContainText('ou avec l’annuaire')
  await oscar.getByLabel('Identifiant').fill('o.petit')
  await oscar.getByLabel('Mot de passe').fill('devldap-oscar')
  await oscar.getByRole('button', { name: 'Continuer' }).click()
  await expect(oscar.getByRole('alert')).toContainText('Identifiant ou mot de passe incorrect')

  await page.goto('/settings/authentication')
  const row = page.getByTestId('auth-users').getByRole('row').filter({ hasText: 'o.petit' })
  await expect(row).toContainText('annuaire')
  await expect(row).toContainText('Administrateur')
  await expect(row.getByRole('combobox')).toHaveCount(0)
  await row.getByRole('button', { name: /lien/i }).click()
  await expect(page.getByTestId('auth-applied')).toContainText('Changement proposé')
  await approve(zoe, '/settings/authentication', 'auth-pending', 'o.petit')
  const link = (await zoe.getByTestId('auth-link').locator('code').textContent()) ?? ''

  await oscar.goto(new URL(link).pathname + new URL(link).hash)
  await expect(oscar.getByText('Votre mot de passe reste celui de l’annuaire')).toBeVisible()
  const secret = (await oscar.getByTestId('enroll-secret').textContent()) ?? ''
  await oscar.getByTestId('enroll-directory-password').fill('un autre mot de passe')
  await oscar.getByLabel('Code affiché par l’application').fill(totp(secret))
  await oscar.getByRole('button', { name: 'Enregistrer' }).click()
  await expect(oscar.getByRole('alert')).toContainText('L’annuaire refuse ce mot de passe')
  await oscar.getByTestId('enroll-directory-password').fill('devldap-oscar')
  await oscar.getByLabel('Code affiché par l’application').fill(totp(secret))
  await oscar.getByRole('button', { name: 'Enregistrer' }).click()
  await expect(oscar.getByTestId('enroll-done')).toBeVisible()

  await oscar.goto('/login')
  await oscar.getByLabel('Identifiant').fill('o.petit')
  await oscar.getByLabel('Mot de passe').fill('devldap-oscar')
  await oscar.getByRole('button', { name: 'Continuer' }).click()
  await oscar.getByLabel('Code de votre application d’authentification').fill(totp(secret, Date.now() + 30_000))
  await oscar.getByRole('button', { name: 'Vérifier' }).click()
  await expect(oscar.getByTestId('account-name')).toHaveText('Oscar Petit')
  await expect(oscar.getByTestId('account-role')).toHaveText('Administrateur')
  await oscar.context().close()
  await zoe.context().close()
})
