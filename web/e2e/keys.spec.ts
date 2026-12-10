import { approve } from './approve'
import { expect, signIn, test } from './fixtures'
import { totp } from './totp'

test('a local account records a security key, signs in with it and removes it', async ({ page, browser }) => {
  const username = `kim.${Date.now() % 1_000_000}`
  const password = 'une phrase assez longue pour une clé'
  const zoe = await (await browser.newContext({ locale: 'fr-FR' })).newPage()
  await signIn(zoe, 'reviewer', '/settings/authentication')
  await signIn(page, 'admin', '/settings/authentication')

  const toggle = page.getByTestId('auth-local-toggle')
  const wasOff = (await toggle.textContent())?.includes('Activer') ?? false
  if (wasOff) {
    await toggle.click()
    await approve(zoe, /^(?!.*désactiver).*activer les comptes internes/)
    await page.reload()
  }
  await page.getByLabel('Nom', { exact: true }).fill('Kim Laurent')
  await page.getByLabel('Identifiant').fill(username)
  await page.getByRole('button', { name: 'Créer le lien d’inscription' }).click()
  await approve(zoe, `créer le compte ${username}`)
  const link = (await zoe.getByTestId('auth-link').locator('code').textContent()) ?? ''

  // Enrol, then sign in with the password and a code: the session is recent.
  const kim = await (await browser.newContext({ locale: 'fr-FR' })).newPage()
  await kim.goto(new URL(link).pathname + new URL(link).hash)
  const secret = (await kim.getByTestId('enroll-secret').textContent()) ?? ''
  await kim.getByLabel('Mot de passe', { exact: true }).fill(password)
  await kim.getByLabel('Confirmation').fill(password)
  await kim.getByLabel('Code affiché par l’application').fill(totp(secret))
  await kim.getByRole('button', { name: 'Enregistrer' }).click()
  await expect(kim.getByTestId('enroll-done')).toBeVisible()
  await kim.goto('/login')
  await kim.getByLabel('Identifiant').fill(username)
  await kim.getByLabel('Mot de passe').fill(password)
  await kim.getByRole('button', { name: 'Continuer' }).click()
  await kim.getByLabel('Code de votre application d’authentification').fill(totp(secret, Date.now() + 30_000))
  await kim.getByRole('button', { name: 'Vérifier' }).click()
  await expect(kim.getByTestId('account-name')).toHaveText('Kim Laurent')

  // A security key in software, touched at once.
  const cdp = await kim.context().newCDPSession(kim)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'usb',
      hasResidentKey: false,
      hasUserVerification: false,
      automaticPresenceSimulation: true,
    },
  })

  await kim.getByTestId('account-name').click()
  await expect(kim).toHaveURL(/\/account\/factors$/)
  await expect(kim.getByTestId('factors-list')).toContainText('Application TOTP')
  await kim.getByTestId('factors-name').fill('YubiKey bureau')
  await kim.getByTestId('factors-add').click()
  await expect(kim.getByTestId('factors-added')).toContainText('YubiKey bureau')
  await expect(kim.getByTestId('factors-list')).toContainText('jamais')
  await zoe.goto('/settings/authentication')
  await expect(zoe.getByTestId('auth-users').getByRole('row').filter({ hasText: username })).toContainText('clés de sécurité : 1')

  // The next sign-in offers the key first; the code stays possible.
  await kim.getByRole('button', { name: 'Se déconnecter' }).click()
  await expect(kim.getByTestId('account-name')).toHaveCount(0)
  await kim.goto('/login')
  await kim.getByLabel('Identifiant').fill(username)
  await kim.getByLabel('Mot de passe').fill(password)
  await kim.getByRole('button', { name: 'Continuer' }).click()
  await expect(kim.getByTestId('signin-key')).toContainText('Touchez votre clé de sécurité')
  await kim.getByRole('button', { name: 'Utiliser ma clé de sécurité' }).click()
  await expect(kim.getByTestId('account-name')).toHaveText('Kim Laurent')

  // The key goes; the TOTP application stays.
  await kim.goto('/account/factors')
  await expect(kim.getByTestId('factors-list')).not.toContainText('jamais')
  kim.once('dialog', (dialog) => void dialog.accept())
  await kim.getByTestId('factors-list').getByRole('button', { name: 'Retirer' }).click()
  await expect(kim.getByTestId('factors-list')).not.toContainText('YubiKey bureau')
  await expect(kim.getByTestId('factors-list')).toContainText('Application TOTP')
  await kim.context().close()

  // Clean up.
  page.once('dialog', (dialog) => void dialog.accept())
  await page.goto('/settings/authentication')
  await page.getByTestId('auth-users').getByRole('row').filter({ hasText: username }).getByRole('button', { name: 'Supprimer' }).click()
  await approve(zoe, `supprimer le compte ${username}`)
  if (wasOff) {
    await page.reload()
    await page.getByTestId('auth-local-toggle').click()
    await approve(zoe, 'désactiver les comptes internes')
  }
  await zoe.context().close()
})
