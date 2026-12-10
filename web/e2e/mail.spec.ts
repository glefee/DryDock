import { expect, signIn, test } from './fixtures'
import { MAILBOX, proposeMail } from './mail'

interface Mail {
  to: string[]
  subject: string
  body: string
}

test('sets the mail server from the console after a test, under four eyes', async ({ page, browser, request }) => {
  const zoeContext = await browser.newContext({ locale: 'fr-FR' })
  const zoe = await zoeContext.newPage()
  await signIn(zoe, 'reviewer', '/settings/mail')
  await signIn(page, 'admin', '/settings')
  await page.getByTestId('settings-menu-mail').click()
  await expect(page.getByTestId('mail-source')).toContainText('Non configurée')

  // A closed port fails at the first stage, with advice.
  await page.getByLabel('Serveur', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port').fill('1')
  await page.getByLabel('Expéditeur').fill('drydock@drydock.test')
  await page.getByTestId('mail-test').click()
  await expect(page.getByTestId('mail-result')).toContainText('Serveur injoignable : 127.0.0.1:1')
  await expect(page.getByTestId('mail-save')).toBeDisabled()

  await proposeMail(page)
  const pending = page.getByTestId('mail-pending')
  await expect(pending).toContainText('modifier la messagerie')
  await expect(pending.getByRole('button', { name: 'Approuver' })).toHaveCount(0)

  await zoe.reload()
  const review = zoe.getByTestId('mail-pending')
  await expect(review.getByRole('table')).toContainText('127.0.0.1:18450')
  await expect(review.getByRole('table')).toContainText('securite@drydock.test')
  await review.getByRole('button', { name: 'Approuver' }).click()
  await expect(zoe.getByTestId('mail-applied')).toContainText('Changement appliqué')
  await expect(zoe.getByTestId('mail-source')).toContainText('Console')
  await expect(zoe.getByTestId('mail-password-stored')).toHaveCount(0)

  // The test reached the mailbox, and the approval reached the security address.
  await expect
    .poll(async () => {
      const mails = (await (await request.get(MAILBOX)).json()) as Mail[]
      return {
        test: mails.some((m) => m.to.includes('alice@drydock.test') && m.subject.includes('message de test')),
        notice: mails.some((m) => m.to.includes('securite@drydock.test') && m.subject.includes('appliquée')),
      }
    })
    .toEqual({ test: true, notice: true })

  // The change is in the history of the authentication.
  await page.goto('/settings/authentication')
  await expect(page.getByTestId('auth-history')).toContainText('modifier la messagerie')
  await zoeContext.close()
})
