import type { Page } from '@playwright/test'

import { expect } from './fixtures'

export const MAILBOX = 'http://127.0.0.1:18451/messages'

// proposeMail tests the e2e mail server from the console, then proposes it.
export async function proposeMail(page: Page) {
  await page.goto('/settings/mail')
  await page.getByRole('button', { name: 'Mailjet' }).click()
  await page.getByTestId('mail-host').fill('127.0.0.1')
  await page.getByTestId('mail-port').fill('18450')
  await page.getByTestId('mail-sender').fill('Drydock <drydock@drydock.test>')
  await page.getByTestId('mail-notify').fill('securite@drydock.test')
  await expect(page.getByTestId('mail-save')).toBeDisabled()
  await page.getByTestId('mail-test').click()
  await expect(page.getByTestId('mail-result')).toContainText('Courriel remis au serveur pour alice@drydock.test')
  await page.getByTestId('mail-save').click()
  await expect(page.getByTestId('mail-applied')).toContainText('Changement proposé')
}
