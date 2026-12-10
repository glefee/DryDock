import { expect, signIn, test } from './fixtures'

test('session lifetimes change within their bounds, under four eyes', async ({ page, browser }) => {
  const zoe = await (await browser.newContext({ locale: 'fr-FR' })).newPage()
  await signIn(zoe, 'reviewer', '/settings/authentication')
  await signIn(page, 'admin', '/settings/authentication')

  await expect(page.getByTestId('policy-lifetime')).toHaveValue('8')
  await expect(page.getByTestId('policy-idle')).toHaveValue('30')
  await expect(page.getByTestId('policy-save')).toHaveCount(0)

  await page.getByTestId('policy-lifetime').fill('13')
  await expect(page.getByTestId('policy-save')).toBeDisabled()
  await page.getByTestId('policy-lifetime').fill('10')
  await page.getByTestId('policy-idle').fill('4')
  await expect(page.getByTestId('policy-save')).toBeDisabled()
  await page.getByTestId('policy-idle').fill('60')
  await expect(page.getByTestId('policy-save')).toHaveText('Proposer ces durées')
  await page.getByTestId('policy-save').click()
  await expect(page.getByTestId('auth-applied')).toContainText('Changement proposé')
  await expect(page.getByTestId('policy-lifetime')).toHaveValue('8')

  await zoe.reload()
  const change = zoe.getByTestId('auth-pending').filter({ hasText: 'durées de session : 10 h, 60 min' })
  await change.getByRole('button', { name: 'Approuver' }).click()
  await expect(zoe.getByTestId('auth-applied')).toContainText('Changement appliqué')
  await expect(zoe.getByTestId('policy-lifetime')).toHaveValue('10')
  await expect(zoe.getByTestId('policy-idle')).toHaveValue('60')
  await expect(zoe.getByTestId('auth-history')).toContainText('durées de session : 10 h, 60 min')
})
