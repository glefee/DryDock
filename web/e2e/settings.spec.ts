import { expect, signIn, test } from './fixtures'

test('the side menu leads to every setting and shows its state', async ({ page }) => {
  await signIn(page, 'admin', '/settings')
  await expect(page).toHaveURL(/\/settings\/network$/)
  const menu = page.getByTestId('settings-menu')
  await expect(menu.getByTestId('settings-menu-network')).toHaveAttribute('aria-current', 'page')
  await expect(menu.getByTestId('settings-menu-network')).toContainText('adresses publiques, en HTTPS')
  await expect(menu.getByTestId('settings-menu-compliance')).toContainText(/\d+ %/)
  await expect(menu.getByTestId('settings-menu-authentication')).toContainText(/\d+ h \/ \d+ min/)

  await menu.getByTestId('settings-menu-compliance').click()
  await expect(page).toHaveURL(/\/settings\/compliance$/)
  await expect(page.getByTestId('compliance-target')).toBeVisible()
  await expect(menu.getByTestId('settings-menu-compliance')).toHaveAttribute('aria-current', 'page')

  await menu.getByTestId('settings-menu-authentication').click()
  await expect(page.locator('#auth-title')).toBeVisible()
  await menu.getByTestId('settings-menu-mail').click()
  await expect(page.getByTestId('mail-source')).toBeVisible()
})

test('a viewer reaches no setting', async ({ page }) => {
  await signIn(page, 'viewer', '/settings/mail')
  await expect(page.getByText('Les réglages sont réservés aux administrateurs.')).toBeVisible()
  await expect(page.getByTestId('settings-menu')).toHaveCount(0)
})
