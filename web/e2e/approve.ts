import type { Page } from '@playwright/test'

import { expect } from './fixtures'

// approve approves the pending authentication change that mentions `about`.
export async function approve(page: Page, about: string | RegExp) {
  await page.goto('/settings/authentication')
  const pending = page.getByTestId('auth-pending').filter({ hasText: about })
  await expect(pending.first()).toBeVisible()
  await pending.first().getByRole('button', { name: 'Approuver' }).click()
  await expect(page.getByTestId('auth-applied')).toContainText('Changement appliqué')
}
