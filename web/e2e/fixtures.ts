import { expect, test as base, type Page } from '@playwright/test'

export const USERS = {
  admin: 'Alice Martin',
  reviewer: 'Zoé Garnier',
  operator: 'Oscar Petit',
  viewer: 'Victor Roux',
  outsider: 'Nora Blanc',
} as const

export async function signIn(page: Page, user: keyof typeof USERS = 'admin', path = '/') {
  await page.goto(path)
  await page.getByTestId('signin-sso').click()
  await page.getByRole('link', { name: USERS[user] }).click()
  // Wait past the callback page.
  await page.waitForURL((url) => url.port === '18443' && !url.pathname.startsWith('/auth/'))
  await page.waitForLoadState('load')
}

export const test = base.extend<{ problems: { expected: string[] } }>({
  problems: [
    async ({ page }, use) => {
      const seen: string[] = []
      const problems = { expected: [] as string[] }
      page.on('console', (message) => {
        if (message.type() !== 'error') return
        // An anonymous visitor gets an expected 401 from /api/v1/session.
        if (message.location().url.endsWith('/api/v1/session') && message.text().includes('401')) return
        seen.push(`console: ${message.text()}`)
      })
      page.on('pageerror', (error) => seen.push(`exception: ${error.message}`))
      await page.addInitScript(() => {
        document.addEventListener('securitypolicyviolation', (event) => {
          console.error(`CSP violation: ${event.violatedDirective} ${event.blockedURI}`)
        })
      })
      await use(problems)
      expect(seen.filter((problem) => !problems.expected.some((text) => problem.includes(text)))).toEqual([])
    },
    { auto: true },
  ],
})

export { expect }
