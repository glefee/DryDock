import { test, type Locator, type Page } from '@playwright/test'

import { signIn } from '../e2e/fixtures'
import { totp } from '../e2e/totp'

const LANGUAGES = [
  { code: 'fr', button: 'FR' },
  { code: 'en', button: 'EN' },
] as const

const MARGIN = 24

// capture frames the page from its top down to the end of `until`, across
// the full width, so the title block gives context and nothing is cut.
// BENCH maps the hosts of the test bench to the example hosts the captures show.
const BENCH: Record<string, [string, string][]> = {
  fr: [
    ['ldaps://127.0.0.1:18452', 'ldaps://annuaire.exemple.fr:636'],
    ['127.0.0.1:18452', 'annuaire.exemple.fr'],
    ['http://127.0.0.1:18443', 'https://drydock.exemple.fr'],
    ['http://localhost:18443', 'https://drydock.exemple.fr'],
  ],
  en: [
    ['ldaps://127.0.0.1:18452', 'ldaps://directory.example.org:636'],
    ['127.0.0.1:18452', 'directory.example.org'],
    ['http://127.0.0.1:18443', 'https://drydock.example.org'],
    ['http://localhost:18443', 'https://drydock.example.org'],
  ],
}

// maskBench rewrites the hosts of the test bench, and the mail server of the settings menu.
async function maskBench(page: Page, lang: string) {
  const mail = lang === 'fr' ? 'smtp.exemple.fr' : 'smtp.example.org'
  await page.evaluate(
    ({ pairs, mail }) => {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        let text = node.textContent ?? ''
        for (const [from, to] of pairs) text = text.split(from).join(to)
        if (text !== node.textContent) node.textContent = text
      }
      const status = document.querySelector('[data-testid="settings-menu-mail"] .settings-side-status')
      if (status?.lastChild && /127\.0\.0\.1/.test(status.lastChild.textContent ?? '')) status.lastChild.textContent = ` ${mail}`
    },
    { pairs: BENCH[lang] ?? [], mail },
  )
}

async function capture(page: Page, lang: string, name: string, until: Locator) {
  await maskBench(page, lang)
  await page.evaluate(() => window.scrollTo(0, 0))
  const box = await until.boundingBox()
  if (!box) throw new Error(`${name}: nothing to capture`)
  const width = page.viewportSize()?.width ?? 1280
  const height = Math.ceil(box.y + box.height + MARGIN)
  await page.setViewportSize({ width, height: Math.max(height, 400) })
  await page.screenshot({
    path: `../docs/${lang}/modules/ROOT/images/${name}.png`,
    clip: { x: 0, y: 0, width, height },
    animations: 'disabled',
  })
  await page.setViewportSize({ width, height: 800 })
}

async function setLanguage(page: Page, button: string) {
  await page.getByRole('group', { name: /^(Langue|Language)$/ }).getByRole('button', { name: button }).click()
}

for (const { code, button } of LANGUAGES) {
  test.describe(`documentation screenshots, ${code}`, () => {
    test('sign-in', async ({ page }) => {
      await page.goto('/')
      await setLanguage(page, button)
      await capture(page, code, 'sign-in', page.locator('.signin'))
    })

    test('sessions', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/settings/authentication')
      await page.getByTestId('policy-lifetime').fill(code === 'fr' ? '10' : '6')
      await page.getByTestId('policy-idle').fill(code === 'fr' ? '60' : '20')
      await page.getByTestId('policy-save').waitFor()
      await page.getByTestId('policy-idle').blur()
      await page.mouse.move(0, 0)
      await page.locator('#policy-title').locator('xpath=ancestor::section').screenshot({
        path: `../docs/${code}/modules/ROOT/images/sessions.png`,
        animations: 'disabled',
      })
    })

    test('authentication', async ({ page, browser }) => {
      const zoeContext = await browser.newContext()
      const zoe = await zoeContext.newPage()
      await signIn(zoe, 'reviewer')
      await setLanguage(zoe, button)
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/settings/authentication')
      const approve = async () => {
        await zoe.goto('/settings/authentication')
        await zoe.getByTestId('auth-pending').first().locator('.action.primary').click()
        await zoe.getByTestId('auth-applied').waitFor()
      }
      const toggle = page.getByTestId('auth-local-toggle')
      await toggle.waitFor()
      if (code === 'fr') {
        await toggle.click()
        await page.getByTestId('auth-applied').waitFor()
        await approve()
        await page.reload()
      }

      const person = code === 'fr' ? { name: 'Léa Moreau', username: 'l.moreau' } : { name: 'Leah Moore', username: 'l.moore' }
      await page.locator('.auth-panel input:not([type=radio])').nth(0).fill(person.name)
      await page.locator('.auth-panel input:not([type=radio])').nth(1).fill(person.username)
      await page.locator('.auth-panel select').selectOption('operator')
      await page.locator('.auth-panel button[type=submit]').click()
      await page.getByTestId('auth-applied').waitFor()

      await zoe.goto('/settings/authentication')
      const pending = zoe.getByTestId('auth-pending').first()
      await pending.waitFor()
      await capture(zoe, code, 'authentication-pending', zoe.locator('.auth-methods'))
      await pending.locator('.action.primary').click()
      const link = zoe.getByTestId('auth-link')
      await link.waitFor()
      const url = (await link.locator('code').textContent()) ?? ''
      // The captures must not publish a working link or key.
      await link
        .locator('code')
        .evaluate((node) => (node.textContent = node.textContent?.replace(/ddl_.*/, `ddl_${'•'.repeat(43)}`) ?? ''))
      await capture(zoe, code, 'authentication-users', zoe.locator('#users-title').locator('xpath=ancestor::section'))
      await zoeContext.close()

      const visitor = await browser.newContext()
      const enroll = await visitor.newPage()
      await enroll.goto(new URL(url).pathname + new URL(url).hash)
      await setLanguage(enroll, button)
      const secret = (await enroll.getByTestId('enroll-secret').textContent()) ?? ''
      await enroll.getByTestId('enroll-secret').evaluate((node) => (node.textContent = '•••• •••• •••• •••• •••• •••• •••• ••••'))
      await enroll.locator('.enroll-qr').evaluate((node: HTMLElement) => (node.style.filter = 'blur(4px)'))
      await capture(enroll, code, 'enroll', enroll.locator('.enroll'))
      await enroll.goto('/login')
      await enroll.locator('.signin [data-testid=signin-local]').waitFor()
      await capture(enroll, code, 'sign-in-local', enroll.locator('.signin'))

      // The person finishes enrolling, records a security key, then signs in with it.
      const password = 'une phrase assez longue pour la capture'
      await enroll.goto(new URL(url).pathname + new URL(url).hash)
      await enroll.locator('input[autocomplete=new-password]').nth(0).fill(password)
      await enroll.locator('input[autocomplete=new-password]').nth(1).fill(password)
      await enroll.locator('input[autocomplete=one-time-code]').fill(totp(secret))
      await enroll.locator('.enroll button[type=submit]').click()
      await enroll.getByTestId('enroll-done').waitFor()
      const signInLocal = async () => {
        await enroll.goto('/login')
        await enroll.locator('input[autocomplete=username]').fill(person.username)
        await enroll.locator('input[autocomplete=current-password]').fill(password)
        await enroll.locator('.signin-form button[type=submit]').click()
      }
      await signInLocal()
      await enroll.locator('input[autocomplete=one-time-code]').fill(totp(secret, Date.now() + 30_000))
      await enroll.locator('.signin-form button[type=submit]').click()
      await enroll.getByTestId('account-name').waitFor()
      // One software key per recorded key: a key cannot be recorded twice.
      const cdp = await visitor.newCDPSession(enroll)
      await cdp.send('WebAuthn.enable')
      let authenticator = ''
      await enroll.goto('/account/factors')
      for (const name of code === 'fr' ? ['YubiKey bureau', 'YubiKey secours (coffre)'] : ['Desk YubiKey', 'Spare YubiKey (safe)']) {
        if (authenticator) await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: authenticator })
        ;({ authenticatorId: authenticator } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
          options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: false, hasUserVerification: false, automaticPresenceSimulation: true },
        }))
        await enroll.getByTestId('factors-name').fill(name)
        await enroll.getByTestId('factors-add').click()
        await enroll.getByTestId('factors-added').filter({ hasText: name }).waitFor()
      }
      await enroll.getByTestId('factors-name').blur()
      await enroll.mouse.move(0, 0)
      await capture(enroll, code, 'factors', enroll.locator('.zone').first())
      await enroll.getByTestId('account-name').waitFor()
      await enroll.evaluate(() => fetch('/auth/logout', { method: 'POST' }))
      await signInLocal()
      await enroll.getByTestId('signin-key').waitFor()
      await capture(enroll, code, 'sign-in-key', enroll.locator('.signin'))
      await visitor.close()
    })

    test('API tokens', async ({ page }) => {
      await signIn(page, 'operator')
      await setLanguage(page, button)
      await page.goto('/account/tokens')
      await page.locator('#token-name').fill(code === 'fr' ? 'sauvegarde nocturne' : 'nightly backup')
      await page.locator('#token-days').fill('30')
      await page.locator('button[type=submit]').click()
      const secret = page.getByTestId('token-secret')
      await secret.waitFor()
      // The capture must not publish a working credential.
      await secret.evaluate((node) => (node.textContent = `ddk_${'•'.repeat(43)}`))
      await capture(page, code, 'api-tokens', page.locator('.zone').first())
    })

    test('access', async ({ page, browser }) => {
      for (const user of ['operator', 'viewer'] as const) {
        const context = await browser.newContext()
        await signIn(await context.newPage(), user)
        await context.close()
      }
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/access')
      await page.getByRole('row').nth(1).waitFor()
      await capture(page, code, 'access', page.locator('.zone').first())
    })

    test('inventory', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      const suffix = code

      await page.goto('/inventory/identities')
      await page.locator('#identity-name').fill(`production-${suffix}`)
      await page.locator('form button[type=submit]').click()
      await page.getByTestId('public-key').first().waitFor()
      await capture(page, code, 'ssh-keys', page.locator('.zone').first())

      await page.goto('/inventory/new')
      await page.locator('#m-name').fill(`srv-web-${suffix}`)
      await page.locator('#m-address').fill('127.0.0.1')
      await page.locator('#m-port').fill('18422')
      await page.locator('#m-tags').fill('prod web')
      await page.locator('form button[type=submit]').click()
      await page.getByTestId('machine-status').waitFor()
      await page.locator('.zone .action.primary').first().click()
      await page.getByTestId('presented-key').waitFor()
      await capture(page, code, 'host-key', page.locator('.zone').first())

      await page.locator('.hostkey .action').click()
      await page.getByTestId('machine-system').waitFor()
      await capture(page, code, 'machine', page.locator('.zone').first())

      await page.goto('/inventory')
      await page.getByRole('row').nth(1).waitFor()
      await capture(page, code, 'inventory', page.locator('.zone').first())
    })

    test('inventory sources', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      const site = code === 'fr' ? 'par' : 'lon'
      const inventory = [
        '[web]',
        `${site}-web-01 ansible_host=10.20.0.11`,
        `${site}-web-02 ansible_host=10.20.0.12`,
        `srv-web-${code} ansible_host=10.20.0.5`,
        '',
        '[db]',
        `${site}-db-01 ansible_host=10.20.1.21 ansible_port=2222`,
        '',
        '[production:children]',
        'web',
        'db',
      ].join('\n')

      await page.goto('/inventory/sources')
      await page.locator('#s-identity').selectOption({ label: `production-${code}` })
      // The other sources of an earlier run are not the subject of the picture.
      for (const stale of await page.locator('article.identity').all()) await stale.evaluate((node: HTMLElement) => (node.style.display = 'none'))
      await page.locator('#s-kind').selectOption('netbox')
      await page.locator('#s-name').fill('netbox')
      await page.locator('#s-url').fill('https://netbox.example.com')
      await page.locator('#s-secret').fill('0123456789abcdef0123456789abcdef')
      await page.locator('#s-filter').fill('status=active&tag=linux')
      await page.locator('#s-interval').selectOption('60')
      await capture(page, code, 'source-form', page.locator('.zone').nth(1))

      await page.locator('#s-kind').selectOption('ansible')
      await page.locator('#s-name').fill(`ansible-${site}`)
      await page.locator('#s-inventory').fill(inventory)
      await page.locator('form button[type=submit]').click()
      const source = page.getByTestId(`source-ansible-${site}`)
      await source.locator('.action.primary').click()
      await source.getByTestId('conflicts').waitFor()
      for (const other of await page.locator('article.identity').all()) {
        if ((await other.getAttribute('data-testid')) !== `source-ansible-${site}`) await other.evaluate((node: HTMLElement) => (node.style.display = 'none'))
      }
      await capture(page, code, 'sources', page.locator('.zone').first())
    })

    test('compliance', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/compliance')
      await page.locator('#baseline-name').waitFor()
      // Both languages share the baseline: a file is loaded once.
      if ((await page.getByTestId('baseline-linux-guide').count()) === 0) {
        await page.locator('#baseline-name').fill('linux-guide')
        await page.locator('#baseline-file').setInputFiles('screenshots/fixtures/sample-guide.xml')
        await page.locator('form button[type=submit]').click()
      }
      await page.getByTestId('baseline-linux-guide').waitFor()
      await page.locator('form.form').evaluate((node: HTMLElement) => (node.style.display = 'none'))
      await capture(page, code, 'baselines', page.getByTestId('baseline-linux-guide'))

      await page.goto('/inventory')
      await page.getByRole('link', { name: `srv-web-${code}` }).click()
      await page.locator('#machine-profile').selectOption({ index: 2 })
      await page.locator('#compliance-title').locator('xpath=ancestor::section').locator('button[type=submit]').click()
      await page.getByTestId('machine-profile').waitFor()
      await page.locator('#compliance-title').locator('xpath=ancestor::section').locator('.action.primary').click()
      await page.getByTestId('report-history').getByRole('link').click()
      await page.getByTestId('rules').locator('button.link').first().click()
      await page.getByTestId('rule-detail').locator('.prose').first().waitFor()
      await capture(page, code, 'report', page.locator('.zone').nth(1))
    })

    test('waivers', async ({ page, browser }) => {
      const why =
        code === 'fr'
          ? 'Compte de service géré par le coffre de mots de passe : rotation et longueur y sont imposées.'
          : 'Service account managed by the password vault: rotation and length are enforced there.'
      await signIn(page, 'operator')
      await setLanguage(page, button)
      await page.goto('/inventory')
      await page.getByRole('link', { name: `srv-web-${code}` }).click()
      await page.getByTestId('report-history').getByRole('link').first().click()
      await page.getByTestId('rules').locator('button.link').nth(1).click()
      await page.locator('#waiver-why').fill(why)
      await page.getByTestId('rule-detail').screenshot({ path: `../docs/${code}/modules/ROOT/images/waiver-request.png`, animations: 'disabled' })
      await page.locator('form.waiver button[type=submit]').click()
      await page.getByTestId('waiver-pending').waitFor()

      const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 })
      const admin = await context.newPage()
      await signIn(admin, 'admin')
      await setLanguage(admin, button)
      await admin.goto('/compliance')
      await admin.getByTestId('waivers').locator('.action.primary').last().waitFor()
      // The other language's waiver is approved, to show both states.
      if ((await admin.getByTestId('waivers').locator('.action.primary').count()) > 1) {
        await admin.getByTestId('waivers').locator('.action.primary').last().click()
        await admin.getByTestId('waivers').locator('.status.good').first().waitFor()
      }
      await admin.locator('#waivers-title').scrollIntoViewIfNeeded()
      await admin.locator('#waivers-title').locator('xpath=ancestor::section').screenshot({
        path: `../docs/${code}/modules/ROOT/images/waivers.png`,
        animations: 'disabled',
      })
      await context.close()
    })

    test('remediation', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/inventory/new')
      await page.locator('#m-name').fill(`srv-db-${code}`)
      await page.locator('#m-address').fill('127.0.0.1')
      await page.locator('#m-port').fill('18425')
      await page.locator('form button[type=submit]').click()
      await page.getByTestId('machine-status').waitFor()
      await page.locator('.zone .action.primary').first().click()
      await page.locator('.hostkey .action').click()
      await page.getByTestId('machine-system').waitFor()
      const zone = page.locator('#compliance-title').locator('xpath=ancestor::section')
      await page.locator('#machine-profile').selectOption({ index: 2 })
      await zone.locator('button[type=submit]').click()
      await page.getByTestId('machine-profile').waitFor()
      await zone.locator('.action.primary').click()
      await page.getByTestId('report-history').getByRole('link').click()
      await page.getByTestId('rules').locator('button.link').first().click()
      await page.getByTestId('rule-ansible').waitFor()
      await page.getByTestId('rule-detail').screenshot({ path: `../docs/${code}/modules/ROOT/images/rule-fix.png`, animations: 'disabled' })
      await page.getByTestId('rule-detail').locator('.action').first().click()
      await page.getByTestId('remedy-playbook').waitFor()
      await capture(page, code, 'remediation', page.getByTestId('remedy-playbook'))
    })

    test('software', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/inventory')
      await page.getByRole('link', { name: `srv-web-${code}` }).click()
      const zone = page.locator('#software-title').locator('xpath=ancestor::section')
      await zone.locator('.action').first().click()
      await page.getByTestId('stacks').waitFor()
      await zone.scrollIntoViewIfNeeded()
      await zone.screenshot({ path: `../docs/${code}/modules/ROOT/images/software.png`, animations: 'disabled' })

      await page.goto('/inventory/software?q=nginx')
      await page.getByTestId('hits').waitFor()
      await capture(page, code, 'software-search', page.getByTestId('hits'))
    })

    test('hypervisor', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      if (code === 'fr') {
        await page.goto('/inventory/new')
        await page.locator('#m-name').fill('hv-paris-01')
        await page.locator('#m-address').fill('127.0.0.1')
        await page.locator('#m-port').fill('18427')
        await page.locator('form button[type=submit]').click()
        await page.getByTestId('machine-status').waitFor()
        await page.locator('.zone .action.primary').first().click()
        await page.locator('.hostkey .action').click()
        await page.getByTestId('machine-system').waitFor()
      }
      await page.goto('/inventory')
      await page.getByRole('link', { name: `srv-db-${code}` }).click()
      await page.locator('#hv-host').selectOption({ label: 'hv-paris-01' })
      await page.locator('#hv-domain').fill('vm-snap-01')
      const zone = page.locator('#hypervisor-title').locator('xpath=ancestor::section')
      await zone.locator('button[type=submit]').click()
      await page.getByTestId('hypervisor').waitFor()
      await zone.scrollIntoViewIfNeeded()
      await zone.screenshot({ path: `../docs/${code}/modules/ROOT/images/hypervisor.png`, animations: 'disabled' })
    })

    test('vulnerabilities', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/vulnerabilities')
      if (code === 'fr') await page.locator('.toolbar button.action').click()
      // The advisories are read in the background.
      for (let attempt = 0; attempt < 20 && (await page.getByTestId('vulns').count()) === 0; attempt++) {
        await page.waitForTimeout(1500)
        await page.reload()
      }
      await page.getByTestId('vulns').waitFor()
      await page.getByTestId('cve-gist').first().waitFor()
      await capture(page, code, 'vulnerabilities', page.locator('section[aria-labelledby="stacks-title"]'))
      await page.getByTestId('vulns').getByRole('link').first().click()
      await page.getByTestId('affected').waitFor()
      await capture(page, code, 'vulnerability', page.getByTestId('affected'))
    })

    test('lifecycle', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/lifecycle')
      await page.getByTestId('lifecycle').waitFor()
      await capture(page, code, 'lifecycle', page.getByTestId('lifecycle'))
    })

    test('dashboard', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.setViewportSize({ width: 1440, height: 800 })
      const grid = page.getByTestId('dash-grid')
      for (const board of ['direction', 'technical']) {
        await page.goto(`/dashboard?board=${board}`)
        await grid.waitFor()
        await page.locator('.dash-loading').first().waitFor({ state: 'detached' })
        await capture(page, code, `dashboard-${board}`, grid)
      }

      await page.goto('/dashboard')
      await page.getByTestId('dash-duplicate').click()
      await page.getByTestId('dash-add').click()
      const editor = page.getByTestId('card-editor')
      await editor.getByTestId('dataset-vulnerabilities').click()
      await editor.locator('#card-dimension').selectOption('machine')
      await editor.locator('#card-split').selectOption('severity')
      await editor.getByTestId('filter-severityMin').selectOption('high')
      await editor.getByTestId('visual-bars').click()
      await editor.locator('.dash-preview .dash-chart').waitFor()
      await page.evaluate(() => window.scrollTo(0, 0))
      await page.screenshot({ path: `../docs/${code}/modules/ROOT/images/dashboard-editor.png`, animations: 'disabled' })
    })

    test('maintenance windows', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/inventory/groups')
      const zone = page.locator('#windows-title').locator('xpath=ancestor::section')
      await zone.waitFor()
      if (code === 'fr') {
        for (const day of [2, 4]) await zone.locator(`input[type=checkbox][value="${day}"]`).check()
        await zone.locator('#window-start').fill('22:00')
        await zone.locator('#window-hours').fill('3')
        await zone.locator('#window-zone').fill('Europe/Paris')
        await zone.locator('form button[type=submit]').click()
      }
      await zone.getByTestId('windows').waitFor()
      await capture(page, code, 'maintenance-windows', zone)
    })

    test('ldap', async ({ page, browser, request }) => {
      const host = code === 'fr' ? 'annuaire.exemple.fr' : 'directory.example.org'
      // The captures show a directory of the documentation, not the test one.
      const dress = (target: Page) =>
        target.evaluate((name) => {
          const walker = document.createTreeWalker(document.querySelector('main') ?? document.body, NodeFilter.SHOW_TEXT)
          for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            node.textContent = node.textContent?.replaceAll('127.0.0.1:18452', `${name}:636`) ?? ''
          }
          for (const input of document.querySelectorAll('input')) {
            input.value = input.value.replaceAll('127.0.0.1:18452', `${name}:636`)
          }
        }, host)
      const zoeContext = await browser.newContext()
      const zoe = await zoeContext.newPage()
      await signIn(zoe, 'reviewer')
      await setLanguage(zoe, button)
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/settings/authentication/ldap')
      await page.getByTestId('ldap-test').waitFor()
      const base = 'dc=drydock,dc=test'
      if (code === 'fr') {
        await page.getByTestId('ldap-urls').fill('ldaps://127.0.0.1:18452')
        await page.getByTestId('ldap-ca').fill(await (await request.get('http://127.0.0.1:18453/ca.pem')).text())
        await page.getByTestId('ldap-bind-dn').fill(`uid=svc-drydock,ou=services,${base}`)
        await page.getByTestId('ldap-bind-password').fill('devldap-service')
        await page.getByTestId('ldap-user-base').fill(`ou=people,${base}`)
        await page.getByTestId('ldap-user-filter').fill('(objectClass=inetOrgPerson)')
        await page.getByTestId('ldap-admin-group').fill(`cn=drydock-admins,ou=groups,${base}`)
        await page.getByTestId('ldap-operator-group').fill(`cn=exploitation,ou=groups,${base}`)
      } else {
        await page.getByTestId('ldap-viewer-group').fill(`cn=it-management,ou=groups,${base}`)
      }
      await page.getByTestId('ldap-test-username').fill('o.petit')
      await page.getByTestId('ldap-test-password').fill('devldap-oscar')
      await page.getByTestId('ldap-test').click()
      await page.getByTestId('ldap-result').waitFor()
      await dress(page)
      await page.mouse.move(0, 0)
      await capture(page, code, 'ldap', page.locator('.mail-editor'))
      await page.getByTestId('ldap-save').click()
      await page.getByTestId('ldap-applied').waitFor()

      await zoe.goto('/settings/authentication/ldap')
      const pending = zoe.getByTestId('ldap-pending')
      await pending.waitFor()
      await dress(zoe)
      await capture(zoe, code, 'ldap-pending', pending)
      await pending.locator('.action.primary').click()
      await zoe.getByTestId('ldap-applied').waitFor()
      await zoeContext.close()
    })

    test('mail', async ({ page, browser }) => {
      const relay = code === 'fr' ? 'smtp.exemple.fr' : 'smtp.example.org'
      // The captures show a mail relay of the documentation, not the test one.
      const dress = (target: Page) =>
        target.evaluate((host) => {
          const walker = document.createTreeWalker(document.querySelector('main') ?? document.body, NodeFilter.SHOW_TEXT)
          for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            node.textContent = node.textContent?.replaceAll('127.0.0.1:18450', `${host}:587`) ?? ''
          }
          for (const input of document.querySelectorAll('input')) {
            if (input.value === '127.0.0.1') input.value = host
            if (input.value === '18450') input.value = '587'
          }
        }, relay)
      const zoeContext = await browser.newContext()
      const zoe = await zoeContext.newPage()
      await signIn(zoe, 'reviewer')
      await setLanguage(zoe, button)
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/settings/mail')
      await page.getByTestId('mail-test').waitFor()
      await page.getByTestId('mail-host').fill('127.0.0.1')
      await page.getByTestId('mail-port').fill('18450')
      await page.getByTestId('mail-sender').fill('Drydock <drydock@drydock.test>')
      await page.getByTestId('mail-notify').fill(code === 'fr' ? 'securite@drydock.test' : 'security@drydock.test')
      await page.getByTestId('mail-test').click()
      await page.getByTestId('mail-result').waitFor()
      await dress(page)
      await page.mouse.move(0, 0)
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
      await capture(page, code, 'mail', page.locator('.mail-editor'))
      await page.getByTestId('mail-save').click()
      await page.getByTestId('mail-applied').waitFor()

      await zoe.goto('/settings/mail')
      const pending = zoe.getByTestId('mail-pending')
      await pending.waitFor()
      await dress(zoe)
      await capture(zoe, code, 'mail-pending', pending)
      await pending.locator('.action.primary').click()
      await zoe.getByTestId('mail-applied').waitFor()
      await zoeContext.close()
    })

    test('alerts', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/activity/alerts')
      if (code === 'fr') {
        await page.locator('#channel-name').fill('secops')
        await page.locator('#channel-recipients').fill('secops@example.org, astreinte@example.org')
        await page.locator('#channels-title').locator('xpath=ancestor::section').locator('form button[type=submit]').click()
        await page.getByTestId('channels').waitFor()
        await page.locator('#rule-name').fill('Exploitées')
        await page.locator('#rule-level').selectOption('exploited')
        await page.locator('#rules-title').locator('xpath=ancestor::section').locator('form button[type=submit]').click()
        await page.getByTestId('rules').waitFor()
        await page.getByTestId('channels').getByRole('button').first().click()
      }
      const sent = page.getByTestId('notifications').getByText(/^(Envoyé|Sent)$/)
      for (let attempt = 0; attempt < 10 && (await sent.count()) === 0; attempt++) {
        await page.waitForTimeout(1000)
        await page.reload()
        await page.getByTestId('rules').waitFor()
      }
      await capture(page, code, 'alerts', page.locator('#sent-title').locator('xpath=ancestor::section'))
    })

    test('settings', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/settings')
      await page.getByTestId('webhook-private-state').waitFor()
      await page.getByTestId('settings-menu-mail').locator('.settings-side-status').filter({ hasText: /\S/ }).waitFor()
      await capture(page, code, 'settings', page.getByTestId('settings-menu'))
    })

    test('network scan', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/inventory/scan')
      await page.locator('#scan-range').fill('127.0.0.0/29')
      await page.locator('#scan-port').fill('18424')
      await page.locator('form button[type=submit]').first().click()
      const row = page.getByTestId('scan-127.0.0.2')
      await row.getByRole('checkbox').check()
      await row.getByRole('textbox').fill(`srv-app-${code}`)
      await page.locator('#scan-identity').selectOption({ label: `production-${code}` })
      await capture(page, code, 'scan', page.locator('.zone').nth(1))
    })

    test('audit log', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/activity')
      await page.getByRole('row').nth(1).waitFor()
      await page.locator('.toolbar button.action').click()
      await page.getByTestId('verification').waitFor()
      const rows = page.getByRole('row')
      await capture(page, code, 'audit-log', rows.nth(Math.min(8, (await rows.count()) - 1)))
    })

    test('jump host', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      // Last: the two machines would change the counts of the other screenshots.
      if (code === 'fr') {
        for (const [name, address, port, jump] of [
          ['bastion-dmz', '127.0.0.1', '18430', ''],
          ['srv-dmz-01', 'srv-behind', '22', 'bastion-dmz'],
        ]) {
          await page.goto('/inventory/new')
          await page.locator('#m-name').fill(name)
          await page.locator('#m-address').fill(address)
          await page.locator('#m-port').fill(port)
          if (jump) await page.locator('#m-jump').selectOption({ label: jump })
          await page.locator('form button[type=submit]').click()
          await page.getByTestId('machine-status').waitFor()
          await page.locator('.zone .action.primary').first().click()
          await page.locator('.hostkey .action').click()
          await page.getByTestId('trusted-key').filter({ hasText: 'SHA256' }).waitFor()
        }
      }
      await page.goto('/inventory')
      await page.getByRole('link', { name: 'srv-dmz-01' }).click()
      await page.getByTestId('machine-jump').waitFor()
      await capture(page, code, 'jump-host', page.locator('.zone').first())
    })

    test('ssh authority', async ({ page }) => {
      await signIn(page, 'admin')
      await setLanguage(page, button)
      await page.goto('/inventory/identities')
      await page.locator('#authority-title').waitFor()
      // Both languages share the authority: it is created once.
      if ((await page.getByTestId('authority').count()) === 0) await page.locator('#authority-title').locator('xpath=ancestor::section').locator('.action').click()
      await page.getByTestId('authority-key').waitFor()
      await capture(page, code, 'ssh-authority', page.locator('.zone').nth(1))
    })
  })
}
