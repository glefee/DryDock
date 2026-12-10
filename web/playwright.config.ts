import { defineConfig, devices } from '@playwright/test'

import { USER_CA_FILE } from './e2e/paths'

const PORT = 18443
const IDP_PORT = 18445
const FEEDS_PORT = 18447
const MAIL_PORT = 18450
const MAILBOX_PORT = 18451
const LDAP_PORT = 18452
const LDAP_CA_PORT = 18453
// localhost, not 127.0.0.1: WebAuthn takes a domain name only.
const BASE_URL = `http://localhost:${PORT}`
const IDP_URL = `http://127.0.0.1:${IDP_PORT}`
const FEEDS_URL = `http://127.0.0.1:${FEEDS_PORT}`
const CLIENT_SECRET = 'e2e-only-client-secret'

export default defineConfig({
  forbidOnly: true,
  retries: 0,
  // One worker: the tests share a database.
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: BASE_URL,
    locale: 'fr-FR',
    timezoneId: 'Europe/Paris',
    colorScheme: 'light',
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'chromium', testDir: 'e2e', testIgnore: /late\//, use: { ...devices['Desktop Chrome'] } },
    // Tests that add machines the other files would count: they run last.
    { name: 'late', testDir: 'e2e/late', dependencies: ['chromium'], use: { ...devices['Desktop Chrome'] } },
    {
      name: 'screenshots',
      testDir: 'screenshots',
      use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 },
    },
  ],
  webServer: [
    // Fake machines: the second stands for a host whose key has changed. The
    // one on 127.0.0.2 is what an address scan finds.
    ...[
      { listen: '127.0.0.1:18422', port: 18422, sudo: 'audit', flags: '' },
      // Its evaluations differ from one run to the next, to test drift.
      { listen: '127.0.0.2:18424,127.0.0.1:18423', port: 18423, sudo: 'remediation', flags: ' -drift' },
      // It remembers the rules a remediation was applied for.
      { listen: '127.0.0.1:18425', port: 18425, sudo: 'remediation', flags: '' },
      // Two machines of a group, remediated together.
      { listen: '127.0.0.1:18426', port: 18426, sudo: 'remediation', flags: '' },
      // A hypervisor that lets Drydock snapshot one domain, and the virtual machine it hosts.
      { listen: '127.0.0.1:18427', port: 18427, sudo: 'audit', flags: ' -domains vm-snap-01' },
      { listen: '127.0.0.1:18428', port: 18428, sudo: 'remediation', flags: '' },
      // A machine whose packages are updated.
      { listen: '127.0.0.1:18429', port: 18429, sudo: 'remediation', flags: '' },
      // A jump host that relays srv-behind:22, a name only it knows, to the machine behind it.
      { listen: '127.0.0.1:18430', port: 18430, sudo: 'none', flags: ' -forward srv-behind:22=127.0.0.1:18431' },
      { listen: '127.0.0.1:18431', port: 18431, sudo: 'audit', flags: '' },
      // It accepts only certificates from the authority the test declares.
      { listen: '127.0.0.1:18432', port: 18432, sudo: 'audit', flags: ` -user-ca-file ${USER_CA_FILE}` },
    ].map(({ listen, port, sudo, flags }) => ({
      command: `../bin/devssh -listen ${listen} -sudo ${sudo}${flags}`,
      port,
      reuseExistingServer: false,
      stdout: 'ignore' as const,
      stderr: 'pipe' as const,
    })),
    // A mail server that keeps what Drydock sends, listed as JSON.
    {
      command: `../bin/devmail -smtp 127.0.0.1:${MAIL_PORT} -listen 127.0.0.1:${MAILBOX_PORT}`,
      url: `http://127.0.0.1:${MAILBOX_PORT}/messages`,
      reuseExistingServer: false,
      stdout: 'ignore',
      stderr: 'pipe',
    },
    // An LDAPS directory, whose authority is served at /ca.pem.
    {
      command: `../bin/devldap -listen 127.0.0.1:${LDAP_PORT} -ca-listen 127.0.0.1:${LDAP_CA_PORT}`,
      url: `http://127.0.0.1:${LDAP_CA_PORT}/ca.pem`,
      reuseExistingServer: false,
      stdout: 'ignore',
      stderr: 'pipe',
    },
    // Frozen vulnerability feeds: the findings do not depend on the day.
    {
      command: `../bin/devfeeds -listen 127.0.0.1:${FEEDS_PORT}`,
      url: `${FEEDS_URL}/kev.json`,
      reuseExistingServer: false,
      stdout: 'ignore',
      stderr: 'pipe',
    },
    {
      command: `../bin/devidp -listen 127.0.0.1:${IDP_PORT} -redirect ${BASE_URL}/auth/callback`,
      url: `${IDP_URL}/.well-known/openid-configuration`,
      reuseExistingServer: false,
      env: { DEVIDP_CLIENT_SECRET: CLIENT_SECRET },
      stdout: 'ignore',
      stderr: 'pipe',
    },
    {
      command: `../bin/drydock serve -listen 127.0.0.1:${PORT}`,
      url: `http://127.0.0.1:${PORT}/readyz`,
      reuseExistingServer: false,
      env: {
        DRYDOCK_PUBLIC_URL: BASE_URL,
        DRYDOCK_OIDC_ISSUER: IDP_URL,
        DRYDOCK_OIDC_CLIENT_ID: 'drydock-dev',
        DRYDOCK_OIDC_CLIENT_SECRET: CLIENT_SECRET,
        DRYDOCK_ADMIN_GROUPS: 'drydock-admins',
        DRYDOCK_OPERATOR_GROUPS: 'drydock-operators',
        DRYDOCK_VIEWER_GROUPS: 'drydock-viewers',
        DRYDOCK_SECRET_KEY: 'ZTJlLW9ubHkta2V5LTAxMjM0NTY3ODlhYmNkZWYwMTI=',
        DRYDOCK_SCAN_NETWORKS: '127.0.0.0/29',
        DRYDOCK_OSV_URL: FEEDS_URL,
        DRYDOCK_KEV_URL: `${FEEDS_URL}/kev.json`,
        DRYDOCK_EPSS_URL: `${FEEDS_URL}/epss.csv.gz`,
        DRYDOCK_EOL_URL: `${FEEDS_URL}/eol`,
        DRYDOCK_CVE_URL: `${FEEDS_URL}/api/cve`,
      },
      stdout: 'ignore',
      stderr: 'pipe',
    },
  ],
})
