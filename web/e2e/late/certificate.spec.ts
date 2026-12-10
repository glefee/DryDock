/// <reference types="node" />
import { writeFile } from 'node:fs/promises'

import { expect, signIn, test } from '../fixtures'
import { USER_CA_FILE } from '../paths'

test('reaches a machine that trusts only the SSH authority once the key presents a certificate', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom').fill('certifiee')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  const identity = page.locator('article.identity').filter({ hasText: 'certifiee' })
  await expect(identity.getByTestId('identity-certificate')).toContainText('clé seule')

  await page.getByRole('button', { name: 'Créer l’autorité' }).click()
  const authority = page.getByTestId('authority-key')
  await expect(authority).toContainText('ssh-ed25519 ')
  await writeFile(USER_CA_FILE, `${await authority.textContent()}\n`)

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-ca-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18432')
  await page.getByLabel('Clé SSH').selectOption({ label: 'certifiee' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByTestId('machine-name')).toHaveText('srv-ca-01')
  const machine = page.url()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Accès refusé par la machine')

  await page.goto('/inventory/identities')
  await identity.getByRole('button', { name: 'Présenter un certificat' }).click()
  await expect(identity.getByTestId('identity-certificate')).toContainText('présenté à chaque connexion')

  await page.goto(machine)
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
})
