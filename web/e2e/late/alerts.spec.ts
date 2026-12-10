import { expect, signIn, test } from '../fixtures'

const MAILBOX = 'http://127.0.0.1:18451/messages'

interface Mail {
  to: string[]
  subject: string
  body: string
}

test('tells a new exploited vulnerability once, to the channel of the group only', async ({ page, request, problems }) => {
  test.setTimeout(90_000)
  problems.expected.push('400')
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('alertes')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'alertes' })).toBeVisible()
  await page.goto('/inventory/groups')
  for (const name of ['web-alertes', 'calme']) {
    await page.getByLabel('Groupe', { exact: true }).fill(name)
    await page.getByRole('button', { name: 'Créer le groupe' }).click()
    await expect(page.getByLabel(`Profil de conformité — ${name}`)).toBeVisible()
  }

  await page.goto('/activity')
  await page.getByRole('link', { name: 'Alertes' }).click()
  await expect(page.getByRole('heading', { name: 'Alertes', exact: true })).toBeVisible()
  await expect(page.getByTestId('no-mail')).toHaveCount(0)

  const channelForm = page.locator('form').filter({ hasText: 'Nouveau canal' })
  const ruleForm = page.locator('form').filter({ hasText: 'Nouvelle règle' })
  for (const [name, address] of [
    ['secops', 'secops@drydock.test, astreinte@drydock.test'],
    ['equipe-calme', 'calme@drydock.test'],
  ] as const) {
    await channelForm.getByLabel('Nom', { exact: true }).fill(name)
    await channelForm.getByLabel('Destinataires').fill(address)
    await channelForm.getByRole('button', { name: 'Ajouter le canal' }).click()
    await expect(page.getByTestId('channels')).toContainText(name)
  }
  await expect(page.getByTestId('channels')).toContainText('secops@drydock.test, astreinte@drydock.test')

  // A webhook shows its signing secret once.
  await channelForm.getByLabel('Nom', { exact: true }).fill('chat')
  await channelForm.getByLabel('Type').selectOption('webhook')
  await channelForm.getByLabel('Adresse du webhook').fill('http://169.254.169.254/hook')
  await channelForm.getByRole('button', { name: 'Ajouter le canal' }).click()
  await expect(page.getByRole('alert')).toContainText('Le webhook doit être une adresse https')
  await channelForm.getByLabel('Adresse du webhook').fill('https://chat.example.org/hooks/drydock')
  await channelForm.getByRole('button', { name: 'Ajouter le canal' }).click()
  await expect(page.getByTestId('channel-secret')).toHaveText(/^[A-Za-z0-9_-]{43}$/)
  await page.getByRole('button', { name: 'J’ai copié le secret' }).click()
  await expect(page.getByTestId('channel-secret')).toHaveCount(0)
  await page.getByTestId('channels').getByRole('row').filter({ hasText: 'chat' }).getByRole('button', { name: 'Supprimer' }).click()
  await expect(page.getByTestId('channels')).not.toContainText('chat.example.org')

  for (const [name, channel, group] of [
    ['secops', 'secops', 'web-alertes'],
    ['calme', 'equipe-calme', 'calme'],
  ] as const) {
    await ruleForm.getByLabel('Nom', { exact: true }).fill(name)
    await ruleForm.getByLabel('Canal').selectOption({ label: channel })
    await ruleForm.getByLabel('Machines').selectOption({ label: group })
    await ruleForm.getByLabel('Niveau').selectOption({ label: 'Exploitées seulement' })
    await ruleForm.getByLabel('Régression de conformité').uncheck()
    await ruleForm.getByRole('button', { name: 'Ajouter la règle' }).click()
    await expect(page.getByTestId('rules').getByRole('row').filter({ hasText: group })).toContainText('Exploitées seulement')
  }

  // A machine of the group with an exploited nginx.
  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-alerte-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'alertes' })
  await page.getByLabel('web-alertes', { exact: true }).check()
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  await page.getByRole('button', { name: 'Relever maintenant' }).click()
  await expect(page.getByTestId('software-date')).toContainText('relevés le')
  await page.goto('/vulnerabilities')
  await page.getByRole('button', { name: 'Relire les avis maintenant' }).click()

  const alerts = async () => ((await (await request.get(MAILBOX)).json()) as Mail[]).filter((mail) => mail.subject.includes('vulnérabilité'))
  await expect(async () => expect(await alerts()).toHaveLength(1)).toPass({ timeout: 30_000 })
  const [mail] = await alerts()
  expect(mail?.to).toEqual(['secops@drydock.test', 'astreinte@drydock.test'])
  expect(mail?.subject).toBe('[Drydock] 1 nouvelle(s) vulnérabilité(s) — secops')
  expect(mail?.body).toContain('CVE-2026-0001')
  expect(mail?.body).toContain('srv-alerte-01')
  expect(mail?.body).not.toContain('CVE-2026-0004')

  // Read again: nothing new, so nothing more.
  await page.getByRole('button', { name: 'Relire les avis maintenant' }).click()
  await expect(page.getByTestId('feeds')).toContainText('Relecture demandée')
  await page.waitForTimeout(3000)
  expect(await alerts()).toHaveLength(1)

  await page.goto('/activity/alerts')
  const sent = page.getByTestId('notifications').getByRole('row').filter({ hasText: 'secops' })
  await expect(sent).toHaveCount(1)
  await expect(sent).toContainText('Envoyé')

  // A test message goes to the channel and to the log.
  await page.getByTestId('channels').getByRole('row').filter({ hasText: 'equipe-calme' }).getByRole('button', { name: 'Envoyer un essai' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'Message d’essai envoyé' })).toBeVisible()
  await expect(async () => {
    const mails = (await (await request.get(MAILBOX)).json()) as Mail[]
    expect(mails.filter((item) => item.to.includes('calme@drydock.test')).map((item) => item.subject)).toEqual(['[Drydock] Message d\'essai'])
  }).toPass({ timeout: 15_000 })
})

test('private webhooks wait for the settings, digests go out when asked', async ({ page, problems }) => {
  problems.expected.push('400')
  await signIn(page, 'admin', '/activity/alerts')
  const channelForm = page.locator('form').filter({ hasText: 'Nouveau canal' })
  const addInternal = async () => {
    await channelForm.getByLabel('Nom', { exact: true }).fill('mattermost')
    await channelForm.getByLabel('Type').selectOption('webhook')
    await channelForm.getByLabel('Adresse du webhook').fill('https://10.20.0.5/hooks/drydock')
    await channelForm.getByRole('button', { name: 'Ajouter le canal' }).click()
  }
  await addInternal()
  await expect(page.getByRole('alert')).toContainText('une adresse privée demande l’accord des Réglages')

  await page.getByRole('link', { name: 'Réglages' }).click()
  await expect(page.getByTestId('webhook-private-state')).toContainText('ne joignent que des adresses publiques')
  await page.getByLabel('Autoriser les webhooks vers des adresses privées').check()
  await expect(page.getByTestId('webhook-private-state')).toContainText('peuvent joindre les adresses privées')
  await expect(page.getByTestId('webhook-private-state')).toContainText('modifié par alice@drydock.test')
  await page.reload()
  await expect(page.getByLabel('Autoriser les webhooks vers des adresses privées')).toBeChecked()

  await page.goto('/activity/alerts')
  await addInternal()
  await expect(page.getByTestId('channel-secret')).toBeVisible()
  await page.getByRole('button', { name: 'J’ai copié le secret' }).click()

  const ruleForm = page.locator('form').filter({ hasText: 'Nouvelle règle' })
  await ruleForm.getByLabel('Nom', { exact: true }).fill('vendredi')
  await ruleForm.getByLabel('Canal').selectOption({ label: 'mattermost' })
  await expect(page.getByTestId('digest-schedule')).toHaveCount(0)
  await ruleForm.getByLabel('Résumé hebdomadaire').check()
  await ruleForm.getByLabel('Jour de la synthèse').selectOption({ label: 'vendredi' })
  await ruleForm.getByLabel('Heure', { exact: true }).fill('17:30')
  await expect(ruleForm.getByLabel('Fuseau horaire')).toHaveValue('Europe/Paris')
  await ruleForm.getByRole('button', { name: 'Ajouter la règle' }).click()
  await expect(page.getByTestId('rules').getByRole('row').filter({ hasText: 'vendredi' })).toContainText('chaque ven. à 17:30 (Europe/Paris)')

  await page.goto('/activity')
  await expect(page.getByRole('row').filter({ hasText: 'Modification des réglages' })).toContainText('webhook_private_networks=true')
})

test('lets a viewer read the rules, not the channels', async ({ page }) => {
  await signIn(page, 'viewer', '/activity/alerts')
  await expect(page.getByRole('heading', { name: 'Règles' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Canaux' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Ajouter la règle' })).toHaveCount(0)
})
