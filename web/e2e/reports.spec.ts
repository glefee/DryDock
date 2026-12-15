import { expect, signIn, test } from './fixtures'

const BASELINE = '../internal/scap/testdata/benchmark.xml'

test('loads a baseline, evaluates a machine and reads the report', async ({ page, problems }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('conformite')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'conformite' })).toBeVisible()

  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Conformité' }).click()
  await expect(page.getByText('Aucune baseline.')).toBeVisible()

  problems.expected.push('400')
  await page.getByLabel('Nom', { exact: true }).fill('pas-scap')
  await page.getByLabel('Fichier SCAP').setInputFiles('../README.md')
  await page.getByRole('button', { name: 'Charger la baseline' }).click()
  await expect(page.getByRole('alert')).toContainText('n’est pas un fichier SCAP')

  await page.getByLabel('Nom', { exact: true }).fill('guide-test')
  await page.getByLabel('Fichier SCAP').setInputFiles(BASELINE)
  await page.getByRole('button', { name: 'Charger la baseline' }).click()
  const baseline = page.getByTestId('baseline-guide-test')
  await expect(baseline).toContainText('Test hardening guide')
  await expect(baseline).toContainText('4 règles')
  await expect(baseline.getByRole('row').filter({ hasText: 'Minimal level' })).toContainText('xccdf_org.example_profile_minimal')
  await expect(baseline).toContainText(/SHA-256 [0-9a-f]{64}/)

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-eval-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'conformite' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')

  await expect(page.getByText('Aucun profil n’est affecté à cette machine ni à ses groupes.')).toBeVisible()
  const evaluate = page.getByRole('button', { name: 'Évaluer maintenant' })
  await expect(evaluate).toBeDisabled()
  await page.getByLabel('Profil', { exact: true }).selectOption({ label: 'High level' })
  await page.getByRole('button', { name: 'Affecter le profil' }).click()
  await expect(page.getByTestId('machine-profile')).toHaveText('guide-test · High level')

  await evaluate.click()
  await expect(page.getByTestId('job-status')).toContainText('Terminée')
  const history = page.getByTestId('report-history')
  await expect(history.getByRole('row')).toHaveCount(2)
  await expect(history).toContainText('66,7 %')

  await history.getByRole('link').click()
  await expect(page.getByRole('heading', { name: 'Rapport de conformité — srv-eval-01' })).toBeVisible()
  await expect(page.getByTestId('report-score')).toHaveText('66,7%')
  await expect(page.getByTestId('report-failed')).toHaveText('1')
  await expect(page.getByTestId('report-passed')).toHaveText('2')
  // Failed rules come first and alone.
  await expect(page.getByTestId('rule-count')).toHaveText('1 sur 3')
  const rules = page.getByTestId('rules')
  await rules.getByRole('button', { name: 'Disable SSH root login' }).click()
  const detail = page.getByTestId('rule-detail')
  await expect(detail).toContainText('xccdf_org.example_rule_sshd_no_root')
  await expect(detail).toContainText('Root must not log in & be anonymous.')
  await expect(detail).toContainText('Cette règle a un correctif Ansible.')

  await page.getByLabel('Résultat').selectOption('')
  await expect(page.getByTestId('rule-count')).toHaveText('3 sur 3')
  await page.getByLabel('Rechercher').fill('password')
  await expect(page.getByTestId('rule-count')).toHaveText('1 sur 3')
  await expect(rules).toContainText('Set the minimum password length')

  await page.getByRole('link', { name: 'srv-eval-01' }).click()
  await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
  await expect(page.getByTestId('report-history').getByRole('row')).toHaveCount(3)

  await page.goto('/compliance')
  const jobs = page.getByTestId('jobs')
  await expect(jobs.getByRole('row').filter({ hasText: 'srv-eval-01' })).toHaveCount(2)
  await expect(jobs.getByRole('link', { name: 'Rapport' })).toHaveCount(2)

  await page.goto('/activity')
  await expect(page.getByText('Évaluation terminée').first()).toBeVisible()
  await expect(page.getByText('Chargement d’une baseline').first()).toBeVisible()
})

test('a group gives its profile to its machines', async ({ page }) => {
  await signIn(page, 'operator', '/inventory/groups')
  await page.getByLabel('Groupe', { exact: true }).fill('evalues')
  await page.getByRole('button', { name: 'Créer le groupe' }).click()
  const row = page.getByRole('row').filter({ hasText: 'evalues' })
  const profile = row.getByLabel('Profil de conformité — evalues')
  await profile.selectOption({ label: 'Minimal level' })
  await expect(profile).toHaveValue(/\|xccdf_org\.example_profile_minimal$/)

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-eval-02')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'conformite' })
  await page.getByLabel('evalues').check()
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await expect(page.getByTestId('machine-profile')).toHaveText('guide-test · Minimal level · hérité du groupe evalues')

  // Without a trusted host key the evaluation fails and says why.
  await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
  await expect(page.getByTestId('job-status')).toContainText('Échec — la clé d’hôte n’est pas validée')
})

test('a viewer reads reports and starts nothing', async ({ page }) => {
  await signIn(page, 'viewer', '/compliance')
  await expect(page.getByTestId('baseline-guide-test')).toBeVisible()
  await expect(page.getByText('Le chargement d’une baseline est réservé aux administrateurs.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Supprimer' })).toHaveCount(0)
  await page.getByTestId('jobs').getByRole('link', { name: 'Rapport' }).first().click()
  await expect(page.getByTestId('report-score')).toHaveText('66,7%')

  // The PDF for an auditor, in the language and time zone of the page.
  const link = page.getByRole('link', { name: 'Télécharger le rapport PDF' })
  await expect(link).toHaveAttribute('href', /\/pdf\?lang=fr&tz=Europe%2FParis$/)
  const download = page.waitForEvent('download')
  await link.click()
  const file = await download
  expect(file.suggestedFilename()).toMatch(/^drydock-srv-eval-01-\d{8}-\d{4}\.pdf$/)
  const pdf = await page.request.get((await link.getAttribute('href')) as string)
  expect(pdf.headers()['content-type']).toBe('application/pdf')
  expect((await pdf.body()).subarray(0, 5).toString()).toBe('%PDF-')

  await page.getByRole('link', { name: 'srv-eval-01' }).click()
  await expect(page.getByTestId('report-history')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Évaluer maintenant' })).toHaveCount(0)
})

test('a scheduled profile is evaluated without anyone asking', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('planifie')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'planifie' })).toBeVisible()

  // Wait for the list before deciding to load the baseline, or it may be loaded twice.
  const listed = page.waitForResponse((r) => r.url().endsWith('/api/v1/baselines') && r.request().method() === 'GET')
  await page.goto('/compliance')
  await listed
  await page.waitForLoadState('networkidle')
  if ((await page.getByTestId('baseline-guide-test').count()) === 0) {
    await page.getByLabel('Nom', { exact: true }).fill('guide-test')
    await page.getByLabel('Fichier SCAP').setInputFiles(BASELINE)
    await page.getByRole('button', { name: 'Charger la baseline' }).click()
  }
  await expect(page.getByTestId('baseline-guide-test')).toBeVisible()

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-plan-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'planifie' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')

  await expect(page.getByLabel('Évaluation planifiée')).toBeDisabled()
  await page.getByLabel('Profil', { exact: true }).selectOption({ label: 'Minimal level' })
  await page.getByLabel('Évaluation planifiée').selectOption({ label: 'Chaque jour' })
  await page.getByRole('button', { name: 'Affecter le profil' }).click()
  await expect(page.getByTestId('machine-profile')).toHaveText('guide-test · Minimal level · évalué chaque jour')

  // Nobody clicks "evaluate": the schedule queues the first evaluation.
  await expect(async () => {
    await page.reload()
    await expect(page.getByTestId('report-history').getByRole('row')).toHaveCount(2, { timeout: 2000 })
  }).toPass({ timeout: 30_000 })

  await page.goto('/compliance')
  await expect(page.getByTestId('jobs').getByRole('row').filter({ hasText: 'srv-plan-01' })).toContainText('drydock')
})

test('a failed rule is remediated with the playbook that was shown', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('remede')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'remede' })).toBeVisible()

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-fix-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18425')
  await page.getByLabel('Clé SSH').selectOption({ label: 'remede' })
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await expect(page.getByTestId('machine-status')).toContainText('Joignable')

  await page.getByLabel('Profil', { exact: true }).selectOption({ label: 'High level' })
  await page.getByRole('button', { name: 'Affecter le profil' }).click()
  await expect(page.getByTestId('machine-profile')).toHaveText('guide-test · High level')
  await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
  const history = page.getByTestId('report-history')
  await expect(history).toContainText('66,7 %')
  await history.getByRole('link').click()

  await page.getByTestId('rules').getByRole('button', { name: 'Disable SSH root login' }).click()
  await expect(page.getByTestId('rule-ansible')).toContainText('lineinfile: {path: /etc/ssh/sshd_config, line: PermitRootLogin no}')
  await page.getByRole('button', { name: 'Préparer la remédiation de cette règle' }).click()

  await expect(page.getByRole('heading', { name: 'Remédiation — srv-fix-01' })).toBeVisible()
  await expect(page.getByTestId('remedy-status')).toContainText('Préparée, pas encore appliquée')
  await expect(page.getByTestId('remedy-status')).toContainText('1 règle corrigée')
  await expect(page.getByTestId('remedy-sha')).toHaveText(/^[0-9a-f]{64}$/)
  const playbook = page.getByTestId('remedy-playbook')
  await expect(playbook).toContainText('# Rule: xccdf_org.example_rule_sshd_no_root')
  await expect(playbook).toContainText('- name: Disable root login')
  await expect(page.getByTestId('remedy-rules')).toContainText('Corrigée par le playbook')

  const apply = page.getByRole('button', { name: 'Appliquer' })
  await expect(apply).toBeDisabled()
  await page.getByRole('button', { name: 'Simuler' }).click()
  const runs = page.getByTestId('remedy-run')
  await expect(runs).toHaveCount(1)
  await expect(runs.first()).toContainText('Simulation')
  await expect(runs.first()).toContainText('Terminée')
  await expect(runs.first()).toContainText('PLAY RECAP')
  await expect(page.getByTestId('remedy-status')).toContainText('Préparée, pas encore appliquée')

  await page.getByLabel(/J’ai lu le playbook ci-dessous/).check()
  await apply.click()
  await expect(page.getByTestId('remedy-status')).toContainText('Appliquée', { timeout: 20_000 })
  await expect(runs).toHaveCount(2)
  await expect(page.getByLabel(/J’ai lu le playbook ci-dessous/)).toHaveCount(0)

  // The evaluation that follows shows the rule fixed.
  await page.getByTestId('remedy-next').getByRole('link', { name: 'srv-fix-01' }).click()
  await expect(async () => {
    await page.reload()
    await expect(page.getByTestId('report-history').getByRole('row')).toHaveCount(3, { timeout: 2000 })
  }).toPass({ timeout: 30_000 })
  await expect(page.getByTestId('report-history').getByRole('row').nth(1)).toContainText('100 %')

  await page.goto('/compliance')
  await expect(page.getByTestId('remediations').getByRole('row').filter({ hasText: 'srv-fix-01' })).toContainText('Appliquée')
  await page.goto('/activity')
  await expect(page.getByText('Application d’une remédiation terminée').first()).toBeVisible()
})

test('a machine without the remediation profile shows the fix and runs nothing', async ({ page }) => {
  await signIn(page, 'operator', '/inventory')
  await page.getByRole('link', { name: 'srv-eval-01' }).click()
  await page.getByTestId('report-history').getByRole('link').first().click()
  await page.getByTestId('remediate-all').click()
  await expect(page.getByRole('heading', { name: 'Remédiation — srv-eval-01' })).toBeVisible()
  await expect(page.getByTestId('remedy-readonly')).toContainText('n’a pas le profil sudo « remédiation »')
  await expect(page.getByRole('button', { name: 'Appliquer' })).toHaveCount(0)
  await expect(page.getByTestId('remedy-playbook')).toContainText('hosts: all')
})

test('the failures of a group are remediated together, one playbook per machine', async ({ page }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('lot')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'lot' })).toBeVisible()

  await page.goto('/inventory/groups')
  await page.getByLabel('Groupe', { exact: true }).fill('lot')
  await page.getByRole('button', { name: 'Créer le groupe' }).click()
  const profile = page.getByLabel('Profil de conformité — lot')
  await profile.selectOption({ label: 'High level' })
  await expect(profile).toHaveValue(/\|xccdf_org\.example_profile_high$/)

  for (const name of ['srv-lot-01', 'srv-lot-02']) {
    await page.goto('/inventory/new')
    await page.getByLabel('Machine', { exact: true }).fill(name)
    await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
    await page.getByLabel('Port', { exact: true }).fill('18426')
    await page.getByLabel('Clé SSH').selectOption({ label: 'lot' })
    await page.getByLabel('lot', { exact: true }).check()
    await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
    await page.getByRole('button', { name: 'Tester la connexion' }).click()
    await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
    await expect(page.getByTestId('machine-status')).toContainText('Joignable')
    await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
    await expect(page.getByTestId('report-history')).toContainText('66,7 %')
  }

  await page.goto('/inventory/groups')
  await page.getByRole('button', { name: 'Corriger les échecs — lot' }).click()
  await expect(page.getByRole('heading', { name: 'Remédiation de groupe' })).toBeVisible()
  await expect(page.getByTestId('batch-summary')).toHaveText('2 machines, 1 playbook distinct')
  const rows = page.getByTestId('batch').getByRole('row')
  await expect(rows.filter({ hasText: 'srv-lot-' })).toHaveCount(2)

  const apply = page.getByRole('button', { name: /Appliquer d’abord sur srv-lot-0/ })
  await expect(apply).toBeDisabled()
  await page.getByRole('button', { name: 'Simuler sur 2 machines' }).click()
  await expect(rows.filter({ hasText: 'Simulation · Terminée' })).toHaveCount(2)
  await expect(rows.filter({ hasText: 'Préparée, pas encore appliquée' })).toHaveCount(2)

  await page.getByLabel(/J’ai lu chaque playbook distinct/).check()
  // The batch goes one machine first, then the rest.
  await apply.click()
  await expect(rows.filter({ has: page.getByText('Appliquée', { exact: true }) })).toHaveCount(1, { timeout: 20_000 })
  await page.getByLabel(/J’ai lu chaque playbook distinct|J’ai lu le playbook/).check()
  await page.getByRole('button', { name: 'Appliquer sur la machine restante' }).click()
  await expect(rows.filter({ has: page.getByText('Appliquée', { exact: true }) })).toHaveCount(2, { timeout: 20_000 })
  await expect(page.getByRole('button', { name: /Appliquer/ })).toHaveCount(0)

  // Each machine has its own remediation, with the playbook that ran.
  await rows.filter({ hasText: 'srv-lot-02' }).getByRole('link', { name: 'Lire le playbook' }).click()
  await expect(page.getByRole('heading', { name: 'Remédiation — srv-lot-02' })).toBeVisible()
  await expect(page.getByTestId('remedy-run')).toHaveCount(2)
})

test('a local fix written by an administrator runs once another one has reviewed it', async ({ page, browser, problems }) => {
  await signIn(page, 'admin', '/inventory')
  await page.getByRole('link', { name: 'srv-fix-01' }).click()
  await page.getByTestId('report-history').getByRole('link').first().click()
  await page.getByLabel('Résultat').selectOption('')
  await page.getByTestId('rules').getByRole('button', { name: 'Install AIDE' }).click()
  await expect(page.getByTestId('rule-detail')).toContainText('Cette règle n’a pas de correctif automatique.')

  const submit = page.getByRole('button', { name: 'Soumettre à la relecture' })
  await page.getByLabel('Code Ansible').fill('hosts: all')
  await page.getByLabel('Ce que fait ce code, et pourquoi il est sûr').fill('Installe le paquet aide depuis les dépôts de la distribution.')
  await expect(submit).toBeDisabled()
  await page.getByLabel('Code Ansible').fill('- name: Install AIDE\n  ansible.builtin.package:\n    name: aide\n    state: present')
  await submit.click()
  await expect(page.getByTestId('local-fix-pending')).toContainText('En attente de relecture, proposé par alice@drydock.test.')

  // The author cannot approve her own code.
  await page.goto('/compliance')
  const mine = page.getByTestId('local-fixes').getByRole('row').filter({ hasText: 'Install AIDE' })
  await expect(mine).toContainText('À relire')
  problems.expected.push('403')
  await mine.getByRole('button', { name: 'Approuver' }).click()
  await expect(page.getByRole('alert')).toContainText('L’approbation revient à une autre personne que l’auteur.')

  const context = await browser.newContext({ locale: 'fr-FR' })
  const reviewer = await context.newPage()
  await signIn(reviewer, 'reviewer', '/compliance')
  const theirs = reviewer.getByTestId('local-fixes').getByRole('row').filter({ hasText: 'Install AIDE' })
  await theirs.getByText('Code Ansible').click()
  await expect(theirs.locator('pre')).toContainText('ansible.builtin.package')
  await theirs.getByRole('button', { name: 'Approuver' }).click()
  await expect(theirs).toContainText('En vigueur')
  await context.close()

  await page.goto('/inventory')
  await page.getByRole('link', { name: 'srv-fix-01' }).click()
  await page.getByTestId('report-history').getByRole('link').first().click()
  await page.getByLabel('Résultat').selectOption('')
  await page.getByTestId('rules').getByRole('button', { name: 'Install AIDE' }).click()
  await expect(page.getByTestId('local-fix-active')).toContainText('Correctif local, version 1, relu par zoe@drydock.test')
  await expect(page.getByTestId('rule-ansible')).toContainText('ansible.builtin.package')
})

test('a virtual machine is snapshotted on its host before a remediation is applied', async ({ page, problems }) => {
  await signIn(page, 'admin', '/inventory/identities')
  await page.getByLabel('Nom', { exact: true }).fill('hotes')
  await page.getByRole('button', { name: 'Créer la clé' }).click()
  await expect(page.getByRole('article').filter({ hasText: 'hotes' })).toBeVisible()

  for (const { name, port } of [
    { name: 'hv-test-01', port: '18427' },
    { name: 'srv-snap-01', port: '18428' },
  ]) {
    await page.goto('/inventory/new')
    await page.getByLabel('Machine', { exact: true }).fill(name)
    await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
    await page.getByLabel('Port', { exact: true }).fill(port)
    await page.getByLabel('Clé SSH').selectOption({ label: 'hotes' })
    await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
    await page.getByRole('button', { name: 'Tester la connexion' }).click()
    await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
    await expect(page.getByTestId('machine-status')).toContainText('Joignable')
  }

  await expect(page.getByText('Aucun hyperviseur connu : les remédiations s’appliquent sans instantané.')).toBeVisible()
  await page.getByLabel('Machine hôte').selectOption({ label: 'hv-test-01' })
  // The host only lets Drydock snapshot the domains it lists.
  problems.expected.push('409')
  await page.getByLabel('Nom de la machine virtuelle sur l’hôte').fill('win11')
  await page.getByRole('button', { name: 'Enregistrer et vérifier sur l’hôte' }).click()
  await expect(page.getByRole('alert')).toContainText('L’hôte n’autorise pas ce domaine pour Drydock')
  await page.getByLabel('Nom de la machine virtuelle sur l’hôte').fill('vm-snap-01')
  await page.getByRole('button', { name: 'Enregistrer et vérifier sur l’hôte' }).click()
  await expect(page.getByTestId('hypervisor')).toContainText('Instantané avant remédiation, domaine vm-snap-01 sur')
  await expect(page.getByTestId('hypervisor').getByRole('link', { name: 'hv-test-01' })).toBeVisible()

  await page.getByLabel('Profil', { exact: true }).selectOption({ label: 'High level' })
  await page.getByRole('button', { name: 'Affecter le profil' }).click()
  await expect(page.getByTestId('machine-profile')).toHaveText('guide-test · High level')
  await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
  await page.getByTestId('report-history').getByRole('link').click()
  await page.getByTestId('remediate-all').click()
  await page.getByLabel(/J’ai lu le playbook ci-dessous/).check()
  await page.getByRole('button', { name: 'Appliquer' }).click()
  await expect(page.getByTestId('remedy-status')).toContainText('Appliquée', { timeout: 20_000 })
  await expect(page.getByTestId('remedy-snapshot')).toHaveText(/Instantané pris avant l’application : drydock-[0-9a-f]{8}-\d{8}t\d{6}/)
})

test('the dashboard sums up the compliance of a group', async ({ page, browser }) => {
  await signIn(page, 'admin', '/inventory/groups')
  await page.getByLabel('Groupe', { exact: true }).fill('summary-web')
  await page.getByRole('button', { name: 'Créer le groupe' }).click()
  await page.getByRole('row').filter({ hasText: 'summary-web' }).getByLabel('Profil de conformité — summary-web').selectOption({ label: 'High level' })

  await page.goto('/inventory/new')
  await page.getByLabel('Machine', { exact: true }).fill('srv-summary-01')
  await page.getByLabel('Adresse', { exact: true }).fill('127.0.0.1')
  await page.getByLabel('Port', { exact: true }).fill('18422')
  await page.getByLabel('Clé SSH').selectOption({ label: 'conformite' })
  await page.getByLabel('summary-web').check()
  await page.getByRole('button', { name: 'Enregistrer la machine' }).click()
  await page.getByRole('button', { name: 'Tester la connexion' }).click()
  await page.getByRole('button', { name: 'J’ai vérifié cette empreinte, faire confiance' }).click()
  await page.getByRole('button', { name: 'Évaluer maintenant' }).click()
  await expect(page.getByTestId('job-status')).toContainText('Terminée')

  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Tableau de bord' }).click()
  await expect(page.getByTestId('dash-score')).toBeVisible()
  await page.getByTestId('dash-scope').selectOption({ label: 'summary-web' })
  await expect(page).toHaveURL(/group=/)
  await expect(page.getByTestId('dash-verdict')).toContainText('Le groupe summary-web est conforme à')
  await expect(page.getByTestId('dash-score')).toHaveText('66,7 %')
  await expect(page.getByTestId('card-compliance').getByTestId('indicator-value')).toHaveText('66,7%')
  await expect(page.getByTestId('card-groups')).toContainText('summary-web')

  await page.getByTestId('card-complianceTrend').getByText('Données').click()
  await expect(page.getByTestId('card-complianceTrend').getByRole('table')).toContainText('66,7 %')

  // A waiver approved by a second person raises the waived score only.
  const dashboard = page.url()
  const context = await browser.newContext({ locale: 'fr-FR' })
  const requester = await context.newPage()
  await signIn(requester, 'operator', '/inventory')
  await requester.getByRole('link', { name: 'srv-summary-01' }).click()
  await requester.getByTestId('report-history').getByRole('link').first().click()
  await requester.getByLabel('Résultat').selectOption('fail')
  await requester.getByTestId('rules').getByRole('row').nth(1).getByRole('button').click()
  await requester.getByLabel('Justification').fill('Règle couverte par le bastion d’administration du site.')
  await requester.getByRole('button', { name: 'Demander la dérogation' }).click()
  await expect(requester.getByTestId('waiver-pending')).toBeVisible()
  await context.close()
  await page.goto('/compliance')
  const waiver = page.getByTestId('waivers').getByRole('row').filter({ hasText: 'bastion d’administration' })
  await waiver.getByRole('button', { name: 'Approuver' }).click()
  await expect(waiver).toContainText('En vigueur')
  await page.goto(dashboard)
  await expect(page.getByTestId('dash-score')).toHaveText('66,7 %')
  await expect(page.getByTestId('dash-verdict')).toContainText('(100 % avec dérogations)')

  await page.getByTestId('dash-period').getByRole('button', { name: '90 j' }).click()
  await expect(page).toHaveURL(/days=90/)
  await expect(page.getByTestId('card-complianceTrend')).toContainText('90 derniers jours')

  await page.goto('/settings/compliance')
  await page.getByLabel('Objectif, en %').fill('60')
  await page.getByRole('button', { name: 'Enregistrer l’objectif' }).click()
  await expect(page.getByRole('button', { name: 'Enregistrer l’objectif' })).toBeDisabled()
  await page.goto('/dashboard')
  await expect(page.getByTestId('dash-verdict')).toContainText('pour un objectif de 60 %')
  await page.goto('/settings/compliance')
  await page.getByLabel('Objectif, en %').fill('90')
  await page.getByRole('button', { name: 'Enregistrer l’objectif' }).click()
  await expect(page.getByRole('button', { name: 'Enregistrer l’objectif' })).toBeDisabled()
})
