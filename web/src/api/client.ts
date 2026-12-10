import type { components } from './schema.gen'

type Schemas = components['schemas']
export type Info = Schemas['Info']
export type Session = Schemas['Session']
export type Role = Schemas['Role']
export type Token = Schemas['Token']
export type CreatedToken = Schemas['CreatedToken']
export type TokenRequest = Schemas['TokenRequest']
export type AuditEntry = Schemas['AuditEntry']
export type AuditVerification = Schemas['AuditVerification']
export type User = Schemas['User']
export type Identity = Schemas['Identity']
export type SSHAuthority = Schemas['SSHAuthority']
export type Group = Schemas['Group']
export type Machine = Schemas['Machine']
export type MachineRequest = Schemas['MachineRequest']
export type Source = Schemas['Source']
export type SourceRequest = Schemas['SourceRequest']
export type ScanRequest = Schemas['ScanRequest']
export type ScanResult = Schemas['ScanResult']
export type MachineRef = Schemas['MachineRef']
export type Baseline = Schemas['Baseline']
export type Profile = Schemas['Profile']
export type Rule = Schemas['Rule']
export type Assignment = Schemas['Assignment']
export type AssignmentRequest = Schemas['AssignmentRequest']
export type Job = Schemas['Job']
export type Report = Schemas['Report']
export type RuleResult = Schemas['RuleResult']
export type Waiver = Schemas['Waiver']
export type Dashboard = Schemas['Dashboard']
export type DashboardRequest = Schemas['DashboardRequest']
export type DashboardCard = Schemas['DashboardCard']
export type CardQuery = Schemas['CardQuery']
export type CardFilters = Schemas['CardFilters']
export type CardResult = Schemas['CardResult']
export type CardRow = Schemas['CardRow']
export type DashboardCatalogue = Schemas['DashboardCatalogue']
export type WaiverRequest = Schemas['WaiverRequest']
export type Remediation = Schemas['Remediation']
export type Software = Schemas['Software']
export type Package = Schemas['Package']
export type SoftwareHit = Schemas['SoftwareHit']
export type RemediationRequest = Schemas['RemediationRequest']
export type RunRequest = Schemas['RunRequest']
export type RemediationBatch = Schemas['RemediationBatch']
export type LocalFix = Schemas['LocalFix']
export type Vulnerability = Schemas['Vulnerability']
export type Channel = Schemas['Channel']
export type ChannelList = Schemas['ChannelList']
export type ChannelRequest = Schemas['ChannelRequest']
export type CreatedChannel = Schemas['CreatedChannel']
export type AlertRule = Schemas['AlertRule']
export type AlertRuleRequest = Schemas['AlertRuleRequest']
export type Notification = Schemas['Notification']
export type Settings = Schemas['Settings']
export type Lifecycle = Schemas['Lifecycle']
export type MaintenanceWindow = Schemas['MaintenanceWindow']
export type Support = Schemas['Support']
export type VulnerabilityDetail = Schemas['VulnerabilityDetail']
export type VulnStack = Schemas['VulnStack']
export type ComplianceSummary = Schemas['ComplianceSummary']
export type FeedStatus = Schemas['FeedStatus']
export type RiskAcceptance = Schemas['RiskAcceptance']
export type LocalFixRequest = Schemas['LocalFixRequest']
export type Authentication = Schemas['Authentication']
export type SessionPolicy = Schemas['SessionPolicy']
export type AccountFactors = Schemas['AccountFactors']
export type SecurityKey = Schemas['SecurityKey']
export type KeyOptions = Schemas['KeyOptions']
export type MailSettings = Schemas['MailSettings']
export type LDAPSettings = Schemas['LDAPSettings']
export type LDAPRequest = Schemas['LDAPRequest']
export type LDAPTestResult = Schemas['LDAPTestResult']
export type MailRequest = Schemas['MailRequest']
export type MailTestResult = Schemas['MailTestResult']
export type LocalUser = Schemas['LocalUser']
export type AuthChange = Schemas['AuthChange']
export type AuthChangeResult = Schemas['AuthChangeResult']
export type LocalUserRequest = Schemas['LocalUserRequest']

export class ApiError extends Error {
  constructor(
    readonly code: string,
    readonly status = 0,
  ) {
    super(code)
    this.name = 'ApiError'
  }
}

export interface CallOptions {
  signal?: AbortSignal
  fetcher?: typeof fetch
}

async function call<T>(method: string, path: string, body: unknown, options: CallOptions = {}): Promise<T> {
  const fetcher = options.fetcher ?? fetch
  // A file is sent as it is, anything else as JSON.
  const file = body instanceof Blob
  let response: Response
  try {
    response = await fetcher(path, {
      method,
      headers:
        body === undefined
          ? { Accept: 'application/json' }
          : { Accept: 'application/json', 'Content-Type': file ? 'application/xml' : 'application/json' },
      body: body === undefined ? undefined : file ? body : JSON.stringify(body),
      credentials: 'same-origin',
      signal: options.signal,
    })
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === 'AbortError') throw cause
    throw new ApiError('network')
  }

  if (response.status === 204) return undefined as T

  let payload: unknown
  try {
    const text = await response.text()
    // An accepted request may answer without a body.
    if (text === '' && response.ok) return undefined as T
    payload = JSON.parse(text)
  } catch {
    throw new ApiError('unexpected', response.status)
  }
  if (!response.ok) {
    const code = (payload as Partial<Schemas['Error']> | null)?.code
    throw new ApiError(typeof code === 'string' ? code : 'unexpected', response.status)
  }
  return payload as T
}

export const getInfo = (options?: CallOptions) => call<Info>('GET', '/api/v1/info', undefined, options)

export const getSession = (options?: CallOptions) => call<Session>('GET', '/api/v1/session', undefined, options)

export const logout = (options?: CallOptions) => call<undefined>('POST', '/auth/logout', undefined, options)

export const listTokens = (options?: CallOptions) => call<Token[]>('GET', '/api/v1/tokens', undefined, options)

export const createToken = (request: TokenRequest, options?: CallOptions) =>
  call<CreatedToken>('POST', '/api/v1/tokens', request, options)

export const revokeToken = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/tokens/${encodeURIComponent(id)}`, undefined, options)

export function listAudit(page: { before?: number; limit: number }, options?: CallOptions): Promise<AuditEntry[]> {
  const query = new URLSearchParams({ limit: String(page.limit) })
  if (page.before !== undefined) query.set('before', String(page.before))
  return call<AuditEntry[]>('GET', `/api/v1/audit?${query}`, undefined, options)
}

export const verifyAudit = (options?: CallOptions) =>
  call<AuditVerification>('GET', '/api/v1/audit/verification', undefined, options)

export const listUsers = (options?: CallOptions) => call<User[]>('GET', '/api/v1/users', undefined, options)

export const revokeUserAccess = (id: string, block: boolean, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/users/${encodeURIComponent(id)}/access?block=${block}`, undefined, options)

export const unblockUser = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/users/${encodeURIComponent(id)}/block`, undefined, options)

export const listIdentities = (options?: CallOptions) => call<Identity[]>('GET', '/api/v1/identities', undefined, options)

export const createIdentity = (request: Schemas['IdentityRequest'], options?: CallOptions) =>
  call<Identity>('POST', '/api/v1/identities', request, options)

export const deleteIdentity = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/identities/${encodeURIComponent(id)}`, undefined, options)

export const setIdentityCertified = (id: string, certified: boolean, options?: CallOptions) =>
  call<Identity>('PUT', `/api/v1/identities/${encodeURIComponent(id)}/certificate`, { certified }, options)

export const getSSHAuthority = (options?: CallOptions) =>
  call<SSHAuthority | undefined>('GET', '/api/v1/ssh-authority', undefined, options)

export const createSSHAuthority = (options?: CallOptions) =>
  call<SSHAuthority>('POST', '/api/v1/ssh-authority', undefined, options)

export const listGroups = (options?: CallOptions) => call<Group[]>('GET', '/api/v1/groups', undefined, options)

export const createGroup = (request: Schemas['GroupRequest'], options?: CallOptions) =>
  call<Group>('POST', '/api/v1/groups', request, options)

export const deleteGroup = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/groups/${encodeURIComponent(id)}`, undefined, options)

export function listMachines(filter: { q?: string; tag?: string; group?: string; source?: string }, options?: CallOptions): Promise<Machine[]> {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(filter)) if (value) query.set(key, value)
  const suffix = query.size > 0 ? `?${query}` : ''
  return call<Machine[]>('GET', `/api/v1/machines${suffix}`, undefined, options)
}

const machinePath = (id: string) => `/api/v1/machines/${encodeURIComponent(id)}`

export const getMachine = (id: string, options?: CallOptions) => call<Machine>('GET', machinePath(id), undefined, options)

export const createMachine = (request: MachineRequest, options?: CallOptions) =>
  call<Machine>('POST', '/api/v1/machines', request, options)

export const updateMachine = (id: string, request: MachineRequest, options?: CallOptions) =>
  call<Machine>('PUT', machinePath(id), request, options)

export const archiveMachine = (id: string, options?: CallOptions) => call<undefined>('DELETE', machinePath(id), undefined, options)

export const probeMachine = (id: string, options?: CallOptions) =>
  call<Machine>('POST', `${machinePath(id)}/probe`, undefined, options)

export const trustHostKey = (id: string, fingerprint: string, options?: CallOptions) =>
  call<Machine>('PUT', `${machinePath(id)}/host-key`, { fingerprint }, options)

export const listSources = (options?: CallOptions) => call<Source[]>('GET', '/api/v1/sources', undefined, options)

const sourcePath = (id: string) => `/api/v1/sources/${encodeURIComponent(id)}`

export const createSource = (request: SourceRequest, options?: CallOptions) =>
  call<Source>('POST', '/api/v1/sources', request, options)

export const updateSource = (id: string, request: SourceRequest, options?: CallOptions) =>
  call<Source>('PUT', sourcePath(id), request, options)

export const deleteSource = (id: string, options?: CallOptions) => call<undefined>('DELETE', sourcePath(id), undefined, options)

export const syncSource = (id: string, options?: CallOptions) => call<Source>('POST', `${sourcePath(id)}/sync`, undefined, options)

export const scanRange = (request: ScanRequest, options?: CallOptions) => call<ScanResult>('POST', '/api/v1/scans', request, options)

export const listBaselines = (options?: CallOptions) => call<Baseline[]>('GET', '/api/v1/baselines', undefined, options)

export const createBaseline = (name: string, file: Blob, options?: CallOptions) =>
  call<Baseline>('POST', `/api/v1/baselines?name=${encodeURIComponent(name)}`, file, options)

export const deleteBaseline = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/baselines/${encodeURIComponent(id)}`, undefined, options)

export const getBaselineRule = (baselineId: string, ruleId: string, profile: string, options?: CallOptions) =>
  call<Rule>(
    'GET',
    `/api/v1/baselines/${encodeURIComponent(baselineId)}/rules/${encodeURIComponent(ruleId)}?profile=${encodeURIComponent(profile)}`,
    undefined,
    options,
  )

export const setMachineBaseline = (id: string, request: AssignmentRequest, options?: CallOptions) =>
  call<Machine>('PUT', `${machinePath(id)}/baseline`, request, options)

export const setGroupBaseline = (id: string, request: AssignmentRequest, options?: CallOptions) =>
  call<undefined>('PUT', `/api/v1/groups/${encodeURIComponent(id)}/baseline`, request, options)

export const evaluateMachine = (id: string, request: AssignmentRequest = {}, options?: CallOptions) =>
  call<Job>('POST', `${machinePath(id)}/evaluations`, request, options)

export const listMachineReports = (id: string, options?: CallOptions) =>
  call<Report[]>('GET', `${machinePath(id)}/reports`, undefined, options)

export const getReport = (id: string, options?: CallOptions) =>
  call<Report>('GET', `/api/v1/reports/${encodeURIComponent(id)}`, undefined, options)

export const listJobs = (machine?: string, options?: CallOptions) =>
  call<Job[]>('GET', `/api/v1/jobs${machine ? `?machine=${encodeURIComponent(machine)}` : ''}`, undefined, options)

export const cancelJob = (id: string, options?: CallOptions) =>
  call<Job>('POST', `/api/v1/jobs/${encodeURIComponent(id)}/cancel`, undefined, options)

export const listWaivers = (machine?: string, options?: CallOptions) =>
  call<Waiver[]>('GET', `/api/v1/waivers${machine ? `?machine=${encodeURIComponent(machine)}` : ''}`, undefined, options)

export const createWaiver = (request: WaiverRequest, options?: CallOptions) => call<Waiver>('POST', '/api/v1/waivers', request, options)

export const approveWaiver = (id: string, options?: CallOptions) =>
  call<Waiver>('POST', `/api/v1/waivers/${encodeURIComponent(id)}/approve`, undefined, options)

export const revokeWaiver = (id: string, options?: CallOptions) =>
  call<Waiver>('POST', `/api/v1/waivers/${encodeURIComponent(id)}/revoke`, undefined, options)

const remediationPath = (id: string) => `/api/v1/remediations/${encodeURIComponent(id)}`

export const listRemediations = (filter: { machine?: string; batch?: string } = {}, options?: CallOptions) => {
  const query = new URLSearchParams(Object.entries(filter).filter(([, value]) => value))
  return call<Remediation[]>('GET', `/api/v1/remediations${query.size > 0 ? `?${query}` : ''}`, undefined, options)
}

export const createGroupRemediations = (groupId: string, ruleIds?: string[], options?: CallOptions) =>
  call<RemediationBatch>('POST', `/api/v1/groups/${encodeURIComponent(groupId)}/remediations`, ruleIds ? { ruleIds } : {}, options)

export const createRemediation = (request: RemediationRequest, options?: CallOptions) =>
  call<Remediation>('POST', '/api/v1/remediations', request, options)

export const getRemediation = (id: string, options?: CallOptions) => call<Remediation>('GET', remediationPath(id), undefined, options)

export const checkRemediation = (id: string, request: RunRequest, options?: CallOptions) =>
  call<Job>('POST', `${remediationPath(id)}/check`, request, options)

export const applyRemediation = (id: string, request: RunRequest, options?: CallOptions) =>
  call<Job>('POST', `${remediationPath(id)}/apply`, request, options)

export const getMachineSoftware = (id: string, options?: CallOptions) => call<Software>('GET', `${machinePath(id)}/software`, undefined, options)

export const collectMachineSoftware = (id: string, options?: CallOptions) =>
  call<Software>('POST', `${machinePath(id)}/software`, undefined, options)

export const listMachinePackages = (id: string, options?: CallOptions) => call<Package[]>('GET', `${machinePath(id)}/packages`, undefined, options)

export const searchSoftware = (query: string, options?: CallOptions) =>
  call<SoftwareHit[]>('GET', `/api/v1/software?q=${encodeURIComponent(query)}`, undefined, options)

export const listLocalFixes = (filter: { baseline?: string; rule?: string } = {}, options?: CallOptions) => {
  const query = new URLSearchParams(Object.entries(filter).filter(([, value]) => value))
  return call<LocalFix[]>('GET', `/api/v1/local-fixes${query.size > 0 ? `?${query}` : ''}`, undefined, options)
}

export const createLocalFix = (request: LocalFixRequest, options?: CallOptions) => call<LocalFix>('POST', '/api/v1/local-fixes', request, options)

export const approveLocalFix = (id: string, options?: CallOptions) =>
  call<LocalFix>('POST', `/api/v1/local-fixes/${encodeURIComponent(id)}/approve`, undefined, options)

export const retireLocalFix = (id: string, options?: CallOptions) =>
  call<LocalFix>('POST', `/api/v1/local-fixes/${encodeURIComponent(id)}/retire`, undefined, options)

export const setMachineHypervisor = (id: string, request: Schemas['HypervisorRequest'], options?: CallOptions) =>
  call<Machine>('PUT', `${machinePath(id)}/hypervisor`, request, options)

export const getComplianceSummary = (filter: { group?: string; days?: number }, options?: CallOptions) => {
  const query = new URLSearchParams()
  if (filter.group) query.set('group', filter.group)
  if (filter.days) query.set('days', String(filter.days))
  return call<ComplianceSummary>('GET', `/api/v1/compliance-summary${query.size > 0 ? `?${query}` : ''}`, undefined, options)
}

export const listVulnerabilities = (
  filter: { machine?: string; group?: string; q?: string; severity?: string; exploited?: string; stack?: string } = {},
  options?: CallOptions,
) => {
  const query = new URLSearchParams(Object.entries(filter).filter(([, value]) => value))
  return call<Vulnerability[]>('GET', `/api/v1/vulnerabilities${query.size > 0 ? `?${query}` : ''}`, undefined, options)
}

export const getVulnerability = (id: string, options?: CallOptions) =>
  call<VulnerabilityDetail>('GET', `/api/v1/vulnerabilities/${encodeURIComponent(id)}`, undefined, options)

export const listVulnerabilityStacks = (group: string, options?: CallOptions) =>
  call<VulnStack[]>('GET', `/api/v1/vulnerabilities/stacks${group ? `?group=${encodeURIComponent(group)}` : ''}`, undefined, options)

export const listVulnerabilityFeeds = (options?: CallOptions) => call<FeedStatus>('GET', '/api/v1/vulnerability-feeds', undefined, options)

export const syncVulnerabilityFeeds = (options?: CallOptions) => call<undefined>('POST', '/api/v1/vulnerability-feeds/sync', undefined, options)

export const listRiskAcceptances = (cve: string, options?: CallOptions) =>
  call<RiskAcceptance[]>('GET', `/api/v1/risk-acceptances?cve=${encodeURIComponent(cve)}`, undefined, options)

export const createRiskAcceptance = (request: Schemas['RiskAcceptanceRequest'], options?: CallOptions) =>
  call<RiskAcceptance>('POST', '/api/v1/risk-acceptances', request, options)

export const approveRiskAcceptance = (id: string, options?: CallOptions) =>
  call<RiskAcceptance>('POST', `/api/v1/risk-acceptances/${encodeURIComponent(id)}/approve`, undefined, options)

export const revokeRiskAcceptance = (id: string, options?: CallOptions) =>
  call<RiskAcceptance>('POST', `/api/v1/risk-acceptances/${encodeURIComponent(id)}/revoke`, undefined, options)

export const listLifecycle = (options?: CallOptions, machine?: string) =>
  call<Lifecycle[]>('GET', `/api/v1/lifecycle${machine ? `?machine=${encodeURIComponent(machine)}` : ''}`, undefined, options)

export const createMachineUpdate = (id: string, request: Schemas['UpdateRequest'], options?: CallOptions) =>
  call<Remediation>('POST', `${machinePath(id)}/updates`, request, options)

export const createGroupUpdates = (id: string, request: Schemas['UpdateRequest'], options?: CallOptions) =>
  call<RemediationBatch>('POST', `/api/v1/groups/${encodeURIComponent(id)}/updates`, request, options)

export const createVulnerabilityUpdates = (id: string, options?: CallOptions) =>
  call<RemediationBatch>('POST', `/api/v1/vulnerabilities/${encodeURIComponent(id)}/updates`, undefined, options)

export const getGroupWindows = (id: string, options?: CallOptions) =>
  call<MaintenanceWindow[]>('GET', `/api/v1/groups/${encodeURIComponent(id)}/maintenance-windows`, undefined, options)

export const setGroupWindows = (id: string, windows: MaintenanceWindow[], options?: CallOptions) =>
  call<MaintenanceWindow[]>('PUT', `/api/v1/groups/${encodeURIComponent(id)}/maintenance-windows`, windows, options)

export const listChannels = (options?: CallOptions) => call<ChannelList>('GET', '/api/v1/alert-channels', undefined, options)

export const createChannel = (request: ChannelRequest, options?: CallOptions) =>
  call<CreatedChannel>('POST', '/api/v1/alert-channels', request, options)

export const deleteChannel = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/alert-channels/${encodeURIComponent(id)}`, undefined, options)

export const testChannel = (id: string, options?: CallOptions) =>
  call<undefined>('POST', `/api/v1/alert-channels/${encodeURIComponent(id)}/test`, undefined, options)

export const listAlertRules = (options?: CallOptions) => call<AlertRule[]>('GET', '/api/v1/alert-rules', undefined, options)

export const createAlertRule = (request: AlertRuleRequest, options?: CallOptions) =>
  call<AlertRule>('POST', '/api/v1/alert-rules', request, options)

export const deleteAlertRule = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/alert-rules/${encodeURIComponent(id)}`, undefined, options)

export const listNotifications = (options?: CallOptions) => call<Notification[]>('GET', '/api/v1/notifications', undefined, options)

export const getSettings = (options?: CallOptions) => call<Settings>('GET', '/api/v1/settings', undefined, options)

export const setSettings = (request: Schemas['SettingsRequest'], options?: CallOptions) =>
  call<Settings>('PUT', '/api/v1/settings', request, options)

export const getAuthentication = (options?: CallOptions) =>
  call<Authentication>('GET', '/api/v1/authentication', undefined, options)

export const setLocalAccounts = (enabled: boolean, options?: CallOptions) =>
  call<AuthChangeResult>('PUT', '/api/v1/authentication/local', { enabled }, options)

export const setSessionPolicy = (policy: SessionPolicy, options?: CallOptions) =>
  call<AuthChangeResult>('PUT', '/api/v1/authentication/sessions', policy, options)

export const createLocalUser = (request: LocalUserRequest, options?: CallOptions) =>
  call<AuthChangeResult>('POST', '/api/v1/authentication/local-users', request, options)

const localUser = (id: string) => `/api/v1/authentication/local-users/${encodeURIComponent(id)}`

export const deleteLocalUser = (id: string, options?: CallOptions) =>
  call<AuthChangeResult>('DELETE', localUser(id), undefined, options)

export const setLocalUserRole = (id: string, role: Role, options?: CallOptions) =>
  call<AuthChangeResult>('PUT', `${localUser(id)}/role`, { role }, options)

export const resetLocalUser = (id: string, options?: CallOptions) =>
  call<AuthChangeResult>('POST', `${localUser(id)}/reset`, undefined, options)

export const unlockLocalUser = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `${localUser(id)}/lock`, undefined, options)

export const getLDAP = (options?: CallOptions) => call<LDAPSettings>('GET', '/api/v1/ldap', undefined, options)

export const testLDAP = (request: Schemas['LDAPTestRequest'], options?: CallOptions) =>
  call<LDAPTestResult>('POST', '/api/v1/ldap/test', request, options)

export const setLDAP = (request: LDAPRequest, options?: CallOptions) =>
  call<AuthChangeResult>('PUT', '/api/v1/ldap', request, options)

export const deleteLDAP = (options?: CallOptions) => call<AuthChangeResult>('DELETE', '/api/v1/ldap', undefined, options)

export const getMail = (options?: CallOptions) => call<MailSettings>('GET', '/api/v1/mail', undefined, options)

export const testMail = (request: Schemas['MailTestRequest'], options?: CallOptions) =>
  call<MailTestResult>('POST', '/api/v1/mail/test', request, options)

export const setMail = (request: MailRequest, options?: CallOptions) =>
  call<AuthChangeResult>('PUT', '/api/v1/mail', request, options)

export const deleteMail = (options?: CallOptions) => call<AuthChangeResult>('DELETE', '/api/v1/mail', undefined, options)

export const decideAuthChange = (id: string, approve: boolean, options?: CallOptions) =>
  call<AuthChangeResult>(
    'POST',
    `/api/v1/authentication/changes/${encodeURIComponent(id)}/${approve ? 'approve' : 'reject'}`,
    undefined,
    options,
  )

// Sign-in endpoints, outside the versioned API.
export interface SignInMethods {
  oidc: boolean
  local: boolean
  ldap: boolean
}

export interface Enrollment {
  username: string
  name: string
  purpose: 'enroll' | 'reset'
  expiresAt: string
  secret: string
  uri: string
  qr: string
  directory: boolean
}

export const getSignInMethods = (options?: CallOptions) => call<SignInMethods>('GET', '/auth/methods', undefined, options)

export const signInPassword = (username: string, password: string, options?: CallOptions) =>
  call<{ next: string; key: boolean }>('POST', '/auth/password', { username, password }, options)

export const signInCode = (code: string, target: string, options?: CallOptions) =>
  call<{ return: string }>('POST', '/auth/second-factor', { code, return: target }, options)

export const keySignInOptions = (options?: CallOptions) =>
  call<{ publicKey: Record<string, unknown> }>('POST', '/auth/second-factor/key/options', undefined, options)

export const signInKey = (credential: unknown, target: string, options?: CallOptions) =>
  call<{ return: string }>('POST', '/auth/second-factor/key', { credential, return: target }, options)

export const getAccountFactors = (options?: CallOptions) => call<AccountFactors>('GET', '/api/v1/account/factors', undefined, options)

export const securityKeyOptions = (options?: CallOptions) =>
  call<KeyOptions>('POST', '/api/v1/account/keys/options', undefined, options)

export const addSecurityKey = (name: string, credential: unknown, options?: CallOptions) =>
  call<SecurityKey>('POST', '/api/v1/account/keys', { name, credential: credential as Record<string, unknown> }, options)

export const deleteSecurityKey = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/account/keys/${encodeURIComponent(id)}`, undefined, options)

export const startEnrollment = (token: string, options?: CallOptions) =>
  call<Enrollment>('POST', '/auth/enroll/start', { token }, options)

export const finishEnrollment = (token: string, password: string, code: string, options?: CallOptions) =>
  call<undefined>('POST', '/auth/enroll/finish', { token, password, code }, options)

export const listDashboards = (options?: CallOptions) => call<Dashboard[]>('GET', '/api/v1/dashboards', undefined, options)

export const getDashboard = (id: string, options?: CallOptions) =>
  call<Dashboard>('GET', `/api/v1/dashboards/${encodeURIComponent(id)}`, undefined, options)

export const createDashboard = (request: DashboardRequest, options?: CallOptions) =>
  call<Dashboard>('POST', '/api/v1/dashboards', request, options)

export const updateDashboard = (id: string, request: DashboardRequest, options?: CallOptions) =>
  call<Dashboard>('PUT', `/api/v1/dashboards/${encodeURIComponent(id)}`, request, options)

export const deleteDashboard = (id: string, options?: CallOptions) =>
  call<undefined>('DELETE', `/api/v1/dashboards/${encodeURIComponent(id)}`, undefined, options)

export const getDashboardCatalogue = (options?: CallOptions) =>
  call<DashboardCatalogue>('GET', '/api/v1/dashboard-catalogue', undefined, options)

export const runDashboardQueries = (request: Schemas['DashboardQueryRequest'], options?: CallOptions) =>
  call<CardResult[]>('POST', '/api/v1/dashboard-queries', request, options)
