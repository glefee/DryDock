// Package server exposes the Drydock HTTP API and serves the web interface.
package server

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/go-webauthn/webauthn/webauthn"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/maintenance"
	"drydock/internal/netscan"
	"drydock/internal/secretbox"
	"drydock/internal/software"
	"drydock/internal/sshprobe"
	"drydock/internal/store"
)

// Database is the part of the persistence layer the server depends on.
type Database interface {
	Ping(ctx context.Context) error
	Instance(ctx context.Context) (store.Instance, error)

	Login(ctx context.Context, id store.Identity, role auth.Role, event store.AuditEvent) (string, error)
	SessionPrincipal(ctx context.Context, secret string) (auth.Principal, error)
	Logout(ctx context.Context, secret string, event store.AuditEvent) error

	TokenPrincipal(ctx context.Context, secret string) (auth.Principal, error)
	CreateAPIToken(ctx context.Context, userID uuid.UUID, name string, role auth.Role, expiresAt time.Time, event store.AuditEvent) (store.APIToken, string, error)
	ListAPITokens(ctx context.Context, userID uuid.UUID) ([]store.APIToken, error)
	RevokeAPIToken(ctx context.Context, userID, tokenID uuid.UUID, event store.AuditEvent) error

	ListUsers(ctx context.Context) ([]store.User, error)
	RevokeUserAccess(ctx context.Context, userID uuid.UUID, block bool, event store.AuditEvent) error
	UnblockUser(ctx context.Context, userID uuid.UUID, event store.AuditEvent) error

	CreateSSHIdentity(ctx context.Context, id store.SSHIdentity, sealedKey []byte, event store.AuditEvent) (store.SSHIdentity, error)
	ListSSHIdentities(ctx context.Context) ([]store.SSHIdentity, error)
	DeleteSSHIdentity(ctx context.Context, id uuid.UUID, event store.AuditEvent) error
	SetIdentityCertified(ctx context.Context, id uuid.UUID, certified bool, event store.AuditEvent) (store.SSHIdentity, error)
	SSHAuthority(ctx context.Context) (store.SSHAuthority, error)
	CreateSSHAuthority(ctx context.Context, a store.SSHAuthority, sealedKey []byte, event store.AuditEvent) (store.SSHAuthority, error)
	CreateMachineGroup(ctx context.Context, name, description string, event store.AuditEvent) (store.MachineGroup, error)
	ListMachineGroups(ctx context.Context) ([]store.MachineGroup, error)
	DeleteMachineGroup(ctx context.Context, id uuid.UUID, event store.AuditEvent) error
	CreateMachine(ctx context.Context, in store.MachineInput, event store.AuditEvent) (store.Machine, error)
	UpdateMachine(ctx context.Context, id uuid.UUID, in store.MachineInput, event store.AuditEvent) (store.Machine, error)
	ArchiveMachine(ctx context.Context, id uuid.UUID, event store.AuditEvent) error
	Machine(ctx context.Context, id uuid.UUID) (store.Machine, error)
	ListMachines(ctx context.Context, filter store.MachineFilter) ([]store.Machine, error)
	MachineAccess(ctx context.Context, id uuid.UUID) (store.MachineAccess, error)
	RecordProbe(ctx context.Context, id uuid.UUID, rec store.ProbeRecord, event store.AuditEvent) (store.Machine, error)
	TrustHostKey(ctx context.Context, id uuid.UUID, hostKey string, event store.AuditEvent) (store.Machine, error)

	CreateSource(ctx context.Context, in store.SourceInput, event store.AuditEvent) (store.Source, error)
	UpdateSource(ctx context.Context, in store.SourceInput, event store.AuditEvent) (store.Source, error)
	DeleteSource(ctx context.Context, id uuid.UUID, event store.AuditEvent) error
	Source(ctx context.Context, id uuid.UUID) (store.Source, error)
	ListSources(ctx context.Context) ([]store.Source, error)
	SourceDatabase

	CreateBaseline(ctx context.Context, in store.BaselineInput, event store.AuditEvent) (store.Baseline, error)
	ListBaselines(ctx context.Context) ([]store.Baseline, error)
	Baseline(ctx context.Context, id uuid.UUID) (store.Baseline, error)
	BaselineRule(ctx context.Context, baselineID uuid.UUID, ruleID string) (store.BaselineRule, error)
	DeleteBaseline(ctx context.Context, id uuid.UUID, event store.AuditEvent) error
	SetMachineBaseline(ctx context.Context, id uuid.UUID, ref *store.ProfileRef, event store.AuditEvent) (store.Machine, error)
	SetGroupBaseline(ctx context.Context, id uuid.UUID, ref *store.ProfileRef, event store.AuditEvent) error
	Software(ctx context.Context, machineID uuid.UUID) (store.Software, error)
	Packages(ctx context.Context, machineID uuid.UUID) ([]software.Package, error)
	ImageContent(ctx context.Context, machineID uuid.UUID, imageID string) (store.ImageContent, error)
	SearchSoftware(ctx context.Context, query string, limit int) ([]store.SoftwareHit, error)
	CreateLocalFix(ctx context.Context, in store.LocalFixInput, event store.AuditEvent) (store.LocalFix, error)
	ApproveLocalFix(ctx context.Context, id, approver uuid.UUID, label string, event store.AuditEvent) (store.LocalFix, error)
	RetireLocalFix(ctx context.Context, id uuid.UUID, label string, event store.AuditEvent) (store.LocalFix, error)
	ListLocalFixes(ctx context.Context, baselineID *uuid.UUID, ruleID string) ([]store.LocalFix, error)
	SetHypervisor(ctx context.Context, id uuid.UUID, hypervisorID *uuid.UUID, domain string, event store.AuditEvent) (store.Machine, error)
	Feeds(ctx context.Context) ([]store.Feed, error)
	CreateChannel(ctx context.Context, in store.ChannelInput, event store.AuditEvent) (store.Channel, error)
	ListChannels(ctx context.Context) ([]store.Channel, error)
	Channel(ctx context.Context, id uuid.UUID) (store.Channel, error)
	DeleteChannel(ctx context.Context, id uuid.UUID, event store.AuditEvent) error
	CreateRule(ctx context.Context, in store.RuleInput, event store.AuditEvent) (store.Rule, error)
	ListRules(ctx context.Context) ([]store.Rule, error)
	DeleteRule(ctx context.Context, id uuid.UUID, event store.AuditEvent) error
	QueueNotification(ctx context.Context, in store.NotificationInput) error
	ListNotifications(ctx context.Context, limit int) ([]store.Notification, error)
	Metrics(ctx context.Context) (store.Metrics, error)
	Settings(ctx context.Context) (store.Settings, error)
	SetSettings(ctx context.Context, in store.Settings, by string, event store.AuditEvent) (store.Settings, error)
	GroupWindows(ctx context.Context, groupID uuid.UUID) ([]maintenance.Window, error)
	SetGroupWindows(ctx context.Context, groupID uuid.UUID, windows []maintenance.Window, event store.AuditEvent) error
	PendingUpdates(ctx context.Context, machineID uuid.UUID, cves []string) ([]store.UpdatePackage, string, error)
	MachinesAffected(ctx context.Context, cve string) ([]uuid.UUID, error)
	CreateUpdate(ctx context.Context, in store.UpdateInput, event store.AuditEvent) (store.Remediation, error)
	Lifecycles(ctx context.Context, machineID *uuid.UUID) ([]store.Lifecycle, error)
	ComplianceSummary(ctx context.Context, groupID *uuid.UUID, days int, compare time.Duration, now time.Time) (store.ComplianceSummary, error)
	VulnFacts(ctx context.Context, since time.Time) ([]store.VulnFact, []store.AcceptanceSpan, error)
	MachineFacts(ctx context.Context) ([]store.MachineFact, error)
	SupportEnds(ctx context.Context) (map[[2]string]*time.Time, error)
	ExceptionFacts(ctx context.Context) ([]store.ExceptionFact, error)
	JobFacts(ctx context.Context, since time.Time) ([]store.JobFact, error)
	GroupFacts(ctx context.Context) (map[uuid.UUID]string, map[uuid.UUID][]uuid.UUID, error)
	TopPackages(ctx context.Context, ids []uuid.UUID, limit int) ([]store.PackageCount, error)
	ListDashboards(ctx context.Context, userID uuid.UUID) ([]store.Dashboard, error)
	GetDashboard(ctx context.Context, id, userID uuid.UUID) (store.Dashboard, error)
	CreateDashboard(ctx context.Context, d store.Dashboard, event store.AuditEvent) (store.Dashboard, error)
	UpdateDashboard(ctx context.Context, d store.Dashboard, actor uuid.UUID, admin bool, event store.AuditEvent) (store.Dashboard, error)
	DeleteDashboard(ctx context.Context, id, actor uuid.UUID, admin bool, event store.AuditEvent) error
	ListVulnerabilities(ctx context.Context, filter store.VulnFilter, limit int) ([]store.Vulnerability, error)
	Vulnerability(ctx context.Context, id string) (store.VulnerabilityDetail, error)
	VulnStacks(ctx context.Context, groupID *uuid.UUID) ([]store.VulnStack, error)
	CVERecord(ctx context.Context, cve string) (store.CVERecord, error)
	CreateRiskAcceptance(ctx context.Context, in store.RiskInput, event store.AuditEvent) (store.RiskAcceptance, error)
	ApproveRiskAcceptance(ctx context.Context, id, approver uuid.UUID, label string, event store.AuditEvent) (store.RiskAcceptance, error)
	RevokeRiskAcceptance(ctx context.Context, id uuid.UUID, label string, event store.AuditEvent) (store.RiskAcceptance, error)
	RiskAcceptance(ctx context.Context, id uuid.UUID) (store.RiskAcceptance, error)
	ListRiskAcceptances(ctx context.Context, cve string) ([]store.RiskAcceptance, error)
	Fixes(ctx context.Context, baselineID uuid.UUID, profileID string, ruleIDs []string) (map[string]store.RuleFix, error)
	CreateRemediation(ctx context.Context, in store.RemediationInput, event store.AuditEvent) (store.Remediation, error)
	Remediation(ctx context.Context, id uuid.UUID) (store.Remediation, error)
	ListRemediations(ctx context.Context, machineID, batchID *uuid.UUID, limit int) ([]store.Remediation, error)
	EnqueueRemediation(ctx context.Context, id uuid.UUID, req store.RunRequest, event store.AuditEvent) (store.Job, error)
	EnqueueEvaluation(ctx context.Context, machineID uuid.UUID, ref *store.ProfileRef, event store.AuditEvent) (store.Job, error)
	Job(ctx context.Context, id uuid.UUID) (store.Job, error)
	ListJobs(ctx context.Context, machineID *uuid.UUID, limit int) ([]store.Job, error)
	CancelJob(ctx context.Context, id uuid.UUID, event store.AuditEvent) (store.Job, error)
	ListReports(ctx context.Context, machineID uuid.UUID, limit int) ([]store.Report, error)
	Report(ctx context.Context, id uuid.UUID) (store.Report, error)
	JobDatabase

	CreateWaiver(ctx context.Context, in store.WaiverInput, event store.AuditEvent) (store.Waiver, error)
	ApproveWaiver(ctx context.Context, id, approver uuid.UUID, label string, event store.AuditEvent) (store.Waiver, error)
	RevokeWaiver(ctx context.Context, id uuid.UUID, label string, event store.AuditEvent) (store.Waiver, error)
	Waiver(ctx context.Context, id uuid.UUID) (store.Waiver, error)
	ListWaivers(ctx context.Context, machineID *uuid.UUID) ([]store.Waiver, error)

	LocalAccountsEnabled(ctx context.Context) (bool, error)
	LocalAccount(ctx context.Context, username string) (store.LocalAccount, error)
	ListLocalAccounts(ctx context.Context) ([]store.LocalAccount, error)
	RecordFailedLogin(ctx context.Context, userID uuid.UUID, event store.AuditEvent) (*time.Time, error)
	CreateLoginChallenge(ctx context.Context, userID uuid.UUID) (string, error)
	ChallengeAccount(ctx context.Context, secret string) (store.LocalAccount, error)
	CompleteLocalLogin(ctx context.Context, challenge string, step int64, key *store.KeyUse, event store.AuditEvent) (string, error)
	UnlockLocalAccount(ctx context.Context, userID uuid.UUID, event store.AuditEvent) error
	CredentialLink(ctx context.Context, secret string) (store.CredentialLink, error)
	OfferTOTP(ctx context.Context, secret string, sealed []byte) ([]byte, error)
	FinishEnrollment(ctx context.Context, secret, passwordHash string, step int64, event store.AuditEvent) error
	ActiveAdministrators(ctx context.Context) (int, error)
	ProposeAuthChange(ctx context.Context, c store.AuthChange, event store.AuditEvent) (store.AuthChange, error)
	ApplyAuthChange(ctx context.Context, c store.AuthChange, event store.AuditEvent) (store.AuthChange, store.AuthChangeResult, error)
	DecideAuthChange(ctx context.Context, id uuid.UUID, approve bool, deciderID uuid.UUID, decider string, event store.AuditEvent) (store.AuthChange, store.AuthChangeResult, error)
	ListAuthChanges(ctx context.Context, limit int) ([]store.AuthChange, error)
	MailServer(ctx context.Context) (store.MailServer, error)
	LDAPDirectory(ctx context.Context) (store.LDAPDirectory, error)
	SignInMethods(ctx context.Context) (local, ldap bool, err error)
	SessionPolicy(ctx context.Context) (store.SessionPolicy, error)
	LocalAccountByID(ctx context.Context, id uuid.UUID) (store.LocalAccount, error)
	SecurityKeys(ctx context.Context, userID uuid.UUID) ([]store.SecurityKey, error)
	AddSecurityKey(ctx context.Context, k store.SecurityKey, event store.AuditEvent) (store.SecurityKey, error)
	DeleteSecurityKey(ctx context.Context, userID, id uuid.UUID, event store.AuditEvent) error
	SaveCeremony(ctx context.Context, userID uuid.UUID, purpose string, session []byte) error
	TakeCeremony(ctx context.Context, userID uuid.UUID, purpose string) ([]byte, error)
	SyncDirectoryAccount(ctx context.Context, p store.DirectoryPerson) (store.LocalAccount, error)

	AppendAudit(ctx context.Context, event store.AuditEvent) error
	ListAudit(ctx context.Context, before int64, limit int) ([]store.AuditEntry, error)
	VerifyAudit(ctx context.Context) (store.AuditVerification, error)
}

// Options configures a server.
type Options struct {
	Addr      string
	Version   string
	DB        Database
	UI        fs.FS
	Docs      fs.FS
	Login     LoginFlow
	Roles     auth.RoleMapping
	PublicURL *url.URL
	// Secrets encrypts SSH private keys at rest.
	Secrets *secretbox.Box
	// Probe connects to a machine; sshprobe.Probe unless a test replaces it.
	Probe func(ctx context.Context, target sshprobe.Target) sshprobe.Result
	// Sources synchronises the inventory sources; built from DB and Secrets if nil.
	Sources *Synchroniser
	// Runner executes the queued jobs; built from DB and Secrets if nil, and
	// then not started: jobs wait in the queue.
	Runner *Runner
	// ScanNetworks are the networks a scan may reach; the private ranges if nil.
	ScanNetworks []netip.Prefix
	// TrustedProxies are the reverse proxies whose X-Forwarded-For names the client.
	TrustedProxies []netip.Prefix
	// SecondPerson requires a remediation to be applied by someone else than its author.
	SecondPerson bool
	// Feeds reads the vulnerability feeds; nil when the server reads none.
	Feeds *Feeds
	// Alerter sends the alerts; nil disables them.
	Alerter *Alerter
	// Scan looks for SSH servers; netscan.Scanner unless a test replaces it.
	Scan   ScanFunc
	Logger *slog.Logger
}

// New returns an HTTP server with conservative timeouts and limits.
func New(opts Options) *http.Server {
	return &http.Server{
		Addr:              opts.Addr,
		Handler:           Handler(opts),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// maxBodyBytes is the largest API request body accepted.
const maxBodyBytes = 1 << 20

// Handler returns the routes of the server.
func Handler(opts Options) http.Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	publicURL := opts.PublicURL
	if publicURL == nil {
		publicURL = &url.URL{Scheme: "https", Host: "drydock.invalid"}
	}

	keys, err := newRelyingParty(publicURL)
	if err != nil {
		logger.Error("security keys turned off: the public address does not suit WebAuthn", "error", err)
		keys = nil
	}

	authentication := &authn{
		keys:    keys,
		db:      opts.DB,
		flow:    opts.Login,
		roles:   opts.Roles,
		origin:  publicURL.Scheme + "://" + publicURL.Host,
		secure:  publicURL.Scheme == "https",
		proxies: opts.TrustedProxies,
		secrets: opts.Secrets,
		logger:  logger,
	}
	authentication.audit = func(ctx context.Context, event store.AuditEvent) {
		// Record the event even if the client has gone.
		if err := opts.DB.AppendAudit(context.WithoutCancel(ctx), event); err != nil {
			logger.ErrorContext(ctx, "audit event not recorded", "action", event.Action, "actor", event.Actor, "outcome", event.Outcome, "error", err)
		}
	}

	probe := opts.Probe
	if probe == nil {
		probe = sshprobe.Probe
	}

	sources := opts.Sources
	if sources == nil {
		sources = NewSynchroniser(opts.DB, opts.Secrets, nil)
	}

	runner := opts.Runner
	if runner == nil {
		runner = NewRunner(opts.DB, opts.Secrets, nil)
	}

	scan := opts.Scan
	if scan == nil {
		scan = netscan.Scanner{}.Scan
	}
	scanNetworks := opts.ScanNetworks
	if scanNetworks == nil {
		scanNetworks = netscan.DefaultNetworks
	}

	mux := http.NewServeMux()
	mux.Handle("/", uiHandler(opts.UI))
	docs := authentication.requireSession(docsHandler(opts.Docs))
	mux.Handle("/docs/", docs)
	mux.Handle("/docs", docs)
	mux.HandleFunc("GET /auth/login", authentication.login)
	mux.HandleFunc("GET /auth/oidc", authentication.oidcLogin)
	mux.HandleFunc("GET /auth/methods", authentication.methods)
	mux.HandleFunc("POST /auth/password", authentication.password)
	mux.HandleFunc("POST /auth/second-factor", authentication.secondFactor)
	mux.HandleFunc("POST /auth/second-factor/key/options", authentication.keyOptions)
	mux.HandleFunc("POST /auth/second-factor/key", authentication.keySignIn)
	mux.HandleFunc("POST /auth/enroll/start", authentication.enrollStart)
	mux.HandleFunc("POST /auth/enroll/finish", authentication.enrollFinish)
	mux.HandleFunc("GET /auth/callback", authentication.callback)
	mux.HandleFunc("POST /auth/logout", authentication.logout)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such API endpoint")
	})
	mux.HandleFunc("/auth/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
	})

	badRequest := func(w http.ResponseWriter, r *http.Request, err error) {
		logger.WarnContext(r.Context(), "bad request", "path", r.URL.Path, "error", err)
		writeError(w, http.StatusBadRequest, "bad_request", "the request is malformed")
	}
	strict := api.NewStrictHandlerWithOptions(
		&handlers{version: opts.Version, db: opts.DB, logger: logger, audit: authentication.audit, secrets: opts.Secrets, probe: probe, sources: sources, runner: runner, scan: scan, scanNetworks: scanNetworks, secondPerson: opts.SecondPerson, feeds: opts.Feeds, alerter: opts.Alerter, oidc: opts.Login != nil, publicURL: strings.TrimSuffix(publicURL.String(), "/"), mailTests: &mailProofs{}, ldapTests: &mailProofs{}, keys: keys},
		[]api.StrictMiddlewareFunc{authentication.authorize},
		api.StrictHTTPServerOptions{
			RequestErrorHandlerFunc: badRequest,
			ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
				var failure *apiError
				if errors.As(err, &failure) {
					writeError(w, failure.status, failure.code, failure.message)
					return
				}
				logger.ErrorContext(r.Context(), "request failed", "path", r.URL.Path, "error", err)
				writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
			},
		},
	)
	api.HandlerWithOptions(strict, api.StdHTTPServerOptions{
		BaseRouter:       mux,
		ErrorHandlerFunc: badRequest,
		Middlewares: []api.MiddlewareFunc{func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				limit := int64(maxBodyBytes)
				if r.Method == http.MethodPost && r.URL.Path == "/api/v1/baselines" {
					limit = maxBaselineBytes
				}
				r.Body = http.MaxBytesReader(w, r.Body, limit)
				next.ServeHTTP(w, r)
			})
		}},
	})

	return securityHeaders(authentication.authenticate(mux))
}

type handlers struct {
	version string
	db      Database
	logger  *slog.Logger
	audit   func(ctx context.Context, event store.AuditEvent)
	secrets *secretbox.Box
	probe   func(ctx context.Context, target sshprobe.Target) sshprobe.Result
	sources *Synchroniser
	runner  *Runner
	// secondPerson refuses a remediation applied by the person who prepared it.
	secondPerson bool
	feeds        *Feeds
	alerter      *Alerter
	mailTests    *mailProofs
	ldapTests    *mailProofs

	scan         ScanFunc
	scanNetworks []netip.Prefix
	scanning     sync.Mutex

	// oidc reports an identity provider; publicURL prefixes the links it issues.
	oidc      bool
	publicURL string
	// keys is the WebAuthn relying party; nil when Drydock has no domain name.
	keys *webauthn.WebAuthn
}

var _ api.StrictServerInterface = (*handlers)(nil)

var databaseUnavailable = api.Error{Code: "database_unavailable", Message: "the database is unavailable"}

func (h *handlers) GetHealth(context.Context, api.GetHealthRequestObject) (api.GetHealthResponseObject, error) {
	return api.GetHealth200JSONResponse{Status: api.HealthStatusOk}, nil
}

func (h *handlers) GetReadiness(ctx context.Context, _ api.GetReadinessRequestObject) (api.GetReadinessResponseObject, error) {
	if err := h.db.Ping(ctx); err != nil {
		h.logger.WarnContext(ctx, "database unavailable", "error", err)
		return api.GetReadiness503JSONResponse(databaseUnavailable), nil
	}
	return api.GetReadiness200JSONResponse{Status: api.HealthStatusOk}, nil
}

func (h *handlers) GetInfo(ctx context.Context, _ api.GetInfoRequestObject) (api.GetInfoResponseObject, error) {
	inst, err := h.db.Instance(ctx)
	if err != nil {
		h.logger.WarnContext(ctx, "database unavailable", "error", err)
		return api.GetInfo503JSONResponse(databaseUnavailable), nil
	}
	return api.GetInfo200JSONResponse{
		Version:       h.version,
		InstanceId:    inst.ID,
		SchemaVersion: inst.SchemaVersion,
	}, nil
}
