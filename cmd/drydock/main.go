// Command drydock is the single binary for the Drydock server and its CLI.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	// Maintenance windows name time zones: the binary carries their rules.
	_ "time/tzdata"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/cli"
	"drydock/internal/config"
	"drydock/internal/docsite"
	"drydock/internal/notify"
	"drydock/internal/secretbox"
	"drydock/internal/server"
	"drydock/internal/store"
	"drydock/internal/vulnfeed"
	"drydock/internal/webui"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "drydock:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "login":
		return login(args[1:], stdin, stdout)
	case "logout":
		return logout(stdout)
	case "status":
		return status(args[1:], stdout)
	case "audit":
		return audit(args[1:], stdout)
	case "baseline":
		return baseline(args[1:], stdout)
	case "evaluate":
		return evaluate(args[1:], stdout)
	case "report":
		return report(args[1:], stdout)
	case "remediation":
		return remediation(args[1:], stdout)
	case "rekey":
		return rekey(args[1:], stdout)
	case "auth":
		return authCommand(args[1:], stdout)
	case "health":
		return health(args[1:])
	case "version":
		_, err := fmt.Fprintln(stdout, version)
		return err
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `Usage: drydock <command> [flags]

Server:
  serve          run the server (API, web interface and documentation)
  rekey          seal every secret with DRYDOCK_SECRET_KEY: rekey [-check]
  health         exit 0 when the local server is ready (container health check)
  auth recover   when nobody can sign in, make a local administrator and print
                 the one-time link that sets their credentials:
                 auth recover -user NAME [-name "FULL NAME"]

Client:
  login          record the server address and an API token
  logout         forget the recorded API token
  status         describe the server and the identity in use
  audit verify   check the integrity of the audit log
  baseline list  list the baselines and their profiles
  baseline load  load a SCAP data stream: baseline load -name NAME FILE
  evaluate       queue the evaluation of a machine: evaluate [-wait] MACHINE
  report         print the latest report of a machine
  remediation    prepare, show or simulate a remediation:
                 remediation prepare [-rule ID]... MACHINE | show ID | check ID
                 (applying takes the web interface and a recent sign-in)
  version        print the version

An API token is created in the web interface. "drydock login" reads it from
DRYDOCK_TOKEN, or from standard input, and stores it in a file readable by
its owner only.

Environment of "serve":
  DRYDOCK_DATABASE_URL         PostgreSQL connection URL
  DRYDOCK_PUBLIC_URL           address users reach Drydock at, https://...
  DRYDOCK_SECRET_KEY           32 random bytes in base64, encrypts SSH keys at rest
  DRYDOCK_SECRET_KEY_PREVIOUS  former keys, still read while a key is replaced
  DRYDOCK_OIDC_ISSUER          OpenID Connect issuer URL (optional: without it,
                               people sign in with local accounts only)
  DRYDOCK_OIDC_CLIENT_ID       client identifier registered with the issuer
  DRYDOCK_OIDC_CLIENT_SECRET   client secret
  DRYDOCK_ADMIN_GROUPS         groups whose members are administrators (required
                               with an issuer)
  DRYDOCK_OPERATOR_GROUPS      groups whose members are operators (optional)
  DRYDOCK_VIEWER_GROUPS        groups whose members are viewers (optional)
  DRYDOCK_OIDC_GROUPS_CLAIM    ID token claim listing groups (default groups)
  DRYDOCK_OIDC_SCOPES          scopes requested besides openid (default profile,email)
  DRYDOCK_LISTEN               listen address (default 127.0.0.1:8443)
  DRYDOCK_SCAN_NETWORKS        networks a scan may reach (default: private ranges)
  DRYDOCK_TRUSTED_PROXIES      reverse proxies whose X-Forwarded-For names the
                               client, as addresses or CIDR blocks (default: none)
  DRYDOCK_VULN_FEEDS           off: read no vulnerability feed (default on)
  DRYDOCK_OSV_URL              mirror of the OSV advisories (default: osv.dev storage)
  DRYDOCK_KEV_URL              mirror of the CISA known exploited catalogue
  DRYDOCK_EPSS_URL             mirror of the EPSS scores
  DRYDOCK_EOL_URL              mirror of the endoflife.date API
  DRYDOCK_CVE_URL              mirror of the CVE Services API of MITRE
  DRYDOCK_SMTP_URL             mail server of the alerts: smtp://host:587 (STARTTLS)
                               or smtps://host:465; wins over the console
  DRYDOCK_SMTP_FROM            sender address of the alerts
  DRYDOCK_SMTP_USERNAME, DRYDOCK_SMTP_PASSWORD
                               credentials of the mail server (optional)
  DRYDOCK_SMTP_NOTIFY          address of the security notices (optional)
  DRYDOCK_REMEDIATION_SECOND_PERSON
                               true: a remediation is applied by someone else
                               than the person who prepared it (default false)

Group lists are separated by commas. A user in none of them is refused.

"drydock auth recover" reads DRYDOCK_DATABASE_URL and DRYDOCK_PUBLIC_URL. It
turns local accounts on, and erases the credentials of the account if it
exists; the link expires after 24 hours.

"drydock rekey" reads DRYDOCK_DATABASE_URL, DRYDOCK_SECRET_KEY and
DRYDOCK_SECRET_KEY_PREVIOUS. It seals again, in one transaction, every
secret a previous key sealed; with -check it only counts them.
`)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "", "address to listen on, overrides DRYDOCK_LISTEN")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}

	if err := writableTempDir(); err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()

	schema, err := db.Migrate(ctx)
	if err != nil {
		return err
	}

	secrets, err := secretbox.New(cfg.SecretKey, cfg.PreviousSecretKeys...)
	if err != nil {
		return err
	}
	var login server.LoginFlow
	if cfg.OIDCEnabled() {
		authenticator, err := auth.NewAuthenticator(ctx, cfg.OIDC)
		if err != nil {
			return err
		}
		login = authenticator
	} else {
		logger.Info("no identity provider: people sign in with local accounts; \"drydock auth recover\" creates the first administrator")
	}
	if !cfg.SecureTransport() {
		logger.Warn("serving over plain HTTP: acceptable on the loopback interface only", "public_url", cfg.PublicURL.String())
	}

	go sweepSessions(ctx, db, logger)
	sources := server.NewSynchroniser(db, secrets, nil)
	go sources.Run(ctx, logger)

	if err := server.IndexFixes(ctx, db, logger); err != nil {
		return err
	}
	runner := server.NewRunner(db, secrets, nil)
	var feeds *server.Feeds
	if cfg.Feeds {
		urls := server.FeedURLs{OSV: server.DefaultOSVURL, KEV: server.DefaultKEVURL, EPSS: server.DefaultEPSSURL, EOL: vulnfeed.DefaultEOLURL, CVE: server.DefaultCVEURL}
		if cfg.OSVURL != "" {
			urls.OSV = cfg.OSVURL
		}
		if cfg.KEVURL != "" {
			urls.KEV = cfg.KEVURL
		}
		if cfg.EPSSURL != "" {
			urls.EPSS = cfg.EPSSURL
		}
		if cfg.EOLURL != "" {
			urls.EOL = cfg.EOLURL
		}
		if cfg.CVEURL != "" {
			urls.CVE = cfg.CVEURL
		}
		feeds = server.NewFeeds(db, urls, nil)
		runner.WatchFeeds(feeds)
		go feeds.Run(ctx, logger)
	}
	var mailer *notify.Mailer
	if cfg.SMTPURL != "" {
		if mailer, err = notify.NewMailer(cfg.SMTPURL, cfg.SMTPFrom, cfg.SMTPUsername, cfg.SMTPPassword); err != nil {
			return err
		}
	}
	alerter := server.NewAlerter(db, mailer, secrets, cfg.PublicURL.String())
	alerter.NotifyAddress = cfg.SMTPNotify
	runner.WatchAlerts(alerter)
	if feeds != nil {
		feeds.WatchAlerts(alerter)
	}
	go alerter.Run(ctx, logger)
	go runner.Run(ctx, logger)

	srv := server.New(server.Options{
		Addr: cfg.Listen, Version: version, DB: db, UI: webui.FS(), Docs: docsite.FS(),
		Login: login, Roles: cfg.Roles, PublicURL: cfg.PublicURL, Secrets: secrets, Sources: sources, Runner: runner, ScanNetworks: cfg.ScanNetworks, TrustedProxies: cfg.TrustedProxies, SecondPerson: cfg.SecondPerson, Feeds: feeds, Alerter: alerter, Logger: logger,
	})
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	logger.Info("drydock started", "version", version, "listen", cfg.Listen, "schema_version", schema)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	logger.Info("drydock stopped")
	return nil
}

// sweepSessions deletes expired sessions periodically.
func sweepSessions(ctx context.Context, db *store.Store, logger *slog.Logger) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		if err := db.DeleteExpiredSessions(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("expired sessions not removed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func login(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	target := fs.String("server", "", "base URL of the Drydock server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return errors.New("login: -server is required")
	}

	token := os.Getenv("DRYDOCK_TOKEN")
	if token == "" {
		fmt.Fprint(os.Stderr, "API token: ")
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && line == "" {
			return fmt.Errorf("read the token: %w", err)
		}
		token = strings.TrimSpace(line)
	}
	if !strings.HasPrefix(token, store.TokenPrefix) {
		return fmt.Errorf("login: this is not a Drydock API token, one starts with %q", store.TokenPrefix)
	}

	cfg := cli.Config{Server: strings.TrimRight(*target, "/"), Token: token}
	session, err := whoAmI(cfg)
	if err != nil {
		return err
	}
	path, err := cli.DefaultPath()
	if err != nil {
		return err
	}
	if err := cli.Save(path, cfg); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Logged in to %s as %s (%s).\n", cfg.Server, session.Email, session.Role)
	return err
}

func logout(stdout io.Writer) error {
	path, err := cli.DefaultPath()
	if err != nil {
		return err
	}
	cfg, err := cli.Load(path)
	if err != nil {
		return err
	}
	cfg.Token = ""
	if err := cli.Save(path, cfg); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "The recorded token was removed. Revoke it in the web interface if it is no longer needed.")
	return err
}

// clientFor builds an API client that presents the recorded token.
func clientFor(cfg cli.Config) (*api.ClientWithResponses, error) {
	if cfg.Server == "" {
		return nil, errors.New("no server recorded: run \"drydock login -server https://...\" first")
	}
	return api.NewClientWithResponses(cfg.Server, api.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
		return nil
	}))
}

func recorded() (cli.Config, error) {
	path, err := cli.DefaultPath()
	if err != nil {
		return cli.Config{}, err
	}
	return cli.Load(path)
}

// apiFailure converts an error response into a user-facing error.
func apiFailure(status string, failures ...*api.Error) error {
	for _, failure := range failures {
		if failure == nil {
			continue
		}
		switch failure.Code {
		case "unauthenticated":
			return errors.New("the server refused the token: run \"drydock login\" again")
		case "forbidden":
			return errors.New("the token's role does not allow this")
		default:
			return fmt.Errorf("the server answered %q", failure.Code)
		}
	}
	return fmt.Errorf("unexpected response: %s", status)
}

func whoAmI(cfg cli.Config) (*api.Session, error) {
	client, err := clientFor(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.GetSessionWithResponse(ctx)
	if err != nil {
		return nil, fmt.Errorf("reach %s: %w", cfg.Server, err)
	}
	if resp.JSON200 == nil {
		return nil, apiFailure(resp.Status(), resp.JSON401, resp.JSON403)
	}
	return resp.JSON200, nil
}

func status(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := recorded()
	if err != nil {
		return err
	}
	session, err := whoAmI(cfg)
	if err != nil {
		return err
	}
	client, err := clientFor(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.GetInfoWithResponse(ctx)
	if err != nil {
		return fmt.Errorf("reach %s: %w", cfg.Server, err)
	}
	if resp.JSON200 == nil {
		return apiFailure(resp.Status(), resp.JSON401, resp.JSON403, resp.JSON503)
	}
	_, err = fmt.Fprintf(stdout, "server          %s\nversion         %s\ninstance        %s\nschema version  %d\nidentity        %s\nrole            %s\n",
		cfg.Server, resp.JSON200.Version, resp.JSON200.InstanceId, resp.JSON200.SchemaVersion, session.Email, session.Role)
	return err
}

func audit(args []string, stdout io.Writer) error {
	if len(args) != 1 || args[0] != "verify" {
		return errors.New("usage: drydock audit verify")
	}
	cfg, err := recorded()
	if err != nil {
		return err
	}
	client, err := clientFor(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := client.VerifyAuditWithResponse(ctx)
	if err != nil {
		return fmt.Errorf("reach %s: %w", cfg.Server, err)
	}
	if resp.JSON200 == nil {
		return apiFailure(resp.Status(), resp.JSON401, resp.JSON403)
	}
	if !resp.JSON200.Intact {
		return fmt.Errorf("the audit log is BROKEN at entry %d (%d entries)", *resp.JSON200.BrokenAt, resp.JSON200.Entries)
	}
	_, err = fmt.Fprintf(stdout, "The audit log is intact: %d entries verified.\n", resp.JSON200.Entries)
	return err
}

func rekey(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("rekey", flag.ContinueOnError)
	check := fs.Bool("check", false, "count the secrets to seal again, change nothing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	databaseURL, key := os.Getenv("DRYDOCK_DATABASE_URL"), os.Getenv("DRYDOCK_SECRET_KEY")
	if databaseURL == "" || key == "" {
		return errors.New("set DRYDOCK_DATABASE_URL and DRYDOCK_SECRET_KEY")
	}
	var previous []string
	for _, v := range strings.Split(os.Getenv("DRYDOCK_SECRET_KEY_PREVIOUS"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			previous = append(previous, v)
		}
	}
	box, err := secretbox.New(key, previous...)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := store.Open(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		return err
	}
	total, changed, err := server.Rekey(ctx, db, box, *check)
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	switch {
	case *check && changed > 0:
		_, err = fmt.Fprintf(stdout, "%d of %d secrets are sealed with a previous key: run \"drydock rekey\".\n", changed, total)
	case *check:
		_, err = fmt.Fprintf(stdout, "All %d secrets are sealed with the current key: DRYDOCK_SECRET_KEY_PREVIOUS can be removed.\n", total)
	default:
		_, err = fmt.Fprintf(stdout, "%d of %d secrets sealed again with the current key.\n", changed, total)
	}
	return err
}

// authCommand runs the authentication commands of the server host.
func authCommand(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "recover" {
		return errors.New(`usage: drydock auth recover -user NAME [-name "FULL NAME"]`)
	}
	fs := flag.NewFlagSet("auth recover", flag.ContinueOnError)
	user := fs.String("user", "", "user name of the local administrator")
	name := fs.String("name", "", "full name of the local administrator")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	username := strings.ToLower(strings.TrimSpace(*user))
	if !server.ValidUsername(username) {
		return errors.New("-user takes 2 to 64 lower-case letters, digits, dots, dashes or underscores")
	}
	databaseURL, publicURL := os.Getenv("DRYDOCK_DATABASE_URL"), strings.TrimSuffix(os.Getenv("DRYDOCK_PUBLIC_URL"), "/")
	if databaseURL == "" || publicURL == "" {
		return errors.New("set DRYDOCK_DATABASE_URL and DRYDOCK_PUBLIC_URL")
	}
	fullName := strings.TrimSpace(*name)
	if fullName == "" {
		fullName = username
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := store.Open(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		return err
	}
	event := store.AuditEvent{Actor: "drydock auth recover", Action: "authentication.recover", Outcome: store.OutcomeSuccess}
	link, err := db.RecoverAdministrator(ctx, username, fullName, event)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Local accounts are on and %s is an administrator.\nWithin 24 hours, open this link to set the password and the second factor:\n\n  %s/enroll#%s\n\nThe link works once. Keep it out of tickets and chats.\n", username, publicURL, link)
	return err
}

// health asks the server listening on DRYDOCK_LISTEN whether it is ready.
func health(args []string) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	listen := os.Getenv("DRYDOCK_LISTEN")
	if listen == "" {
		listen = config.DefaultListen
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("DRYDOCK_LISTEN: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	//nolint:gosec // G704: the address the server itself listens on, set by its operator
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", resp.Status)
	}
	return nil
}

// writableTempDir checks that the vulnerability feeds have somewhere to be
// downloaded, so that a read-only container fails at start and not at night.
func writableTempDir() error {
	file, err := os.CreateTemp("", "drydock-check-*")
	if err != nil {
		return fmt.Errorf("the temporary directory %s is not writable (mount a tmpfs on it): %w", os.TempDir(), err)
	}
	_ = file.Close()
	return os.Remove(file.Name())
}
