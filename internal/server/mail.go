package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/notify"
	"drydock/internal/secretbox"
	"drydock/internal/store"
)

// mailTestValidity is how long a successful test lets the same settings be saved.
const mailTestValidity = 30 * time.Minute

// settingContext seals the secrets of settings: mail and directory passwords.
func settingContext() string { return "setting-secret" }

// mailerFor returns a mailer for settings set from the console.
func mailerFor(m store.MailPayload, password string) (*notify.Mailer, error) {
	mailer, err := notify.NewMailerFor(m.Host, m.Port, m.Security == "tls", m.Sender, m.Username, password)
	if err != nil {
		return nil, err
	}
	if m.CA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(m.CA)) {
			return nil, notify.ErrConfig
		}
		mailer.Roots = pool
	}
	return mailer, nil
}

func mailPayload(m store.MailServer) store.MailPayload {
	return store.MailPayload{Host: m.Host, Port: m.Port, Security: m.Security, Username: m.Username, Sender: m.Sender, Notify: m.Notify, CA: m.CA}
}

type mailStore interface {
	MailServer(ctx context.Context) (store.MailServer, error)
}

// consoleMailer returns the mailer set from the console, or nil.
func consoleMailer(ctx context.Context, db mailStore, box *secretbox.Box) (*notify.Mailer, string, error) {
	m, err := db.MailServer(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var password []byte
	if len(m.Password) > 0 {
		if box == nil {
			return nil, "", errors.New("no key to open the mail password")
		}
		if password, err = box.Open(m.Password, settingContext()); err != nil {
			return nil, "", err
		}
	}
	mailer, err := mailerFor(mailPayload(m), string(password))
	if err != nil {
		return nil, "", err
	}
	return mailer, m.Notify, nil
}

// Mailer returns the mailer in force and the address of the security
// notices: the environment's, else the console's, else nil.
func (a *Alerter) Mailer(ctx context.Context) (*notify.Mailer, string, error) {
	if a.env != nil {
		return a.env, a.NotifyAddress, nil
	}
	return consoleMailer(ctx, a.db, a.secrets)
}

// mailProofs remembers the settings that passed a test, per administrator.
type mailProofs struct {
	mu     sync.Mutex
	seen   map[[32]byte]time.Time
	once   sync.Once
	secret [32]byte
}

// key is keyed by a secret of the process, so a proof reveals nothing of the password.
func (p *mailProofs) key(user uuid.UUID, m any, password string, stored []byte) [32]byte {
	p.once.Do(func() { _, _ = rand.Read(p.secret[:]) })
	settings, _ := json.Marshal(m)
	h := hmac.New(sha256.New, p.secret[:])
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%d\x00%s\x00", user, settings, len(password), password)
	h.Write(stored)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (p *mailProofs) record(k [32]byte, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = map[[32]byte]time.Time{}
	}
	for old, at := range p.seen {
		if now.Sub(at) > mailTestValidity {
			delete(p.seen, old)
		}
	}
	p.seen[k] = now
}

// take reports whether k passed a test recently, and forgets it.
func (p *mailProofs) take(k [32]byte, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	at, ok := p.seen[k]
	delete(p.seen, k)
	return ok && now.Sub(at) <= mailTestValidity
}

// validCA reports whether s holds only certificates, at least one.
func validCA(s string) bool {
	rest, n := []byte(s), 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		n++
	}
	return n > 0 && strings.TrimSpace(string(rest)) == ""
}

// mailRequest checks the settings of a request; password is nil when the
// stored one is kept.
func mailRequest(r api.MailRequest) (store.MailPayload, *string, error) {
	m := store.MailPayload{
		Host: strings.TrimSpace(r.Host), Port: r.Port, Security: string(r.Security),
		Username: strings.TrimSpace(r.Username), Sender: strings.TrimSpace(r.Sender),
	}
	if r.Notify != nil {
		m.Notify = strings.TrimSpace(*r.Notify)
	}
	if r.Ca != nil {
		m.CA = strings.TrimSpace(*r.Ca)
	}
	invalid := func(field string) error {
		return fail(http.StatusBadRequest, "invalid_mail_"+field, "the "+field+" of the mail server is not valid")
	}
	switch {
	case m.Security != "starttls" && m.Security != "tls":
		return m, nil, invalid("security")
	case m.Notify != "" && func() bool { _, err := notify.Address(m.Notify); return err != nil }():
		return m, nil, invalid("notify")
	case m.CA != "" && !validCA(m.CA):
		return m, nil, invalid("ca")
	}
	if m.CA != "" {
		m.CA += "\n"
	}
	if _, err := mailerFor(m, ""); err != nil {
		if _, err := notify.NewMailerFor(m.Host, m.Port, false, "drydock@localhost", "", ""); err != nil {
			return m, nil, invalid("host")
		}
		return m, nil, invalid("sender")
	}
	if r.Password != nil && strings.ContainsAny(*r.Password, "\r\n\x00") {
		return m, nil, invalid("password")
	}
	return m, r.Password, nil
}

func (h *handlers) mailFromEnvironment() bool { return h.alerter != nil && h.alerter.env != nil }

func (h *handlers) mailConfigured(ctx context.Context) bool {
	if h.mailFromEnvironment() {
		return true
	}
	_, err := h.db.MailServer(ctx)
	return err == nil
}

var errMailFromEnvironment = fail(http.StatusConflict, "mail_from_environment", "the environment sets the mail server; change DRYDOCK_SMTP_URL instead")

func (h *handlers) GetMail(ctx context.Context, _ api.GetMailRequestObject) (api.GetMailResponseObject, error) {
	changes, err := h.db.ListAuthChanges(ctx, authChangesShown)
	if err != nil {
		return nil, err
	}
	p := caller(ctx)
	out := api.GetMail200JSONResponse{Source: api.MailSettingsSourceNone, Changes: []api.AuthChange{}}
	for _, c := range changes {
		if c.Outcome == store.ChangePending && (c.Action == store.ChangeMailServer || c.Action == store.ChangeMailRemove) {
			out.Changes = append(out.Changes, authChangeView(c, p.UserID))
		}
	}
	if h.mailFromEnvironment() {
		host, port, implicit, from := h.alerter.env.Describe()
		security := api.MailSettingsSecurityStarttls
		if implicit {
			security = api.MailSettingsSecurityTls
		}
		out.Source, out.Host, out.Port, out.Security, out.Sender = api.MailSettingsSourceEnvironment, &host, &port, &security, &from
		if h.alerter.NotifyAddress != "" {
			out.Notify = &h.alerter.NotifyAddress
		}
		return out, nil
	}
	m, err := h.db.MailServer(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	security, set := api.MailSettingsSecurity(m.Security), len(m.Password) > 0
	out.Source = api.MailSettingsSourceConsole
	out.Host, out.Port, out.Security, out.Username, out.PasswordSet = &m.Host, &m.Port, &security, &m.Username, &set
	out.Sender, out.Notify, out.Ca, out.UpdatedBy, out.UpdatedAt = &m.Sender, &m.Notify, &m.CA, &m.UpdatedBy, &m.UpdatedAt
	return out, nil
}

// storedPassword returns the stored password, sealed and opened.
func (h *handlers) storedPassword(ctx context.Context) ([]byte, string, error) {
	m, err := h.db.MailServer(ctx)
	if errors.Is(err, store.ErrNotFound) || (err == nil && len(m.Password) == 0) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if h.secrets == nil {
		return nil, "", errors.New("no key to open the mail password")
	}
	password, err := h.secrets.Open(m.Password, settingContext())
	if err != nil {
		return nil, "", err
	}
	return m.Password, string(password), nil
}

var mailStages = []string{notify.StageReach, notify.StageTLS, notify.StageAuth, notify.StageSender, notify.StageRecipient, notify.StageData}

func (h *handlers) TestMail(ctx context.Context, request api.TestMailRequestObject) (api.TestMailResponseObject, error) {
	if h.mailFromEnvironment() {
		return nil, errMailFromEnvironment
	}
	m, password, err := mailRequest(request.Body.Settings)
	if err != nil {
		return nil, err
	}
	recipient, err := notify.Address(strings.TrimSpace(request.Body.Recipient))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "invalid_mail_recipient", "the recipient of the test is not a mail address")
	}
	stored, plain, err := h.storedPassword(ctx)
	if err != nil {
		return nil, err
	}
	if password != nil {
		stored, plain = nil, *password
	}
	mailer, err := mailerFor(m, plain)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "invalid_mail_settings", "the mail server settings are not valid")
	}
	send, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	subject := "Drydock — message de test / test message"
	body := "Ce message confirme que Drydock peut envoyer du courrier par " + m.Host + ".\n\n" +
		"This message confirms that Drydock can send mail through " + m.Host + ".\n"
	err = mailer.Send(send, []string{recipient}, subject, body)

	p := caller(ctx)
	event := h.event(ctx, "mail.test", m.Host)
	out := api.TestMail200JSONResponse{Stages: []api.MailTestResultStages{}}
	var failed *notify.SendError
	switch {
	case err == nil:
		out.Ok = true
		h.mailTests.record(h.mailTests.key(p.UserID, m, plain, stored), time.Now())
	case errors.As(err, &failed):
		stage := api.MailTestResultFailed(failed.Stage)
		out.Failed = &stage
		event.Outcome, event.Detail = store.OutcomeFailure, map[string]string{"stage": failed.Stage}
	default:
		return nil, err
	}
	for _, s := range mailStages {
		if out.Failed != nil && s == string(*out.Failed) {
			break
		}
		if s == notify.StageAuth && m.Username == "" {
			continue
		}
		out.Stages = append(out.Stages, api.MailTestResultStages(s))
	}
	h.audit(ctx, event)
	return out, nil
}

func (h *handlers) SetMail(ctx context.Context, request api.SetMailRequestObject) (api.SetMailResponseObject, error) {
	if h.mailFromEnvironment() {
		return nil, errMailFromEnvironment
	}
	m, password, err := mailRequest(*request.Body)
	if err != nil {
		return nil, err
	}
	stored, plain, err := h.storedPassword(ctx)
	if err != nil {
		return nil, err
	}
	c := store.AuthChange{Action: store.ChangeMailServer, TargetLabel: m.Host}
	if password != nil {
		stored, plain = nil, *password
	}
	if !h.mailTests.take(h.mailTests.key(caller(ctx).UserID, m, plain, stored), time.Now()) {
		return nil, fail(http.StatusConflict, "mail_test_required", "send a test with these settings first")
	}
	if password != nil {
		if plain != "" {
			if h.secrets == nil {
				return nil, fail(http.StatusConflict, "no_secret_key", "Drydock has no key to seal the password")
			}
			c.Sealed = h.secrets.Seal([]byte(plain), settingContext())
		}
	} else {
		m.KeepPassword = true
	}
	c.Payload.Mail = &m
	out, pending, err := h.changeAuthentication(ctx, c)
	if err != nil {
		return nil, err
	}
	if pending {
		return api.SetMail202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.SetMail200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) DeleteMail(ctx context.Context, _ api.DeleteMailRequestObject) (api.DeleteMailResponseObject, error) {
	if h.mailFromEnvironment() {
		return nil, errMailFromEnvironment
	}
	m, err := h.db.MailServer(ctx)
	if err != nil {
		return nil, storeFailure(err)
	}
	out, pending, err := h.changeAuthentication(ctx, store.AuthChange{Action: store.ChangeMailRemove, TargetLabel: m.Host})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.DeleteMail202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.DeleteMail200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

// noticeAddresses returns the addresses the security notices go to.
func (h *handlers) noticeAddresses(ctx context.Context) []string {
	if h.alerter == nil {
		return nil
	}
	_, address, err := h.alerter.Mailer(ctx)
	if err != nil || address == "" {
		return nil
	}
	return []string{address}
}

var noticeStates = map[string][2]string{
	store.ChangePending:  {"proposée", "proposed"},
	store.ChangeApproved: {"appliquée", "applied"},
	store.ChangeRejected: {"refusée", "rejected"},
}

// securityNotice tells the security address, as it was before and after
// the change, that an authentication change was proposed or decided.
func (h *handlers) securityNotice(ctx context.Context, before []string, c store.AuthChange) {
	if h.alerter == nil {
		return
	}
	to := before
	for _, a := range h.noticeAddresses(ctx) {
		if len(to) == 0 || to[0] != a {
			to = append(to, a)
		}
	}
	state, ok := noticeStates[c.Outcome]
	if len(to) == 0 || !ok {
		return
	}
	mailer, _, err := h.alerter.Mailer(ctx)
	if err != nil || mailer == nil {
		return
	}
	who := c.Proposer
	if c.Decider != "" && c.Decider != c.Proposer {
		who += " / " + c.Decider
	}
	what := c.Action
	if c.TargetLabel != "" {
		what += " (" + c.TargetLabel + ")"
	}
	subject := fmt.Sprintf("Drydock — modification de l'authentification %s / authentication change %s", state[0], state[1])
	body := fmt.Sprintf("Modification %s : %s\nPar : %s\n\nChange %s: %s\nBy: %s\n\n%s/settings/authentication\n",
		state[0], what, who, state[1], what, who, h.publicURL)
	logger := h.logger
	go func() {
		send, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if err := mailer.Send(send, to, subject, body); err != nil {
			logger.Warn("security notice not sent", "change", c.ID, "error", err)
			return
		}
		logger.Info("security notice sent", "change", c.ID, slog.Int("recipients", len(to)))
	}()
}
