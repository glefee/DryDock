package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/notify"
	"drydock/internal/secretbox"
	"drydock/internal/store"
)

// AlertDatabase is what alerting needs from the persistence layer.
type AlertDatabase interface {
	ListRules(ctx context.Context) ([]store.Rule, error)
	NewVulnerabilities(ctx context.Context, ruleID uuid.UUID) ([]store.AlertVulnerability, error)
	NewRegressions(ctx context.Context, ruleID uuid.UUID) ([]store.AlertRegression, error)
	RuleDigest(ctx context.Context, ruleID uuid.UUID) (store.Digest, error)
	DueDigests(ctx context.Context) ([]uuid.UUID, error)
	QueueNotification(ctx context.Context, in store.NotificationInput) error
	ClaimNotification(ctx context.Context) (store.Notification, error)
	FinishNotification(ctx context.Context, id uuid.UUID, code string) error
	RecoverNotifications(ctx context.Context) error
	Channel(ctx context.Context, id uuid.UUID) (store.Channel, error)
	ChannelSecret(ctx context.Context, id uuid.UUID) ([]byte, error)
	Rule(ctx context.Context, id uuid.UUID) (store.Rule, error)
	MarkSeen(ctx context.Context, ruleID uuid.UUID, keys []string) error
	Settings(ctx context.Context) (store.Settings, error)
	MailServer(ctx context.Context) (store.MailServer, error)
}

// Alerter turns what changed into messages and delivers them.
type Alerter struct {
	db AlertDatabase
	// env is the mailer the environment sets; it wins over the console.
	env *notify.Mailer
	// NotifyAddress receives the security notices with the environment's mailer.
	NotifyAddress string
	secrets       *secretbox.Box
	// strict refuses private addresses; open lets an administrator's setting reach them.
	strict, open *http.Client
	publicURL    string
	trigger      chan struct{}
}

// NewAlerter returns an alerter; a nil mailer cannot send mail.
func NewAlerter(db AlertDatabase, mailer *notify.Mailer, secrets *secretbox.Box, publicURL string) *Alerter {
	return &Alerter{db: db, env: mailer, secrets: secrets, strict: notify.WebhookClient(false), open: notify.WebhookClient(true), publicURL: strings.TrimRight(publicURL, "/"), trigger: make(chan struct{}, 1)}
}

// Trigger asks for an evaluation soon.
func (a *Alerter) Trigger() {
	if a == nil {
		return
	}
	select {
	case a.trigger <- struct{}{}:
	default:
	}
}

func channelContext(id uuid.UUID) string { return "alert-channel:" + id.String() }

// Run evaluates the rules and delivers the messages until ctx is done.
func (a *Alerter) Run(ctx context.Context, logger *slog.Logger) {
	if err := a.db.RecoverNotifications(ctx); err != nil {
		logger.Warn("notifications not recovered", "error", err)
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := a.Evaluate(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("alerts not evaluated", "error", err)
		}
		for ctx.Err() == nil {
			sent, err := a.Deliver(ctx)
			if err != nil && ctx.Err() == nil {
				logger.Warn("notification not delivered", "error", err)
			}
			if !sent {
				break
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		case <-a.trigger:
		}
	}
}

// Evaluate queues a message for each rule that has something new to tell.
func (a *Alerter) Evaluate(ctx context.Context) error {
	rules, err := a.db.ListRules(ctx)
	if err != nil {
		return err
	}
	due, err := a.db.DueDigests(ctx)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		channel, err := a.db.Channel(ctx, rule.ChannelID)
		if err != nil {
			return err
		}
		text := messages[channel.Language]
		for _, event := range rule.Events {
			var in *store.NotificationInput
			switch event {
			case store.EventVulnerability:
				list, err := a.db.NewVulnerabilities(ctx, rule.ID)
				if err != nil {
					return err
				}
				if len(list) > 0 {
					in = a.vulnerabilityMessage(rule, text, list)
				}
			case store.EventRegression:
				list, err := a.db.NewRegressions(ctx, rule.ID)
				if err != nil {
					return err
				}
				var regressed []store.AlertRegression
				seen := make([]string, 0, len(list))
				for _, r := range list {
					seen = append(seen, "report:"+r.ReportID.String())
					if r.Regressions > 0 {
						regressed = append(regressed, r)
					}
				}
				switch {
				case len(regressed) > 0:
					in = a.regressionMessage(rule, text, regressed)
					in.Seen = seen
				case len(seen) > 0:
					// Reports without regression are noted, so they are not read again.
					if err := a.db.MarkSeen(ctx, rule.ID, seen); err != nil {
						return err
					}
				}
			case store.EventDigest:
				if !containsID(due, rule.ID) {
					continue
				}
				digest, err := a.db.RuleDigest(ctx, rule.ID)
				if err != nil {
					return err
				}
				in = a.digestMessage(rule, text, digest)
			}
			if in == nil {
				continue
			}
			in.ChannelID, in.RuleID = rule.ChannelID, &rule.ID
			if err := a.db.QueueNotification(ctx, *in); err != nil {
				return err
			}
		}
	}
	return nil
}

func containsID(list []uuid.UUID, id uuid.UUID) bool {
	for _, item := range list {
		if item == id {
			return true
		}
	}
	return false
}

func (a *Alerter) link(path string) string { return a.publicURL + path }

func (a *Alerter) vulnerabilityMessage(rule store.Rule, text texts, list []store.AlertVulnerability) *store.NotificationInput {
	var b strings.Builder
	fmt.Fprintf(&b, text.vulnIntro, rule.Name)
	seen := make([]string, 0, len(list))
	for _, v := range list {
		seen = append(seen, "vuln:"+v.CVE)
		status := text.severity[v.Severity]
		if v.Exploited {
			status += ", " + text.exploited
		}
		if v.EPSS != nil {
			status += fmt.Sprintf(", EPSS %.1f %%", *v.EPSS*100)
		}
		fmt.Fprintf(&b, "\n%s (%s)\n  %s %s\n  %s %s\n  %s\n", v.CVE, status, text.machines, strings.Join(v.Machines, ", "),
			text.packages, strings.Join(v.Packages, ", "), a.link("/vulnerabilities/"+v.CVE))
	}
	b.WriteString(text.footer)
	payload, _ := json.Marshal(map[string]any{"event": store.EventVulnerability, "rule": rule.Name, "vulnerabilities": list})
	return &store.NotificationInput{
		Event: store.EventVulnerability, Subject: fmt.Sprintf(text.vulnSubject, len(list), rule.Name), Body: b.String(), Payload: payload, Seen: seen,
	}
}

func (a *Alerter) regressionMessage(rule store.Rule, text texts, list []store.AlertRegression) *store.NotificationInput {
	var b strings.Builder
	fmt.Fprintf(&b, text.regressionIntro, rule.Name)
	machines := make([]string, 0, len(list))
	for _, r := range list {
		machines = append(machines, r.Machine)
		fmt.Fprintf(&b, "\n%s · %s\n  "+text.regressionLine+"\n  %s\n", r.Machine, r.Profile, r.Regressions, r.Score, a.link("/compliance/reports/"+r.ReportID.String()))
	}
	b.WriteString(text.footer)
	payload, _ := json.Marshal(map[string]any{"event": store.EventRegression, "rule": rule.Name, "reports": list})
	return &store.NotificationInput{Event: store.EventRegression, Subject: fmt.Sprintf(text.regressionSubject, strings.Join(machines, ", ")), Body: b.String(), Payload: payload}
}

func (a *Alerter) digestMessage(rule store.Rule, text texts, d store.Digest) *store.NotificationInput {
	var b strings.Builder
	fmt.Fprintf(&b, text.digestIntro, rule.Name)
	fmt.Fprintf(&b, "\n"+text.digestMachines+"\n", d.Machines, d.RebootRequired)
	for _, severity := range []string{"critical", "high", "medium", "low", "unknown"} {
		if n := d.Vulnerabilities[severity]; n > 0 {
			fmt.Fprintf(&b, "  %s : %d\n", text.severity[severity], n)
		}
	}
	fmt.Fprintf(&b, text.digestExploited+"\n", d.Exploited)
	if d.Score != nil {
		fmt.Fprintf(&b, text.digestScore+"\n", *d.Score)
	}
	fmt.Fprintf(&b, "\n%s\n%s", a.link("/urgent"), text.footer)
	payload, _ := json.Marshal(map[string]any{"event": store.EventDigest, "rule": rule.Name, "digest": d})
	return &store.NotificationInput{Event: store.EventDigest, Subject: fmt.Sprintf(text.digestSubject, rule.Name), Body: b.String(), Payload: payload, Digest: true}
}

// Deliver sends one message due. It reports false when none was.
func (a *Alerter) Deliver(ctx context.Context) (bool, error) {
	n, err := a.db.ClaimNotification(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, a.db.FinishNotification(ctx, n.ID, a.send(ctx, n))
}

// send delivers a message and returns an error code, empty on success.
func (a *Alerter) send(ctx context.Context, n store.Notification) string {
	channel, err := a.db.Channel(ctx, n.ChannelID)
	if err != nil {
		return "channel_unavailable"
	}
	switch channel.Kind {
	case "email":
		mailer, _, err := a.Mailer(ctx)
		if err != nil {
			return "internal"
		}
		if mailer == nil {
			return "mail_not_configured"
		}
		if err := mailer.Send(ctx, channel.Recipients, n.Subject, n.Body); err != nil {
			return "mail_failed"
		}
	case "webhook":
		sealed, err := a.db.ChannelSecret(ctx, channel.ID)
		if err != nil {
			return "channel_unavailable"
		}
		secret, err := a.secrets.Open(sealed, channelContext(channel.ID))
		if err != nil {
			return "internal"
		}
		settings, err := a.db.Settings(ctx)
		if err != nil {
			return "internal"
		}
		client := a.strict
		if settings.WebhookPrivateNetworks {
			client = a.open
		}
		err = notify.Post(ctx, client, settings.WebhookPrivateNetworks, channel.URL, n.Event, secret, n.Payload)
		switch {
		case errors.Is(err, notify.ErrAddress):
			return "webhook_refused"
		case err != nil:
			return "webhook_failed"
		}
	default:
		return "internal"
	}
	return ""
}

// texts are the words of the messages, in a language.
type texts struct {
	vulnSubject, vulnIntro, machines, packages, exploited       string
	regressionSubject, regressionIntro, regressionLine          string
	digestSubject, digestIntro, digestMachines, digestExploited string
	digestScore, footer, testSubject, testBody                  string
	severity                                                    map[string]string
}

var messages = map[string]texts{
	"fr": {
		vulnSubject: "[Drydock] %d nouvelle(s) vulnérabilité(s) — %s", vulnIntro: "Nouvelles vulnérabilités sur les machines de la règle « %s » :\n",
		machines: "Machines :", packages: "Paquets :", exploited: "exploitée",
		regressionSubject: "[Drydock] Régression de conformité : %s", regressionIntro: "Des règles conformes ne le sont plus (règle « %s ») :\n",
		regressionLine: "%d règle(s) en régression, score %.1f %%",
		digestSubject:  "[Drydock] Synthèse hebdomadaire — %s", digestIntro: "Synthèse de la semaine pour la règle « %s ».\n",
		digestMachines: "%d machine(s), dont %d en attente de redémarrage.\nVulnérabilités à traiter :", digestExploited: "Dont exploitées : %d",
		digestScore: "Score de conformité moyen : %.1f %%", footer: "\n-- \nMessage envoyé par Drydock. Les règles d'alerte se règlent dans Activité, puis Alertes.\n",
		testSubject: "[Drydock] Message d'essai", testBody: "Ce canal reçoit les alertes de Drydock.\n",
		severity: map[string]string{"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible", "unknown": "inconnue"},
	},
	"en": {
		vulnSubject: "[Drydock] %d new vulnerability(ies) — %s", vulnIntro: "New vulnerabilities on the machines of the rule \"%s\":\n",
		machines: "Machines:", packages: "Packages:", exploited: "exploited",
		regressionSubject: "[Drydock] Compliance regression: %s", regressionIntro: "Compliant rules no longer are (rule \"%s\"):\n",
		regressionLine: "%d rule(s) regressed, score %.1f%%",
		digestSubject:  "[Drydock] Weekly digest — %s", digestIntro: "Digest of the week for the rule \"%s\".\n",
		digestMachines: "%d machine(s), %d of them waiting for a reboot.\nVulnerabilities to handle:", digestExploited: "Exploited among them: %d",
		digestScore: "Average compliance score: %.1f%%", footer: "\n-- \nSent by Drydock. Alert rules are set in Activity, then Alerts.\n",
		testSubject: "[Drydock] Test message", testBody: "This channel receives the alerts of Drydock.\n",
		severity: map[string]string{"critical": "critical", "high": "high", "medium": "medium", "low": "low", "unknown": "unknown"},
	},
}
