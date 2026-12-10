package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Mail server changes.
const (
	ChangeMailServer = "mail.server"
	ChangeMailRemove = "mail.remove"
)

// MailServer is the mail server set from the console. Password is sealed.
type MailServer struct {
	ID        uuid.UUID
	Host      string
	Port      int
	Security  string
	Username  string
	Password  []byte
	Sender    string
	Notify    string
	CA        string
	UpdatedBy string
	UpdatedAt time.Time
}

// MailPayload is what a mail server change sets; the password, when it
// changes, travels sealed beside the change.
type MailPayload struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Security     string `json:"security"`
	Username     string `json:"username"`
	Sender       string `json:"sender"`
	Notify       string `json:"notify"`
	CA           string `json:"ca,omitempty"`
	KeepPassword bool   `json:"keepPassword"`
}

// MailServer returns the mail server set from the console, or ErrNotFound.
func (s *Store) MailServer(ctx context.Context) (MailServer, error) {
	var m MailServer
	err := s.pool.QueryRow(ctx, `
		SELECT id, host, port, security, username, password, sender, notify, ca_pem, updated_by, updated_at FROM mail_server`,
	).Scan(&m.ID, &m.Host, &m.Port, &m.Security, &m.Username, &m.Password, &m.Sender, &m.Notify, &m.CA, &m.UpdatedBy, &m.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return MailServer{}, ErrNotFound
	}
	if err != nil {
		return MailServer{}, fmt.Errorf("read mail server: %w", err)
	}
	return m, nil
}

func applyMail(ctx context.Context, tx pgx.Tx, c *AuthChange) error {
	if c.Action == ChangeMailRemove {
		_, err := tx.Exec(ctx, `DELETE FROM mail_server`)
		return err
	}
	m := c.Payload.Mail
	if m == nil {
		return ErrInvalidReference
	}
	c.TargetLabel = m.Host
	_, err := tx.Exec(ctx, `
		INSERT INTO mail_server (host, port, security, username, password, sender, notify, ca_pem, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (singleton) DO UPDATE SET host = EXCLUDED.host, port = EXCLUDED.port, security = EXCLUDED.security,
			username = EXCLUDED.username, sender = EXCLUDED.sender, notify = EXCLUDED.notify, ca_pem = EXCLUDED.ca_pem,
			password = CASE WHEN $10 THEN mail_server.password ELSE EXCLUDED.password END,
			updated_by = EXCLUDED.updated_by, updated_at = now()`,
		m.Host, m.Port, m.Security, m.Username, c.Sealed, m.Sender, m.Notify, m.CA, c.Proposer, m.KeepPassword)
	return err
}
