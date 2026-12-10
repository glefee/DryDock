package store

import (
	"errors"
	"testing"
	"time"

	"drydock/internal/auth"
)

func policyChange(lifetime, idle time.Duration) AuthChange {
	return AuthChange{Action: ChangeSessionPolicy, Proposer: "alice", Payload: AuthChangePayload{Sessions: &SessionPolicy{Lifetime: lifetime, Idle: idle}}}
}

func TestSessionPolicyBoundsSessionsAndShortensOpenOnes(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	enrolledAdmin(t, s)

	if p, err := s.SessionPolicy(ctx); err != nil || p.Lifetime != 8*time.Hour || p.Idle != 30*time.Minute {
		t.Fatalf("default policy = %+v, %v", p, err)
	}
	for _, bad := range []AuthChange{
		policyChange(13*time.Hour, 30*time.Minute), policyChange(30*time.Minute, 30*time.Minute),
		policyChange(8*time.Hour, 4*time.Minute), policyChange(8*time.Hour, 121*time.Minute),
		{Action: ChangeSessionPolicy, Proposer: "alice"},
	} {
		if _, _, err := s.ApplyAuthChange(ctx, bad, changeEvent); !errors.Is(err, ErrInvalidReference) {
			t.Errorf("%+v accepted: %v", bad.Payload.Sessions, err)
		}
	}
	if _, err := s.pool.Exec(ctx, `UPDATE session_policy SET lifetime = interval '24 hours'`); err == nil {
		t.Error("the database took a lifetime past its bound")
	}

	_, open := signIn(t, s, "bob", auth.RoleViewer)
	if _, _, err := s.ApplyAuthChange(ctx, policyChange(2*time.Hour, 10*time.Minute), changeEvent); err != nil {
		t.Fatal(err)
	}
	var left time.Duration
	if err := s.pool.QueryRow(ctx, `SELECT extract(epoch FROM expires_at - created_at)::bigint * 1000000000 FROM sessions WHERE id_hash = $1`,
		hashSecret(open)).Scan(&left); err != nil || left != 2*time.Hour {
		t.Errorf("open session lifetime = %v, %v", left, err)
	}
	_, fresh := signIn(t, s, "bob", auth.RoleViewer)
	if err := s.pool.QueryRow(ctx, `SELECT extract(epoch FROM expires_at - created_at)::bigint * 1000000000 FROM sessions WHERE id_hash = $1`,
		hashSecret(fresh)).Scan(&left); err != nil || left != 2*time.Hour {
		t.Errorf("new session lifetime = %v, %v", left, err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = now() - interval '11 minutes' WHERE id_hash = $1`, hashSecret(fresh)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionPrincipal(ctx, fresh); !errors.Is(err, ErrNotFound) {
		t.Errorf("idle past the new limit: %v", err)
	}
	if _, err := s.SessionPrincipal(ctx, open); err != nil {
		t.Errorf("open session: %v", err)
	}
}
