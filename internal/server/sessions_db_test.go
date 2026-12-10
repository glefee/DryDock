package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"drydock/internal/api"
	"drydock/internal/store"
)

func TestSessionPolicyIsBoundedAndAppliesToEverySession(t *testing.T) {
	a := newLocalApp(t)
	ctx := t.Context()

	const password = "correct horse battery staple"
	link, err := a.db.RecoverAdministrator(ctx, "alice", "Alice Martin", store.AuditEvent{Actor: "test", Action: "authentication.recover", Outcome: store.OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}
	secret := a.enroll("x#"+link, password)
	alice := []*http.Cookie{a.signIn("alice", password, secret, time.Now().Add(30*time.Second))}

	var view api.Authentication
	rec := a.send(alice, http.MethodGet, "/api/v1/authentication", nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil || view.Sessions != (api.SessionPolicy{LifetimeHours: 8, IdleMinutes: 30}) {
		t.Fatalf("default = %+v, %v %s", view.Sessions, err, rec.Body)
	}
	for _, bad := range []api.SessionPolicy{{LifetimeHours: 0, IdleMinutes: 30}, {LifetimeHours: 13, IdleMinutes: 30}, {LifetimeHours: 8, IdleMinutes: 4}, {LifetimeHours: 8, IdleMinutes: 121}} {
		if rec := a.send(alice, http.MethodPut, "/api/v1/authentication/sessions", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%+v: %d %s", bad, rec.Code, rec.Body)
		}
	}
	if rec := a.send(alice, http.MethodPut, "/api/v1/authentication/sessions", api.SessionPolicy{LifetimeHours: 4, IdleMinutes: 15}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if p, err := a.db.SessionPolicy(ctx); err != nil || p.Lifetime != 4*time.Hour || p.Idle != 15*time.Minute {
		t.Errorf("policy = %+v, %v", p, err)
	}
	if rec := a.send(alice, http.MethodGet, "/api/v1/authentication", nil); rec.Code != http.StatusOK {
		t.Errorf("the session of the author ended: %d", rec.Code)
	}
}
