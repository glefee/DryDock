package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"drydock/internal/api"
	"drydock/internal/store"
)

const testOrigin = "https://drydock.example.org"

// softKey is a security key in software: a P-256 key and a counter.
type softKey struct {
	t       *testing.T
	private *ecdsa.PrivateKey
	id      []byte
	count   uint32
}

func newSoftKey(t *testing.T) *softKey {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, keyIDLength)
	_, _ = rand.Read(id)
	return &softKey{t: t, private: private, id: id}
}

var b64 = base64.RawURLEncoding

func (k *softKey) clientData(kind string, options map[string]any) []byte {
	challenge, _ := options["challenge"].(string)
	raw, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": testOrigin, "crossOrigin": false})
	return raw
}

func (k *softKey) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte("drydock.example.org"))
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, k.count)
	return append(out, attested...)
}

// keyIDLength is the length of a software key's credential ID.
const keyIDLength = 16

// create answers the creation options with a "none" attestation.
func (k *softKey) create(options map[string]any) map[string]any {
	k.t.Helper()
	x, y := k.private.X.FillBytes(make([]byte, 32)), k.private.Y.FillBytes(make([]byte, 32))
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		k.t.Fatal(err)
	}
	attested := make([]byte, 16)
	attested = binary.BigEndian.AppendUint16(attested, keyIDLength)
	attested = append(attested, k.id...)
	attested = append(attested, cose...)
	object, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(0x41, attested)})
	if err != nil {
		k.t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(k.clientData("webauthn.create", options)),
			"attestationObject": b64.EncodeToString(object),
		},
	}
}

// get signs the request options, with the counter given.
func (k *softKey) get(options map[string]any, count uint32) map[string]any {
	k.t.Helper()
	k.count = count
	data := k.authData(0x01, nil)
	client := k.clientData("webauthn.get", options)
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), hash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, k.private, digest[:])
	if err != nil {
		k.t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(client), "authenticatorData": b64.EncodeToString(data),
			"signature": b64.EncodeToString(signature),
		},
	}
}

func publicKeyOptions(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out struct {
		PublicKey map[string]any `json:"publicKey"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.PublicKey["challenge"] == nil {
		t.Fatalf("options = %s, %v", body, err)
	}
	return out.PublicKey
}

func TestSecurityKeysAreASecondFactorBesideTOTP(t *testing.T) {
	a := newLocalApp(t)
	ctx := t.Context()

	const password = "correct horse battery staple"
	link, err := a.db.RecoverAdministrator(ctx, "alice", "Alice Martin", store.AuditEvent{Actor: "test", Action: "authentication.recover", Outcome: store.OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}
	secret := a.enroll("x#"+link, password)
	alice := []*http.Cookie{a.signIn("alice", password, secret, time.Now().Add(30*time.Second))}

	var factors api.AccountFactors
	rec := a.send(alice, http.MethodGet, "/api/v1/account/factors", nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &factors); err != nil || !factors.Available || !factors.Totp || len(factors.Keys) != 0 {
		t.Fatalf("factors = %+v, %v %s", factors, err, rec.Body)
	}

	key := newSoftKey(t)
	rec = a.send(alice, http.MethodPost, "/api/v1/account/keys/options", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("options: %d %s", rec.Code, rec.Body)
	}
	created := key.create(publicKeyOptions(t, rec.Body.Bytes()))
	if rec := a.send(alice, http.MethodPost, "/api/v1/account/keys", map[string]any{"name": "desk", "credential": created}); rec.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	if rec := a.send(alice, http.MethodPost, "/api/v1/account/keys", map[string]any{"name": "again", "credential": created}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ceremony_expired") {
		t.Errorf("replayed registration: %d %s", rec.Code, rec.Body)
	}

	// Sign in with the password, then the key.
	signInWithKey := func(count uint32) (*http.Cookie, int) {
		rec := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "alice", "password": password})
		if !strings.Contains(rec.Body.String(), `"key":true`) {
			t.Fatalf("password step: %d %s", rec.Code, rec.Body)
		}
		challenge := []*http.Cookie{cookie(rec, "drydock_challenge")}
		rec = a.send(challenge, http.MethodPost, "/auth/second-factor/key/options", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("key options: %d %s", rec.Code, rec.Body)
		}
		answer := key.get(publicKeyOptions(t, rec.Body.Bytes()), count)
		rec = a.send(challenge, http.MethodPost, "/auth/second-factor/key", map[string]any{"credential": answer, "return": "/"})
		return cookie(rec, "drydock_session"), rec.Code
	}
	if session, code := signInWithKey(5); code != http.StatusOK || session == nil {
		t.Fatalf("sign-in with the key: %d", code)
	}
	if _, code := signInWithKey(5); code != http.StatusUnauthorized {
		t.Errorf("a counter that does not move on: %d", code)
	}
	if _, code := signInWithKey(9); code != http.StatusOK {
		t.Errorf("sign-in after a refusal: %d", code)
	}

	// Another key cannot answer for this one.
	rec = a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "alice", "password": password})
	challenge := []*http.Cookie{cookie(rec, "drydock_challenge")}
	rec = a.send(challenge, http.MethodPost, "/auth/second-factor/key/options", nil)
	stranger := newSoftKey(t)
	stranger.id = key.id
	rec = a.send(challenge, http.MethodPost, "/auth/second-factor/key", map[string]any{"credential": stranger.get(publicKeyOptions(t, rec.Body.Bytes()), 50)})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("a forged answer: %d %s", rec.Code, rec.Body)
	}

	rec = a.send(alice, http.MethodGet, "/api/v1/account/factors", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &factors)
	if len(factors.Keys) != 1 || factors.Keys[0].LastUsedAt == nil {
		t.Fatalf("factors = %+v", factors)
	}
	if rec := a.send(alice, http.MethodDelete, "/api/v1/account/keys/"+factors.Keys[0].Id.String(), nil); rec.Code != http.StatusNoContent {
		t.Errorf("remove: %d %s", rec.Code, rec.Body)
	}
	if rec := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "alice", "password": password}); !strings.Contains(rec.Body.String(), `"key":false`) {
		t.Errorf("password step after removal: %s", rec.Body)
	}
}
