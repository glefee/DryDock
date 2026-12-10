package sshprobe_test

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"drydock/internal/sshprobe"
	"drydock/internal/sshtest"
)

func authority(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	private, public, err := sshprobe.GenerateKey("drydock-ca")
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := sshprobe.ParsePrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, public
}

func TestCertificateReachesAMachineThatTrustsTheAuthority(t *testing.T) {
	ca, caPublic := authority(t)
	other, _ := authority(t)
	// The machine has no authorized key for Drydock: only the authority opens it.
	machine := setup(t, "audit", func(m *sshtest.Machine) {
		_, m.AuthorizedKey, _ = sshprobe.GenerateKey("someone-else")
		m.UserCA = caPublic
	})
	now := time.Now()

	direct := machine.target
	if got := sshprobe.Probe(t.Context(), direct); got.Status != sshprobe.StatusAuthFailed {
		t.Fatalf("plain key: status = %s", got.Status)
	}
	certified := direct
	var err error
	if certified.Signer, err = sshprobe.Certify(machine.signer, ca, "drydock", "drydock machine=test", false, now); err != nil {
		t.Fatal(err)
	}
	if got := sshprobe.Probe(t.Context(), certified); got.Status != sshprobe.StatusOK || got.Sudo != sshprobe.SudoAudit {
		t.Errorf("certificate: %+v", got)
	}

	for name, signer := range map[string]func() (ssh.Signer, error){
		"other authority": func() (ssh.Signer, error) { return sshprobe.Certify(machine.signer, other, "drydock", "", false, now) },
		"other principal": func() (ssh.Signer, error) { return sshprobe.Certify(machine.signer, ca, "admin", "", false, now) },
		"expired": func() (ssh.Signer, error) {
			return sshprobe.Certify(machine.signer, ca, "drydock", "", false, now.Add(-time.Hour))
		},
	} {
		target := direct
		if target.Signer, err = signer(); err != nil {
			t.Fatal(err)
		}
		if got := sshprobe.Probe(t.Context(), target); got.Status != sshprobe.StatusAuthFailed {
			t.Errorf("%s: status = %s", name, got.Status)
		}
	}
	if _, err := sshprobe.Certify(machine.signer, ca, "root", "", false, now); err == nil {
		t.Error("a certificate for root was signed")
	}
}

func TestCertificateForwardsOnlyThroughAJumpHost(t *testing.T) {
	ca, caPublic := authority(t)
	machine := setup(t, "audit", func(m *sshtest.Machine) { m.UserCA = caPublic })
	jump := setup(t, "none", func(m *sshtest.Machine) {
		_, m.AuthorizedKey, _ = sshprobe.GenerateKey("someone-else")
		m.UserCA = caPublic
		m.Forward = map[string]string{"srv-behind:22": machine.server.Addr()}
	})
	now := time.Now()
	for _, forwarding := range []bool{false, true} {
		relay := jump.target
		var err error
		if relay.Signer, err = sshprobe.Certify(jump.signer, ca, "drydock", "", forwarding, now); err != nil {
			t.Fatal(err)
		}
		target := machine.target
		target.Address = "srv-behind:22"
		target.Jump = &relay
		want := sshprobe.StatusJumpFailed
		if forwarding {
			want = sshprobe.StatusOK
		}
		if got := sshprobe.Probe(t.Context(), target); got.Status != want {
			t.Errorf("forwarding %v: status = %s, want %s", forwarding, got.Status, want)
		}
	}
}
