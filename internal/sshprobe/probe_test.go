package sshprobe_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"drydock/internal/scap"
	"drydock/internal/sshprobe"
	"drydock/internal/sshtest"
)

type fixture struct {
	server *sshtest.Server
	signer ssh.Signer
	target sshprobe.Target
}

func setup(t *testing.T, sudo string, customise func(*sshtest.Machine)) fixture {
	t.Helper()
	private, public, err := sshprobe.GenerateKey("drydock-test")
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := sshprobe.ParsePrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	machine := sshtest.Rocky("drydock", public, sudo)
	if customise != nil {
		customise(&machine)
	}
	server, err := sshtest.Start("127.0.0.1:0", machine)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	hostKey, err := sshprobe.ParseAuthorizedKey(server.HostKey())
	if err != nil {
		t.Fatal(err)
	}
	return fixture{server: server, signer: signer, target: sshprobe.Target{Address: server.Addr(), User: "drydock", Signer: signer, HostKey: hostKey}}
}

func TestProbeCollectsFactsAndSudoProfile(t *testing.T) {
	for _, sudo := range []string{"none", "audit", "remediation"} {
		f := setup(t, sudo, nil)
		got := sshprobe.Probe(t.Context(), f.target)
		if got.Status != sshprobe.StatusOK {
			t.Fatalf("%s: status = %s", sudo, got.Status)
		}
		if string(got.Sudo) != sudo {
			t.Errorf("sudo = %s, want %s", got.Sudo, sudo)
		}
		want := sshprobe.Facts{OSID: "rocky", OSName: "Rocky Linux", OSVersion: "9.8", Kernel: "5.14.0-611.el9_8.x86_64", Arch: "x86_64"}
		if got.Facts != want {
			t.Errorf("facts = %+v, want %+v", got.Facts, want)
		}
	}
}

func TestProbeStopsAtAnUnverifiedHostKey(t *testing.T) {
	f := setup(t, "audit", nil)
	f.target.HostKey = nil
	got := sshprobe.Probe(t.Context(), f.target)
	if got.Status != sshprobe.StatusHostKeyUnverified {
		t.Fatalf("status = %s, want host_key_unverified", got.Status)
	}
	if strings.TrimSpace(got.PresentedHostKey) != strings.TrimSpace(f.server.HostKey()) {
		t.Errorf("presented key = %q, want the server's", got.PresentedHostKey)
	}
	if got.Facts != (sshprobe.Facts{}) || got.Sudo != sshprobe.SudoNone {
		t.Errorf("data was collected from an unverified machine: %+v", got)
	}
}

func TestProbeRefusesAChangedHostKey(t *testing.T) {
	f := setup(t, "audit", nil)
	other := setup(t, "audit", nil)
	f.target.HostKey = other.target.HostKey
	got := sshprobe.Probe(t.Context(), f.target)
	if got.Status != sshprobe.StatusHostKeyMismatch {
		t.Fatalf("status = %s, want host_key_mismatch", got.Status)
	}
	if got.Facts != (sshprobe.Facts{}) {
		t.Errorf("data was collected despite the mismatch: %+v", got.Facts)
	}
}

func TestProbeReportsAuthenticationFailure(t *testing.T) {
	f := setup(t, "audit", nil)
	stranger := setup(t, "audit", nil)
	f.target.Signer = stranger.signer
	if got := sshprobe.Probe(t.Context(), f.target); got.Status != sshprobe.StatusAuthFailed {
		t.Errorf("wrong key: status = %s, want auth_failed", got.Status)
	}
	f = setup(t, "audit", nil)
	f.target.User = "root"
	if got := sshprobe.Probe(t.Context(), f.target); got.Status != sshprobe.StatusAuthFailed {
		t.Errorf("wrong user: status = %s, want auth_failed", got.Status)
	}
}

func TestProbeReportsAnUnreachableMachine(t *testing.T) {
	f := setup(t, "audit", nil)
	addr := f.server.Addr()
	f.server.Close()
	f.target.Address = addr
	if got := sshprobe.Probe(t.Context(), f.target); got.Status != sshprobe.StatusUnreachable {
		t.Errorf("status = %s, want unreachable", got.Status)
	}
}

func TestProbeHonoursCancellation(t *testing.T) {
	f := setup(t, "audit", nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan sshprobe.Result, 1)
	go func() { done <- sshprobe.Probe(ctx, f.target) }()
	select {
	case got := <-done:
		if got.Status == sshprobe.StatusOK {
			t.Error("a cancelled probe succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled probe did not return")
	}
}

func TestProbeSanitisesWhatTheMachineSays(t *testing.T) {
	f := setup(t, "audit", func(m *sshtest.Machine) {
		m.OSRelease = "NAME=\"Evil\x1b[31m\x00 Linux\"\nID=\"rocky; reboot\"\nVERSION_ID=" + strings.Repeat("9", 5000) + "\n"
		m.Kernel = "5.14\nrm -rf /"
		m.Arch = strings.Repeat("A", 200000)
	})
	got := sshprobe.Probe(t.Context(), f.target)
	if got.Status != sshprobe.StatusOK {
		t.Fatalf("status = %s", got.Status)
	}
	if got.Facts.OSName != "Evil[31m Linux" {
		t.Errorf("OSName = %q, want control characters removed", got.Facts.OSName)
	}
	if got.Facts.OSID != "" {
		t.Errorf("OSID = %q, want a hostile identifier dropped", got.Facts.OSID)
	}
	if got.Facts.Kernel != "5.14" {
		t.Errorf("Kernel = %q, want the first line only", got.Facts.Kernel)
	}
	for name, value := range map[string]string{"version": got.Facts.OSVersion, "arch": got.Facts.Arch} {
		if len(value) > 120 {
			t.Errorf("%s has %d characters, want it truncated", name, len(value))
		}
	}
}

func TestKeys(t *testing.T) {
	private, public, err := sshprobe.GenerateKey("drydock@example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(public, "ssh-ed25519 ") || !strings.HasSuffix(public, " drydock@example") {
		t.Errorf("public key = %q", public)
	}
	signer, again, err := sshprobe.ParsePrivateKey(private, "drydock@example")
	if err != nil || again != public {
		t.Fatalf("ParsePrivateKey = %q, %v", again, err)
	}
	if fp := sshprobe.Fingerprint(signer.PublicKey()); !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("fingerprint = %q", fp)
	}
	for _, bad := range []string{"", "not a key", "-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n-----END OPENSSH PRIVATE KEY-----\n"} {
		if _, _, err := sshprobe.ParsePrivateKey([]byte(bad), ""); err == nil {
			t.Errorf("ParsePrivateKey(%q) succeeded", bad)
		}
	}
	if _, err := sshprobe.ParseAuthorizedKey("ssh-ed25519 not-base64"); err == nil {
		t.Error("an invalid public key was accepted")
	}
}

func TestExecEvaluatesThroughTheAuditWrapper(t *testing.T) {
	f := setup(t, "audit", nil)
	content, err := os.ReadFile("../scap/testdata/benchmark.xml")
	if err != nil {
		t.Fatal(err)
	}
	var zipped bytes.Buffer
	zip := gzip.NewWriter(&zipped)
	_, _ = zip.Write(content)
	_ = zip.Close()

	unverified := f.target
	unverified.HostKey = nil
	if _, err := sshprobe.Exec(t.Context(), unverified, sshprobe.CmdAuditVersion, nil, 1024); err == nil {
		t.Fatal("a command ran without a trusted host key")
	}
	out, err := sshprobe.Exec(t.Context(), f.target, sshprobe.CmdAuditVersion, nil, 1024)
	if err != nil || !strings.HasPrefix(string(out), "drydock-audit 1\n") {
		t.Fatalf("version = %q, %v", out, err)
	}

	out, err = sshprobe.Exec(t.Context(), f.target, sshprobe.CmdAuditEvaluate+"xccdf_org.example_profile_high", &zipped, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	unzipped, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	results, err := scap.ParseResults(unzipped)
	if err != nil || len(results.Rules) != 3 || results.Rules[0].Result != "fail" || results.Profile != "xccdf_org.example_profile_high" {
		t.Fatalf("results = %+v, %v", results, err)
	}

	if _, err := sshprobe.Exec(t.Context(), f.target, sshprobe.CmdAuditVersion, nil, 4); !errors.Is(err, sshprobe.ErrOutputTooLarge) {
		t.Errorf("error = %v, want sshprobe.ErrOutputTooLarge", err)
	}
	var failure *sshprobe.ExecError
	if _, err := sshprobe.Exec(t.Context(), f.target, "sudo -n /usr/libexec/drydock/remediate", nil, 1024); !errors.As(err, &failure) || failure.Status != sshprobe.StatusOK || failure.ExitCode != 1 {
		t.Errorf("error = %#v, want an exit status 1", err)
	}
}

func TestProbeGoesThroughAJumpHost(t *testing.T) {
	machine := setup(t, "audit", nil)
	jump := setup(t, "none", func(m *sshtest.Machine) {
		m.Forward = map[string]string{"srv-behind:22": "placeholder"}
	})
	// The jump host relays a name only it knows: the machine is not reachable otherwise.
	relayed := setup(t, "none", func(m *sshtest.Machine) {
		m.Forward = map[string]string{"srv-behind:22": machine.server.Addr()}
	})
	behind := machine.target
	behind.Address = "srv-behind:22"

	through := behind
	through.Jump = &relayed.target
	if got := sshprobe.Probe(t.Context(), through); got.Status != sshprobe.StatusOK || got.Sudo != sshprobe.SudoAudit || got.Facts.OSID != "rocky" {
		t.Errorf("through the jump host: %+v", got)
	}

	for name, change := range map[string]func(*sshprobe.Target){
		"no jump host":           func(t *sshprobe.Target) { t.Jump = nil },
		"refused destination":    func(t *sshprobe.Target) { t.Jump = &jump.target },
		"unverified jump host":   func(t *sshprobe.Target) { j := relayed.target; j.HostKey = nil; t.Jump = &j },
		"chained jump hosts":     func(t *sshprobe.Target) { j := relayed.target; j.Jump = &jump.target; t.Jump = &j },
		"jump host of other key": func(t *sshprobe.Target) { j := relayed.target; j.HostKey = machine.target.HostKey; t.Jump = &j },
	} {
		target := behind
		change(&target)
		want := sshprobe.StatusJumpFailed
		if name == "no jump host" {
			want = sshprobe.StatusUnreachable
		}
		if got := sshprobe.Probe(t.Context(), target); got.Status != want || got.Sudo != sshprobe.SudoNone {
			t.Errorf("%s: status = %s, want %s", name, got.Status, want)
		}
	}

	// Commands run on the machine, never on the jump host.
	out, err := sshprobe.Exec(t.Context(), through, sshprobe.CmdAuditVersion, nil, 1024)
	if err != nil || !strings.HasPrefix(string(out), "drydock-audit 1") {
		t.Errorf("exec through the jump host: %q, %v", out, err)
	}
}
