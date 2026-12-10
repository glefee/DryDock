// Package machinescripts tests the scripts installed on the machines, in
// deploy/machine, by running them with their fixed paths moved to a test
// directory.
package machinescripts

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const scripts = "../../deploy/machine/"

// snapshot prepares the snapshot script with a fake virsh that logs its
// arguments, and returns a runner and the path of the log.
func snapshot(t *testing.T, listed ...string) (func(args ...string) (int, string), string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "virsh.log")
	fake := "#!/bin/sh\necho \"$*\" >> " + log + "\n"
	for _, name := range []string{"virsh", "logger"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(fake), 0o700); err != nil { //nolint:gosec // a fake command must be executable
			t.Fatal(err)
		}
	}
	allowed := filepath.Join(dir, "snapshot-domains")
	if listed != nil {
		if err := os.WriteFile(allowed, []byte(strings.Join(listed, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source, err := os.ReadFile(scripts + "snapshot")
	if err != nil {
		t.Fatal(err)
	}
	script := string(source)
	for old, replacement := range map[string]string{
		"PATH=/usr/sbin:/usr/bin\n":               "PATH=" + bin + ":/usr/bin:/bin\n",
		"ALLOWED=/etc/drydock/snapshot-domains\n": "ALLOWED=" + allowed + "\n",
	} {
		if !strings.Contains(script, old) {
			t.Fatalf("the script no longer sets %q", old)
		}
		script = strings.Replace(script, old, replacement, 1)
	}
	path := filepath.Join(dir, "snapshot")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // the script under test must be executable
		t.Fatal(err)
	}
	return func(args ...string) (int, string) {
		out, err := exec.CommandContext(t.Context(), "/bin/sh", append([]string{path}, args...)...).CombinedOutput() //nolint:gosec // the script under test, on test arguments
		var exit *exec.ExitError
		switch {
		case errors.As(err, &exit):
			return exit.ExitCode(), string(out)
		case err != nil:
			t.Fatal(err)
		}
		return 0, string(out)
	}, log
}

func virshCalls(t *testing.T, log string) string {
	t.Helper()
	out, err := os.ReadFile(log) //nolint:gosec // a file of the test directory
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestSnapshotRefusesEverythingWithoutItsList(t *testing.T) {
	run, log := snapshot(t)
	if code, out := run("create", "web-01", "drydock-1"); code != 77 {
		t.Errorf("without a list: exit %d, %s", code, out)
	}
	if calls := virshCalls(t, log); calls != "" {
		t.Errorf("virsh was called: %s", calls)
	}
}

func TestSnapshotActsOnListedDomainsOnly(t *testing.T) {
	run, log := snapshot(t, "web-01", "db-01")
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"create", "web-02", "drydock-1"}, 77},
		{[]string{"create", "web", "drydock-1"}, 77},
		{[]string{"create", "--all", "drydock-1"}, 64},
		{[]string{"create", "web-01;reboot", "drydock-1"}, 64},
		{[]string{"create", "web-01", "before"}, 64},
		{[]string{"create", "web-01", "drydock-a;b"}, 64},
		{[]string{"create", "web-01", "drydock-1", "extra"}, 64},
		{[]string{"revert", "web-01", "drydock-1"}, 64},
		{[]string{"delete", "web-01", "drydock-1"}, 64},
	} {
		if code, out := run(c.args...); code != c.code {
			t.Errorf("%v: exit %d, want %d: %s", c.args, code, c.code, out)
		}
	}
	if calls := virshCalls(t, log); strings.Contains(calls, "snapshot") {
		t.Fatalf("a refused request reached virsh: %s", calls)
	}

	if code, out := run("check", "web-01"); code != 0 || !strings.Contains(out, "drydock-snapshot ok") {
		t.Errorf("check: exit %d, %s", code, out)
	}
	if code, out := run("create", "db-01", "drydock-20261208-1"); code != 0 || !strings.Contains(out, "created drydock-20261208-1") {
		t.Errorf("create: exit %d, %s", code, out)
	}
	calls := virshCalls(t, log)
	for _, line := range strings.Split(strings.TrimSpace(calls), "\n") {
		if !regexp.MustCompile(`^(-c qemu:///system (domstate -- (web|db)-01|snapshot-create-as --domain db-01 --name drydock-20261208-1 .*--atomic)|-t drydock-snapshot .*)$`).MatchString(line) {
			t.Errorf("unexpected call: %s", line)
		}
	}
}

// TestAuditReadsOnlyFilesInsideTheImage runs the inside function of the
// audit script against a mounted image whose files link out of it.
func TestAuditReadsOnlyFilesInsideTheImage(t *testing.T) {
	source, err := os.ReadFile(scripts + "audit")
	if err != nil {
		t.Fatal(err)
	}
	inside := regexp.MustCompile(`(?s)\n\s*(inside\(\) \{.*?\n\s*\})\n`).FindSubmatch(source)
	if inside == nil {
		t.Fatal("the audit script has no inside function")
	}
	mnt := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	for _, f := range []struct{ name, content string }{{outside, "host"}, {filepath.Join(mnt, "etc", "os-release"), "ID=alpine"}} {
		if err := os.MkdirAll(filepath.Dir(f.name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.name, []byte(f.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{
		"lib/apk/db/installed": outside,
		"usr/lib/os-release":   "../../etc/os-release",
		"var/lib/dpkg/status":  "../../../../../../../../" + outside,
		"etc/alpine-release":   "/etc/passwd",
	}
	for name, target := range links {
		path := filepath.Join(mnt, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	escape, err := filepath.Rel(mnt, outside)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string) bool {
		script := "mnt='" + mnt + "'\n" + string(inside[1]) + "\ninside \"$1\"\n"
		err := exec.CommandContext(t.Context(), "/bin/sh", "-c", script, "sh", name).Run() //nolint:gosec // the function under test, on test paths
		return err == nil
	}
	for name, want := range map[string]bool{
		"etc/os-release":       true,
		"usr/lib/os-release":   true,
		"lib/apk/db/installed": false,
		"var/lib/dpkg/status":  false,
		"etc/alpine-release":   false,
		"etc":                  false,
		"missing":              false,
		escape:                 false,
	} {
		if got := check(name); got != want {
			t.Errorf("inside %s = %v, want %v", name, got, want)
		}
	}
}
