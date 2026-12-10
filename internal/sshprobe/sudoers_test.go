package sshprobe_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drydock/internal/sshprobe"
)

// commandSpecs returns the command specifications of a sudoers file, without
// their run-as list and tags.
func commandSpecs(t *testing.T, name string) []string {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(filepath.Join("..", "..", "deploy", "machine")), name)
	if err != nil {
		t.Fatal(err)
	}
	var specs []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Defaults") {
			continue
		}
		_, rhs, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("%s: unexpected line %q", name, line)
		}
		for spec := range strings.SplitSeq(rhs, ",") {
			spec = strings.TrimSpace(spec)
			if strings.HasPrefix(spec, "(") {
				_, spec, _ = strings.Cut(spec, ")")
			}
			fields := strings.Fields(spec)
			for len(fields) > 0 && strings.HasSuffix(fields[0], ":") {
				fields = fields[1:]
			}
			specs = append(specs, strings.Join(fields, " "))
		}
	}
	return specs
}

// TestSudoersFollowANSSI checks what ANSSI BP-028 asks of a sudo rule
// (R42, R43): explicit arguments for every command, no negation.
func TestSudoersFollowANSSI(t *testing.T) {
	for _, name := range []string{"sudoers", "sudoers-wildcard"} {
		for _, spec := range commandSpecs(t, name) {
			if strings.Contains(spec, "!") {
				t.Errorf("%s: negation in %q", name, spec)
			}
			if strings.HasPrefix(spec, "/") && len(strings.Fields(spec)) < 2 {
				t.Errorf("%s: no explicit arguments in %q", name, spec)
			}
		}
	}
}

// TestSudoersAllowEveryCommand checks that each command Drydock runs through
// sudo has a rule with the same operation.
func TestSudoersAllowEveryCommand(t *testing.T) {
	commands := []string{
		sshprobe.CmdAuditVersion, sshprobe.CmdAuditEvaluate, sshprobe.CmdAuditSoftware,
		sshprobe.CmdRemediate + "version", sshprobe.CmdRemediate + "check", sshprobe.CmdRemediate + "apply",
		sshprobe.CmdSnapshotCheck, sshprobe.CmdSnapshotCreate,
	}
	for _, name := range []string{"sudoers", "sudoers-wildcard"} {
		specs := commandSpecs(t, name)
		for _, command := range commands {
			fields := strings.Fields(strings.TrimPrefix(command, "sudo -n "))
			path, operation := fields[0], fields[1]
			found := false
			for _, spec := range specs {
				f := strings.Fields(spec)
				if len(f) >= 2 && f[0] == path && strings.Contains(strings.TrimPrefix(f[1], "^"), operation) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: no rule for %s %s", name, path, operation)
			}
		}
	}
}
