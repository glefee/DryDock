package server

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"drydock/internal/software"
	"drydock/internal/store"
)

type matchStub struct {
	installed  store.Installed
	candidates []store.Candidate
	findings   []store.Finding
}

func (m *matchStub) InstalledSoftware(context.Context, uuid.UUID) (store.Installed, error) {
	return m.installed, nil
}

func (m *matchStub) Candidates(_ context.Context, ecosystem string, names []string) ([]store.Candidate, error) {
	var out []store.Candidate
	for _, c := range m.candidates {
		for _, n := range names {
			if ecosystem == "Rocky Linux:9" && c.Package == n {
				out = append(out, c)
			}
		}
	}
	return out, nil
}

func (m *matchStub) ReplaceFindings(_ context.Context, _ uuid.UUID, findings []store.Finding) error {
	m.findings = findings
	return nil
}

func rpm(name, version, release string) software.Package {
	return software.Package{Manager: "rpm", Name: name, Version: version, Release: release, Arch: "x86_64"}
}

func TestTheRunningKernelIsTheOneThatCounts(t *testing.T) {
	old, recent := rpm("kernel-core", "5.14.0", "687.10.1.el9_8"), rpm("kernel-core", "5.14.0", "741.28.1.el9_9")
	stub := &matchStub{
		candidates: []store.Candidate{
			{AdvisoryID: "RLSA-K", Package: "kernel-core", Introduced: "0", Fixed: "0:5.14.0-700.1.1.el9_9"},
			{AdvisoryID: "RLSA-M", Package: "kernel-modules", Introduced: "0", Fixed: "0:5.14.0-700.1.1.el9_9"},
			{AdvisoryID: "RLSA-B", Package: "bash", Introduced: "0", Fixed: "5.1.8-12.el9"},
			{AdvisoryID: "RLSA-R", Package: "bash", Introduced: "5.2", Fixed: "5.2.9-1.el9"},
			{AdvisoryID: "RLSA-U", Package: "zlib", Introduced: "0", Fixed: ""},
		},
	}
	packages := []software.Package{
		old, recent, rpm("kernel-modules", "5.14.0", "687.10.1.el9_8"), rpm("kernel-modules", "5.14.0", "741.28.1.el9_9"),
		rpm("kernel-tools", "5.14.0", "741.28.1.el9_9"), rpm("bash", "5.1.8", "9.el9"), rpm("zlib", "1.2.11", "40.el9"),
	}

	for name, c := range map[string]struct {
		kernel string
		want   map[string]string
	}{
		// The new kernel is installed but the old one still runs.
		"old kernel runs":  {"5.14.0-687.10.1.el9_8.x86_64", map[string]string{"RLSA-K": "5.14.0-687.10.1.el9_8", "RLSA-M": "5.14.0-687.10.1.el9_8", "RLSA-B": "5.1.8-9.el9", "RLSA-U": "1.2.11-40.el9"}},
		"after the reboot": {"5.14.0-741.28.1.el9_9.x86_64", map[string]string{"RLSA-B": "5.1.8-9.el9", "RLSA-U": "1.2.11-40.el9"}},
		// The kernel is unknown, or not from a package: the newest installed counts.
		"unknown kernel": {"", map[string]string{"RLSA-B": "5.1.8-9.el9", "RLSA-U": "1.2.11-40.el9"}},
		"custom kernel":  {"6.9.0-custom", map[string]string{"RLSA-B": "5.1.8-9.el9", "RLSA-U": "1.2.11-40.el9"}},
	} {
		stub.installed = store.Installed{OSID: "rocky", OSVersion: "9.8", Kernel: c.kernel, Packages: packages}
		if err := Match(t.Context(), stub, uuid.New()); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range stub.findings {
			got[f.AdvisoryID] = f.Installed
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: findings = %v, want %v", name, got, c.want)
			continue
		}
		for id, installed := range c.want {
			if got[id] != installed {
				t.Errorf("%s: %s installed = %q, want %q", name, id, got[id], installed)
			}
		}
	}

	// A release Drydock has no advisories for finds nothing, and says nothing wrong.
	stub.installed = store.Installed{OSID: "rhel", OSVersion: "9.4", Packages: packages}
	if err := Match(t.Context(), stub, uuid.New()); err != nil || len(stub.findings) != 0 {
		t.Errorf("findings for an unsupported release = %v, %v", stub.findings, err)
	}
}
