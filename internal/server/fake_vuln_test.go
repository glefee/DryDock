package server

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"

	"drydock/internal/maintenance"
	"drydock/internal/store"
)

// The fake keeps no advisory: matching finds nothing, and the lists hold
// what a test puts in them. The real queries are tested against PostgreSQL.
type fakeVulns struct {
	list    []store.Vulnerability
	risks   []*store.RiskAcceptance
	pending map[uuid.UUID]fakePending
	windows map[uuid.UUID][]maintenance.Window
	records map[string]store.CVERecord
	stacks  []store.VulnStack
}

func (f *fakeDB) VulnStacks(context.Context, *uuid.UUID) ([]store.VulnStack, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.vulns.stacks), nil
}

func (f *fakeDB) CVERecord(_ context.Context, cve string) (store.CVERecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.vulns.records[cve]; ok {
		return r, nil
	}
	return store.CVERecord{}, store.ErrNotFound
}

func (f *fakeDB) InstalledSoftware(_ context.Context, machineID uuid.UUID) (store.Installed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.soft(machineID)
	return store.Installed{OSID: s.OSID, OSVersion: s.OSVersion, Packages: s.packages}, nil
}

func (f *fakeDB) Candidates(context.Context, string, []string) ([]store.Candidate, error) {
	return nil, nil
}

func (f *fakeDB) ReplaceFindings(context.Context, uuid.UUID, []store.Finding) error { return nil }

func (f *fakeDB) Feeds(context.Context) ([]store.Feed, error) {
	now := time.Now()
	return []store.Feed{{Name: "kev", FetchedAt: &now, TriedAt: &now, Entries: 2}}, nil
}

func (f *fakeDB) ListVulnerabilities(_ context.Context, filter store.VulnFilter, _ int) ([]store.Vulnerability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Vulnerability
	for _, v := range f.vulns.list {
		if (filter.Severity == "" || v.Severity == filter.Severity) && (!filter.Exploited || v.Exploited) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f *fakeDB) Vulnerability(_ context.Context, id string) (store.VulnerabilityDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, v := range f.vulns.list {
		if v.ID == id {
			return store.VulnerabilityDetail{Vulnerability: v}, nil
		}
	}
	return store.VulnerabilityDetail{}, store.ErrNotFound
}

func (f *fakeDB) risk(id uuid.UUID) *store.RiskAcceptance {
	for _, r := range f.vulns.risks {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func (f *fakeDB) CreateRiskAcceptance(_ context.Context, in store.RiskInput, event store.AuditEvent) (store.RiskAcceptance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &store.RiskAcceptance{
		ID: uuid.New(), CVE: in.CVE, MachineID: in.MachineID, GroupID: in.GroupID, Justification: in.Justification, ExpiresAt: in.ExpiresAt,
		RequestedBy: in.RequestedBy, RequestedLabel: in.RequestedLabel, CreatedAt: time.Now(), State: store.RiskPending,
	}
	if in.MachineID != nil {
		m, ok := f.inv.machines[*in.MachineID]
		if !ok {
			return store.RiskAcceptance{}, store.ErrInvalidReference
		}
		r.Target = m.Name
	}
	f.vulns.risks = append(f.vulns.risks, r)
	f.record(event)
	return *r, nil
}

func (f *fakeDB) ApproveRiskAcceptance(_ context.Context, id, approver uuid.UUID, label string, event store.AuditEvent) (store.RiskAcceptance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.risk(id)
	if r == nil || r.State != store.RiskPending {
		return store.RiskAcceptance{}, store.ErrNotFound
	}
	if r.RequestedBy == approver {
		return store.RiskAcceptance{}, store.ErrSamePerson
	}
	now := time.Now()
	r.State, r.ApprovedAt, r.ApprovedLabel = store.RiskActive, &now, &label
	f.record(event)
	return *r, nil
}

func (f *fakeDB) RevokeRiskAcceptance(_ context.Context, id uuid.UUID, label string, event store.AuditEvent) (store.RiskAcceptance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.risk(id)
	if r == nil || r.RevokedAt != nil {
		return store.RiskAcceptance{}, store.ErrNotFound
	}
	now := time.Now()
	r.RevokedAt, r.RevokedLabel = &now, &label
	if r.State == store.RiskPending {
		r.State = store.RiskRejected
	} else {
		r.State = store.RiskRevoked
	}
	f.record(event)
	return *r, nil
}

func (f *fakeDB) RiskAcceptance(_ context.Context, id uuid.UUID) (store.RiskAcceptance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r := f.risk(id); r != nil {
		return *r, nil
	}
	return store.RiskAcceptance{}, store.ErrNotFound
}

func (f *fakeDB) ListRiskAcceptances(_ context.Context, cve string) ([]store.RiskAcceptance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := []store.RiskAcceptance{}
	for i := len(f.vulns.risks) - 1; i >= 0; i-- {
		if r := f.vulns.risks[i]; cve == "" || r.CVE == cve {
			list = append(list, *r)
		}
	}
	return list, nil
}

func (f *fakeDB) Lifecycles(_ context.Context, machineID *uuid.UUID) ([]store.Lifecycle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Lifecycle
	for id, m := range f.inv.machines {
		if machineID == nil || *machineID == id {
			out = append(out, store.Lifecycle{MachineID: id, MachineName: m.Name, OSName: m.OSName, OSVersion: m.OSVersion, RunningKernel: m.Kernel})
		}
	}
	return out, nil
}

// pending holds, per machine, what PendingUpdates answers.
type fakePending struct {
	manager  string
	packages []store.UpdatePackage
}

func (f *fakeDB) PendingUpdates(_ context.Context, machineID uuid.UUID, cves []string) ([]store.UpdatePackage, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.vulns.pending[machineID]
	var out []store.UpdatePackage
	for _, pkg := range p.packages {
		for _, cve := range pkg.CVEs {
			if len(cves) == 0 || slices.Contains(cves, cve) {
				out = append(out, pkg)
				break
			}
		}
	}
	return out, p.manager, nil
}

func (f *fakeDB) MachinesAffected(_ context.Context, cve string) ([]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []uuid.UUID
	for id, p := range f.vulns.pending {
		for _, pkg := range p.packages {
			if slices.Contains(pkg.CVEs, cve) {
				out = append(out, id)
				break
			}
		}
	}
	return out, nil
}

func (f *fakeDB) CreateUpdate(_ context.Context, in store.UpdateInput, event store.AuditEvent) (store.Remediation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[in.MachineID]
	if !ok {
		return store.Remediation{}, store.ErrNotFound
	}
	x := &fakeRemediation{author: in.CreatedByID, Remediation: store.Remediation{
		ID: uuid.New(), Kind: store.RemediationUpdate, MachineID: m.ID, MachineName: m.Name, SHA256: in.SHA256, CreatedBy: in.CreatedBy,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(store.RemediationLifetime), Playbook: in.Playbook, Packages: in.Packages,
		Included: len(in.Packages), BatchID: in.BatchID,
	}}
	f.eval.remedies = append(f.eval.remedies, x)
	f.record(event)
	return f.view(x), nil
}

func (f *fakeDB) GroupWindows(_ context.Context, groupID uuid.UUID) ([]maintenance.Window, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.vulns.windows[groupID], nil
}

func (f *fakeDB) SetGroupWindows(_ context.Context, groupID uuid.UUID, windows []maintenance.Window, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.groups[groupID]; !ok {
		return store.ErrNotFound
	}
	if f.vulns.windows == nil {
		f.vulns.windows = map[uuid.UUID][]maintenance.Window{}
	}
	f.vulns.windows[groupID] = windows
	f.record(event)
	return nil
}

func (f *fakeDB) MachineWindows(_ context.Context, machineID uuid.UUID) ([]maintenance.Window, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[machineID]
	if !ok {
		return nil, nil
	}
	var out []maintenance.Window
	for _, g := range m.Groups {
		out = append(out, f.vulns.windows[g.ID]...)
	}
	return out, nil
}

func (f *fakeDB) Metrics(context.Context) (store.Metrics, error) {
	return store.Metrics{
		Machines: 3, Vulnerabilities: map[string]int{"critical": 1}, Exploited: 1,
		Scores: []store.MachineScore{{Machine: "web\"01", Profile: "p", Score: 66.7}},
	}, nil
}

func (f *fakeDB) ComplianceSummary(_ context.Context, groupID *uuid.UUID, _ int, _ time.Duration, _ time.Time) (store.ComplianceSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var p store.ComplianceSummary
	for id, m := range f.inv.machines {
		if groupID == nil || slices.ContainsFunc(m.Groups, func(g store.GroupRef) bool { return g.ID == *groupID }) {
			p.MachineIDs = append(p.MachineIDs, id)
		}
	}
	for id, g := range f.inv.groups {
		if groupID == nil || *groupID == id {
			p.Groups = append(p.Groups, store.GroupScore{ID: id, Name: g.Name})
		}
	}
	return p, nil
}
