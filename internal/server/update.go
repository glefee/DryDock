package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/store"
)

// packageRE bounds a package name before it enters a playbook. Names come
// from what a machine listed: they are checked again here.
var packageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,199}$`)

// buildUpdate assembles a playbook that raises packages to the newest
// version the machine's repositories offer, and installs nothing new. It
// reports false for a package manager it cannot drive.
func buildUpdate(manager string, packages []store.UpdatePackage) (string, bool) {
	names := make([]string, 0, len(packages))
	for _, p := range packages {
		if !packageRE.MatchString(p.Package) {
			return "", false
		}
		names = append(names, p.Package)
	}
	// A JSON list is valid YAML and quotes every name.
	list, err := json.Marshal(names)
	if err != nil {
		return "", false
	}
	var b strings.Builder
	b.WriteString("---\n# Update assembled by Drydock: the packages of the machine that a vulnerability with a fix affects.\n")
	for _, p := range packages {
		fmt.Fprintf(&b, "# %s %s -> %s: %s\n", p.Package, p.Installed, p.Fixed, strings.Join(p.CVEs, " "))
	}
	b.WriteString("- name: Drydock update\n  hosts: all\n  gather_facts: false\n  tasks:\n")
	switch manager {
	case "rpm":
		fmt.Fprintf(&b, "    - name: Update the packages\n      ansible.builtin.dnf:\n        name: %s\n        state: latest\n        update_only: true\n", list)
	case "deb":
		fmt.Fprintf(&b, "    - name: Update the packages\n      ansible.builtin.apt:\n        name: %s\n        state: latest\n        only_upgrade: true\n        update_cache: true\n", list)
	default:
		return "", false
	}
	return b.String(), true
}

// prepareUpdate freezes the update of a machine. It returns why nothing
// was prepared when there is nothing to update.
func (h *handlers) prepareUpdate(ctx context.Context, machineID uuid.UUID, cves []string, batch *uuid.UUID) (store.Remediation, string, error) {
	packages, manager, err := h.db.PendingUpdates(ctx, machineID, cves)
	if err != nil {
		return store.Remediation{}, "", err
	}
	if len(packages) == 0 {
		return store.Remediation{}, "no_update", nil
	}
	playbook, ok := buildUpdate(manager, packages)
	if !ok {
		return store.Remediation{}, "unsupported", nil
	}
	sum := sha256.Sum256([]byte(playbook))
	p := caller(ctx)
	created, err := h.db.CreateUpdate(ctx, store.UpdateInput{
		MachineID: machineID, Playbook: playbook, SHA256: sum[:], CreatedBy: p.Label(), CreatedByID: p.UserID, Packages: packages, BatchID: batch,
	}, h.event(ctx, "update.prepare", ""))
	if err != nil {
		return store.Remediation{}, "", storeFailure(err)
	}
	return created, "", nil
}

func checkCVEs(body *api.UpdateRequest) ([]string, error) {
	if body == nil || body.Vulnerabilities == nil {
		return []string{}, nil
	}
	for _, id := range *body.Vulnerabilities {
		if !vulnIDRE.MatchString(id) {
			return nil, fail(http.StatusBadRequest, "invalid_reference", "a vulnerability identifier is not valid")
		}
	}
	return *body.Vulnerabilities, nil
}

func (h *handlers) CreateMachineUpdate(ctx context.Context, request api.CreateMachineUpdateRequestObject) (api.CreateMachineUpdateResponseObject, error) {
	cves, err := checkCVEs(request.Body)
	if err != nil {
		return nil, err
	}
	if _, err := h.db.Machine(ctx, request.MachineId); err != nil {
		return nil, storeFailure(err)
	}
	created, reason, err := h.prepareUpdate(ctx, request.MachineId, cves, nil)
	switch {
	case err != nil:
		return nil, err
	case reason == "unsupported":
		return nil, fail(http.StatusBadRequest, "update_unsupported", "Drydock does not update this package manager")
	case reason != "":
		return nil, fail(http.StatusBadRequest, "nothing_to_update", "no package of the machine has a fix waiting")
	}
	return api.CreateMachineUpdate201JSONResponse(remediationView(created, true)), nil
}

// updateBatch prepares an update for each machine and lists those left out.
func (h *handlers) updateBatch(ctx context.Context, machines []store.Machine, cves []string) (api.RemediationBatch, error) {
	batch := uuid.New()
	out := api.RemediationBatch{BatchId: batch, Remediations: []api.Remediation{}}
	for _, m := range machines {
		created, reason, err := h.prepareUpdate(ctx, m.ID, cves, &batch)
		if err != nil {
			return out, err
		}
		if reason != "" {
			out.Skipped = append(out.Skipped, struct {
				Machine api.MachineRef                    `json:"machine"`
				Reason  api.RemediationBatchSkippedReason `json:"reason"`
			}{Machine: api.MachineRef{Id: m.ID, Name: m.Name}, Reason: api.RemediationBatchSkippedReason(reason)})
			continue
		}
		out.Remediations = append(out.Remediations, remediationView(created, false))
	}
	if out.Skipped == nil {
		out.Skipped = out.Skipped[:0:0]
	}
	if len(out.Remediations) == 0 {
		return out, fail(http.StatusBadRequest, "nothing_to_update", "no machine has a package with a fix waiting")
	}
	return out, nil
}

func (h *handlers) CreateGroupUpdates(ctx context.Context, request api.CreateGroupUpdatesRequestObject) (api.CreateGroupUpdatesResponseObject, error) {
	cves, err := checkCVEs(request.Body)
	if err != nil {
		return nil, err
	}
	groups, err := h.db.ListMachineGroups(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(groups, func(g store.MachineGroup) bool { return g.ID == request.GroupId }) {
		return nil, fail(http.StatusNotFound, "not_found", "no such resource")
	}
	machines, err := h.db.ListMachines(ctx, store.MachineFilter{GroupID: &request.GroupId})
	if err != nil {
		return nil, err
	}
	out, err := h.updateBatch(ctx, machines, cves)
	if err != nil {
		return nil, err
	}
	return api.CreateGroupUpdates201JSONResponse(out), nil
}

func (h *handlers) CreateVulnerabilityUpdates(ctx context.Context, request api.CreateVulnerabilityUpdatesRequestObject) (api.CreateVulnerabilityUpdatesResponseObject, error) {
	if !vulnIDRE.MatchString(request.VulnId) {
		return nil, fail(http.StatusNotFound, "not_found", "no such resource")
	}
	ids, err := h.db.MachinesAffected(ctx, request.VulnId)
	if err != nil {
		return nil, err
	}
	machines := make([]store.Machine, 0, len(ids))
	for _, id := range ids {
		m, err := h.db.Machine(ctx, id)
		if err != nil {
			return nil, storeFailure(err)
		}
		machines = append(machines, m)
	}
	out, err := h.updateBatch(ctx, machines, []string{request.VulnId})
	if err != nil {
		return nil, err
	}
	return api.CreateVulnerabilityUpdates201JSONResponse(out), nil
}
