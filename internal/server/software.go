package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/software"
	"drydock/internal/sshprobe"
	"drydock/internal/store"
)

const (
	softwareTimeout = 2 * time.Minute
	// A listing is bounded when read; Parse bounds what it keeps.
	maxSoftwareBytes = 32 << 20
	softwareBatch    = 10
)

// Collect lists the software of a machine and stores it. It returns an
// error code when the listing could not be had; what was known is then kept.
func (r *Runner) Collect(ctx context.Context, machineID uuid.UUID, event store.AuditEvent) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, softwareTimeout)
	defer cancel()
	inv, code := r.listSoftware(ctx, machineID)
	if code != "" {
		event.Outcome = store.OutcomeFailure
		return code, r.db.FailSoftware(ctx, machineID, code, event)
	}
	if err := r.db.ReplaceSoftware(ctx, machineID, inv, software.Stacks(inv), event); err != nil {
		return "", err
	}
	// What changed on the machine changes what it is vulnerable to.
	if err := Match(ctx, r.db, machineID); err != nil {
		return "", err
	}
	r.alerter.Trigger()
	if r.feeds != nil {
		uncovered := !r.feeds.Covers(ctx, inv.OSID, inv.OSVersion)
		for _, content := range inv.Contents {
			uncovered = uncovered || !r.feeds.Covers(ctx, content.OSID, content.OSVersion)
		}
		if uncovered {
			r.feeds.Trigger()
		}
	}
	return "", nil
}

func (r *Runner) listSoftware(ctx context.Context, machineID uuid.UUID) (*software.Inventory, string) {
	target, code := r.target(ctx, machineID)
	if code != "" {
		return nil, code
	}
	out, err := r.exec(ctx, target, sshprobe.CmdAuditSoftware, nil, maxSoftwareBytes)
	if err != nil {
		var failure *sshprobe.ExecError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, "timeout"
		case errors.Is(err, sshprobe.ErrOutputTooLarge):
			return nil, "listing_too_large"
		case errors.As(err, &failure) && failure.Status != sshprobe.StatusOK:
			return nil, string(failure.Status)
		default:
			return nil, "wrapper_refused"
		}
	}
	inv, err := software.Parse(bytes.NewReader(out))
	if err != nil {
		return nil, "invalid_listing"
	}
	return inv, ""
}

// collectDue collects the software of the machines that are due, one after
// the other, until ctx is done.
func (r *Runner) collectDue(ctx context.Context, logger *slog.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		due, err := r.db.DueSoftware(ctx, softwareBatch)
		if err != nil && ctx.Err() == nil {
			logger.Warn("machines to collect not listed", "error", err)
		}
		for _, id := range due {
			event := store.AuditEvent{Actor: "drydock", Action: "software.collect", Outcome: store.OutcomeSuccess}
			if _, err := r.Collect(ctx, id, event); err != nil && ctx.Err() == nil && !errors.Is(err, store.ErrNotFound) {
				logger.Warn("software not collected", "machine", id.String(), "error", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func softwareView(s store.Software) api.Software {
	view := api.Software{
		CollectedAt: s.CollectedAt, Error: s.Error, Packages: s.Packages,
		Stacks: make([]api.Stack, 0, len(s.Stacks)), Services: make([]api.Service, 0, len(s.Services)),
		Containers: make([]api.Container, 0, len(s.Containers)), Images: make([]api.Image, 0, len(s.Images)),
	}
	for _, k := range s.Stacks {
		view.Stacks = append(view.Stacks, api.Stack{Id: k.ID, Name: k.Name, Version: k.Version, Running: k.Running})
	}
	for _, v := range s.Services {
		view.Services = append(view.Services, api.Service{Name: v.Name, Running: v.Running, Enabled: v.Enabled})
	}
	for _, c := range s.Containers {
		view.Containers = append(view.Containers, api.Container{Engine: api.ContainerEngine(c.Engine), Id: c.ID, Name: c.Name, Image: c.Image, State: c.State, Owner: c.Owner})
	}
	for _, i := range s.Images {
		view.Images = append(view.Images, api.Image{Engine: api.ImageEngine(i.Engine), Id: i.ID, Repository: i.Repository, Tag: i.Tag, Digest: i.Digest, Owner: i.Owner, Os: i.OSID, Packages: i.Packages})
	}
	return view
}

func (h *handlers) GetMachineSoftware(ctx context.Context, request api.GetMachineSoftwareRequestObject) (api.GetMachineSoftwareResponseObject, error) {
	s, err := h.db.Software(ctx, request.MachineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.GetMachineSoftware200JSONResponse(softwareView(s)), nil
}

func (h *handlers) CollectMachineSoftware(ctx context.Context, request api.CollectMachineSoftwareRequestObject) (api.CollectMachineSoftwareResponseObject, error) {
	if _, err := h.db.Machine(ctx, request.MachineId); err != nil {
		return nil, storeFailure(err)
	}
	if _, err := h.runner.Collect(ctx, request.MachineId, h.event(ctx, "software.collect", "")); err != nil {
		return nil, storeFailure(err)
	}
	s, err := h.db.Software(ctx, request.MachineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CollectMachineSoftware200JSONResponse(softwareView(s)), nil
}

func (h *handlers) ListMachinePackages(ctx context.Context, request api.ListMachinePackagesRequestObject) (api.ListMachinePackagesResponseObject, error) {
	if _, err := h.db.Machine(ctx, request.MachineId); err != nil {
		return nil, storeFailure(err)
	}
	packages, err := h.db.Packages(ctx, request.MachineId)
	if err != nil {
		return nil, err
	}
	return api.ListMachinePackages200JSONResponse(packageViews(packages)), nil
}

func packageViews(packages []software.Package) []api.Package {
	out := make([]api.Package, 0, len(packages))
	for _, p := range packages {
		out = append(out, api.Package{Manager: api.PackageManager(p.Manager), Name: p.Name, Version: p.EVR(), Arch: p.Arch, Source: p.Source})
	}
	return out
}

// image returns nil for a hit that is not inside an image.
func image(name string) *string {
	if name == "" {
		return nil
	}
	return &name
}

func (h *handlers) ListImagePackages(ctx context.Context, request api.ListImagePackagesRequestObject) (api.ListImagePackagesResponseObject, error) {
	content, err := h.db.ImageContent(ctx, request.MachineId, request.ImageId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.ListImagePackages200JSONResponse(packageViews(content.Packages)), nil
}

func (h *handlers) GetImageSbom(ctx context.Context, request api.GetImageSbomRequestObject) (api.GetImageSbomResponseObject, error) {
	s, err := h.db.Software(ctx, request.MachineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	content, err := h.db.ImageContent(ctx, request.MachineId, request.ImageId)
	if err != nil || s.CollectedAt == nil {
		return nil, storeFailure(store.ErrNotFound)
	}
	subject := software.Subject{Name: content.Name, Distribution: content.OSID, OSVersion: content.OSVersion, CollectedAt: *s.CollectedAt}
	serial := uuid.NewSHA1(request.MachineId, []byte(request.ImageId+s.CollectedAt.UTC().Format(time.RFC3339Nano))).String()
	return api.GetImageSbom200JSONResponse(bomMap(software.NewImageBOM(serial, h.version, subject, request.ImageId, content.Packages))), nil
}

func (h *handlers) GetMachineSbom(ctx context.Context, request api.GetMachineSbomRequestObject) (api.GetMachineSbomResponseObject, error) {
	m, err := h.db.Machine(ctx, request.MachineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	s, err := h.db.Software(ctx, m.ID)
	if err != nil {
		return nil, storeFailure(err)
	}
	if s.CollectedAt == nil {
		return nil, fail(http.StatusConflict, "software_not_collected", "the software of this machine was never collected")
	}
	packages, err := h.db.Packages(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	subject := software.Subject{Name: m.Name, Distribution: s.OSID, OSVersion: s.OSVersion, CollectedAt: *s.CollectedAt}
	// The serial number names this machine at this collection: the same export twice is the same document.
	serial := uuid.NewSHA1(m.ID, []byte(s.CollectedAt.UTC().Format(time.RFC3339Nano))).String()
	images := make([]software.Image, 0, len(s.Images))
	for _, i := range s.Images {
		images = append(images, software.Image{Engine: i.Engine, ID: i.ID, Repository: i.Repository, Tag: i.Tag, Digest: i.Digest, Owner: i.Owner})
	}
	bom := software.NewBOM(serial, h.version, subject, packages, images)
	return api.GetMachineSbom200JSONResponse(bomMap(bom)), nil
}

// bomMap gives the document the shape the generated response expects.
func bomMap(bom software.BOM) map[string]any {
	components := make([]any, 0, len(bom.Components))
	for _, c := range bom.Components {
		components = append(components, componentMap(c))
	}
	tools := make([]any, 0, len(bom.Metadata.Tools))
	for _, t := range bom.Metadata.Tools {
		tools = append(tools, map[string]any{"vendor": t.Vendor, "name": t.Name, "version": t.Version})
	}
	metadata := map[string]any{"timestamp": bom.Metadata.Timestamp, "tools": tools}
	if bom.Metadata.Component != nil {
		metadata["component"] = componentMap(*bom.Metadata.Component)
	}
	return map[string]any{
		"bomFormat": bom.BOMFormat, "specVersion": bom.SpecVersion, "serialNumber": bom.SerialNumber, "version": bom.Version,
		"metadata": metadata, "components": components,
	}
}

func componentMap(c software.Component) map[string]any {
	m := map[string]any{"type": c.Type, "name": c.Name}
	if c.Version != "" {
		m["version"] = c.Version
	}
	if c.PURL != "" {
		m["purl"] = c.PURL
	}
	if c.BOMRef != "" {
		m["bom-ref"] = c.BOMRef
	}
	return m
}

func (h *handlers) SearchSoftware(ctx context.Context, request api.SearchSoftwareRequestObject) (api.SearchSoftwareResponseObject, error) {
	query := strings.ToLower(strings.TrimSpace(request.Params.Q))
	if len(query) < 2 || len(query) > 100 {
		return nil, fail(http.StatusBadRequest, "invalid_query", "the text to find is 2 to 100 characters long")
	}
	hits, err := h.db.SearchSoftware(ctx, query, 500)
	if err != nil {
		return nil, err
	}
	out := make(api.SearchSoftware200JSONResponse, 0, len(hits))
	for _, hit := range hits {
		out = append(out, api.SoftwareHit{
			Machine: api.MachineRef{Id: hit.MachineID, Name: hit.MachineName}, Kind: api.SoftwareHitKind(hit.Kind), Name: hit.Name, Version: hit.Version, Running: hit.Running, Image: image(hit.Image),
		})
	}
	return out, nil
}
