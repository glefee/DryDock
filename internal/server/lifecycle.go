package server

import (
	"context"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"drydock/internal/api"
	"drydock/internal/store"
)

// endingSoon is how close the end of security support must be to warn.
const endingSoon = 180 * 24 * time.Hour

func supportView(s *store.Support, now time.Time) *api.Support {
	if s == nil {
		return nil
	}
	view := &api.Support{Product: s.Product, Cycle: s.Cycle, Known: s.Known, Status: api.SupportStatusUnknown}
	if s.Latest != "" {
		view.Latest = &s.Latest
	}
	if s.ActiveSupport != nil {
		view.ActiveSupport = &openapi_types.Date{Time: *s.ActiveSupport}
	}
	if s.EOL != nil {
		view.Eol = &openapi_types.Date{Time: *s.EOL}
	}
	switch {
	case !s.Known:
	case s.EOL != nil && !now.Before(*s.EOL):
		view.Status = api.SupportStatusEnded
	case s.EOL != nil && s.EOL.Sub(now) < endingSoon:
		view.Status = api.SupportStatusEnding
	case s.ActiveSupport != nil && !now.Before(*s.ActiveSupport):
		view.Status = api.SupportStatusSecurityOnly
	default:
		view.Status = api.SupportStatusSupported
	}
	return view
}

func (h *handlers) ListLifecycle(ctx context.Context, request api.ListLifecycleRequestObject) (api.ListLifecycleResponseObject, error) {
	list, err := h.db.Lifecycles(ctx, request.Params.Machine)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make(api.ListLifecycle200JSONResponse, 0, len(list))
	for _, l := range list {
		view := api.Lifecycle{
			Machine: api.MachineRef{Id: l.MachineID, Name: l.MachineName}, OsName: l.OSName, OsVersion: l.OSVersion, Support: supportView(l.Support, now),
			RebootNeeded: l.RebootNeeded(), KernelPending: l.KernelPending(), RunningKernel: l.RunningKernel, NewestKernel: l.NewestKernel,
			RebootPackages: l.RebootPackages, RestartServices: nil, CollectedAt: l.CollectedAt, Updates: l.Updates, Images: []api.ImageLifecycle{},
		}
		if view.RebootPackages == nil {
			view.RebootPackages = []string{}
		}
		if l.RestartServices != nil {
			services := l.RestartServices
			view.RestartServices = &services
		}
		for _, i := range l.Images {
			view.Images = append(view.Images, api.ImageLifecycle{Image: i.Image, Os: i.OSID + " " + i.OSVersion, Support: supportView(i.Support, now)})
		}
		out = append(out, view)
	}
	return out, nil
}
