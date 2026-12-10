package server

import (
	"context"
	"net/http"
	"slices"
	"time"

	"drydock/internal/api"
	"drydock/internal/maintenance"
	"drydock/internal/store"
)

func windowViews(windows []maintenance.Window, now time.Time) []api.MaintenanceWindow {
	out := make([]api.MaintenanceWindow, 0, len(windows))
	for _, w := range windows {
		open := w.Open(now)
		out = append(out, api.MaintenanceWindow{Days: w.Days, Start: w.Start, Duration: w.Duration, TimeZone: w.TimeZone, Open: &open})
	}
	return out
}

func (h *handlers) GetGroupWindows(ctx context.Context, request api.GetGroupWindowsRequestObject) (api.GetGroupWindowsResponseObject, error) {
	groups, err := h.db.ListMachineGroups(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(groups, func(g store.MachineGroup) bool { return g.ID == request.GroupId }) {
		return nil, fail(http.StatusNotFound, "not_found", "no such resource")
	}
	windows, err := h.db.GroupWindows(ctx, request.GroupId)
	if err != nil {
		return nil, err
	}
	return api.GetGroupWindows200JSONResponse(windowViews(windows, time.Now())), nil
}

func (h *handlers) SetGroupWindows(ctx context.Context, request api.SetGroupWindowsRequestObject) (api.SetGroupWindowsResponseObject, error) {
	if request.Body == nil || len(*request.Body) > 20 {
		return nil, fail(http.StatusBadRequest, "bad_request", "a list of at most 20 windows is required")
	}
	windows := make([]maintenance.Window, 0, len(*request.Body))
	for _, w := range *request.Body {
		days := slices.Clone(w.Days)
		slices.Sort(days)
		window := maintenance.Window{Days: slices.Compact(days), Start: w.Start, Duration: w.Duration, TimeZone: w.TimeZone}
		if _, err := window.Validate(); err != nil {
			return nil, fail(http.StatusBadRequest, "invalid_window", "a window needs days from 1 to 7, a start, a length from 15 minutes to a day and a known time zone")
		}
		windows = append(windows, window)
	}
	if err := h.db.SetGroupWindows(ctx, request.GroupId, windows, h.event(ctx, "group.maintenance", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.SetGroupWindows200JSONResponse(windowViews(windows, time.Now())), nil
}
