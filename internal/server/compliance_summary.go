package server

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"drydock/internal/api"
	"drydock/internal/store"
)

const (
	summaryDays    = 90
	summaryCompare = 30
)

func (h *handlers) GetComplianceSummary(ctx context.Context, request api.GetComplianceSummaryRequestObject) (api.GetComplianceSummaryResponseObject, error) {
	days := summaryDays
	if request.Params.Days != nil {
		days = *request.Params.Days
		if days < 7 || days > 365 {
			return nil, fail(http.StatusBadRequest, "bad_request", "days must be between 7 and 365")
		}
	}
	now := time.Now()
	p, err := h.db.ComplianceSummary(ctx, request.Params.Group, days, summaryCompare*24*time.Hour, now)
	if err != nil {
		return nil, err
	}
	if request.Params.Group != nil && len(p.Groups) == 0 {
		return nil, fail(http.StatusNotFound, "not_found", "no such group")
	}
	lifecycles, err := h.db.Lifecycles(ctx, nil)
	if err != nil {
		return nil, err
	}
	settings, err := h.db.Settings(ctx)
	if err != nil {
		return nil, err
	}

	view := api.ComplianceSummary{
		Machines: len(p.MachineIDs), Evaluated: p.Evaluated, Score: p.Score, WaivedScore: p.Waived, Before: p.Before,
		Target: settings.ComplianceTarget, CompareDays: summaryCompare,
		History:   make([]api.DayScore, 0, len(p.History)),
		Groups:    make([]api.SummaryGroup, 0, len(p.Groups)),
		Exploited: api.SummaryExploited{Cves: p.ExploitedCVEs, Machines: p.ExploitedMachines},
		Support:   summarySupport(lifecycles, p.MachineIDs, now),
		Waivers:   api.SummaryWaivers{Active: p.WaiversActive, Expiring: p.WaiversExpiring, NextExpiry: p.NextWaiverExpiry},
		Reboots:   summaryReboots(lifecycles, p.MachineIDs),
	}
	for _, d := range p.History {
		view.History = append(view.History, api.DayScore{Day: openapi_types.Date{Time: d.Day}, Score: d.Score, WaivedScore: d.Waived})
	}
	for _, g := range p.Groups {
		view.Groups = append(view.Groups, api.SummaryGroup{Id: g.ID, Name: g.Name, Machines: g.Machines, Score: g.Score, WaivedScore: g.Waived, Before: g.Before})
	}
	return api.GetComplianceSummary200JSONResponse(view), nil
}

func inScope(ids []uuid.UUID) map[uuid.UUID]bool {
	scope := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		scope[id] = true
	}
	return scope
}

func summaryReboots(list []store.Lifecycle, ids []uuid.UUID) api.SummaryReboots {
	scope := inScope(ids)
	var out api.SummaryReboots
	for _, l := range list {
		if !scope[l.MachineID] || !l.RebootNeeded() {
			continue
		}
		out.Machines++
		if l.KernelPending() {
			out.Kernel++
		}
	}
	return out
}

// summarySupport counts the machines whose release leaves security support
// within six months or has left it, and lists those releases.
func summarySupport(list []store.Lifecycle, ids []uuid.UUID, now time.Time) api.SummarySupport {
	scope := inScope(ids)
	out := api.SummarySupport{Releases: []api.ReleaseEnd{}}
	index := map[string]int{}
	for _, l := range list {
		if !scope[l.MachineID] || l.Support == nil || !l.Support.Known || l.Support.EOL == nil || l.Support.EOL.Sub(now) >= endingSoon {
			continue
		}
		eol := *l.Support.EOL
		if now.Before(eol) {
			out.Ending++
		} else {
			out.Ended++
		}
		name := strings.TrimSpace(cmp.Or(l.OSName, l.OSID) + " " + l.OSVersion)
		key := name + "\x00" + eol.Format(time.DateOnly)
		i, ok := index[key]
		if !ok {
			i = len(out.Releases)
			index[key] = i
			out.Releases = append(out.Releases, api.ReleaseEnd{Name: name, Eol: openapi_types.Date{Time: eol}})
		}
		out.Releases[i].Machines++
	}
	slices.SortFunc(out.Releases, func(a, b api.ReleaseEnd) int {
		return cmp.Or(a.Eol.Compare(b.Eol.Time), strings.Compare(a.Name, b.Name))
	})
	return out
}
