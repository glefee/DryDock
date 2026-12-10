package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/dashboard"
	"drydock/internal/store"
)

// convert copies between the API types and those of the dashboard
// package, which share their JSON form.
func convert[T any](from any) (T, error) {
	var to T
	data, err := json.Marshal(from)
	if err != nil {
		return to, err
	}
	return to, json.Unmarshal(data, &to)
}

func badCards(err error) error {
	return fail(http.StatusBadRequest, "invalid_card", strings.TrimPrefix(err.Error(), dashboard.ErrInvalid.Error()+": "))
}

func defaultView(d dashboard.Default) (api.Dashboard, error) {
	cards, err := convert[[]api.DashboardCard](d.Cards)
	return api.Dashboard{Id: d.ID, Builtin: true, Cards: cards}, err
}

func dashboardView(d store.Dashboard, p auth.Principal) (api.Dashboard, error) {
	var cards []api.DashboardCard
	if err := json.Unmarshal(d.Cards, &cards); err != nil {
		return api.Dashboard{}, err
	}
	owner, updated := d.OwnerLabel, d.UpdatedAt
	return api.Dashboard{
		Id: d.ID.String(), Name: d.Name, Description: d.Description, Owner: &owner, Shared: d.Shared, UpdatedAt: &updated,
		Editable: d.OwnerID == p.UserID || d.Shared && p.Role.Allows(auth.RoleAdmin), Cards: cards,
	}, nil
}

func (h *handlers) ListDashboards(ctx context.Context, _ api.ListDashboardsRequestObject) (api.ListDashboardsResponseObject, error) {
	p := caller(ctx)
	out := api.ListDashboards200JSONResponse{}
	for _, d := range dashboard.Defaults {
		view, err := defaultView(d)
		if err != nil {
			return nil, err
		}
		out = append(out, view)
	}
	list, err := h.db.ListDashboards(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	for _, d := range list {
		view, err := dashboardView(d, p)
		if err != nil {
			return nil, err
		}
		out = append(out, view)
	}
	return out, nil
}

func (h *handlers) GetDashboard(ctx context.Context, request api.GetDashboardRequestObject) (api.GetDashboardResponseObject, error) {
	if d, ok := dashboard.DefaultByID(request.DashboardId); ok {
		view, err := defaultView(d)
		return api.GetDashboard200JSONResponse(view), err
	}
	id, err := uuid.Parse(request.DashboardId)
	if err != nil {
		return nil, storeFailure(store.ErrNotFound)
	}
	p := caller(ctx)
	d, err := h.db.GetDashboard(ctx, id, p.UserID)
	if err != nil {
		return nil, storeFailure(err)
	}
	view, err := dashboardView(d, p)
	return api.GetDashboard200JSONResponse(view), err
}

// dashboardInput checks a request and returns the dashboard it describes.
func dashboardInput(body *api.DashboardRequest) (store.Dashboard, error) {
	if body == nil {
		return store.Dashboard{}, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	name := strings.TrimSpace(body.Name)
	description := ""
	if body.Description != nil {
		description = strings.TrimSpace(*body.Description)
	}
	if !dashboard.ValidText(name, dashboard.MaxName, true) || strings.Contains(name, "\n") || !dashboard.ValidText(description, dashboard.MaxDescription, false) {
		return store.Dashboard{}, fail(http.StatusBadRequest, "invalid_name", "the name or the description is not valid")
	}
	cards, err := convert[[]dashboard.Card](body.Cards)
	if err != nil {
		return store.Dashboard{}, fail(http.StatusBadRequest, "bad_request", "unreadable cards")
	}
	if err := dashboard.ValidateCards(cards); err != nil {
		return store.Dashboard{}, badCards(err)
	}
	data, err := json.Marshal(cards)
	if err != nil {
		return store.Dashboard{}, err
	}
	return store.Dashboard{Name: name, Description: description, Shared: body.Shared != nil && *body.Shared, Cards: data}, nil
}

func (h *handlers) CreateDashboard(ctx context.Context, request api.CreateDashboardRequestObject) (api.CreateDashboardResponseObject, error) {
	d, err := dashboardInput(request.Body)
	if err != nil {
		return nil, err
	}
	p := caller(ctx)
	d.ID, d.OwnerID, d.OwnerLabel = uuid.New(), p.UserID, ownerName(p)
	created, err := h.db.CreateDashboard(ctx, d, h.event(ctx, "dashboard.create", ""))
	if err != nil {
		return nil, err
	}
	view, err := dashboardView(created, p)
	return api.CreateDashboard201JSONResponse(view), err
}

func ownerFailure(err error) error {
	if errors.Is(err, store.ErrNotOwner) {
		return fail(http.StatusForbidden, "not_owner", "only the owner of a dashboard, or an administrator once it is shared, may change it")
	}
	return storeFailure(err)
}

func savedID(raw string) (uuid.UUID, error) {
	if _, ok := dashboard.DefaultByID(raw); ok {
		return uuid.Nil, fail(http.StatusForbidden, "builtin_dashboard", "a default dashboard cannot be changed; duplicate it")
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, storeFailure(store.ErrNotFound)
	}
	return id, nil
}

func (h *handlers) UpdateDashboard(ctx context.Context, request api.UpdateDashboardRequestObject) (api.UpdateDashboardResponseObject, error) {
	id, err := savedID(request.DashboardId)
	if err != nil {
		return nil, err
	}
	d, err := dashboardInput(request.Body)
	if err != nil {
		return nil, err
	}
	p := caller(ctx)
	d.ID = id
	updated, err := h.db.UpdateDashboard(ctx, d, p.UserID, p.Role.Allows(auth.RoleAdmin), h.event(ctx, "dashboard.update", ""))
	if err != nil {
		return nil, ownerFailure(err)
	}
	view, err := dashboardView(updated, p)
	return api.UpdateDashboard200JSONResponse(view), err
}

func (h *handlers) DeleteDashboard(ctx context.Context, request api.DeleteDashboardRequestObject) (api.DeleteDashboardResponseObject, error) {
	id, err := savedID(request.DashboardId)
	if err != nil {
		return nil, err
	}
	p := caller(ctx)
	if err := h.db.DeleteDashboard(ctx, id, p.UserID, p.Role.Allows(auth.RoleAdmin), h.event(ctx, "dashboard.delete", "")); err != nil {
		return nil, ownerFailure(err)
	}
	return api.DeleteDashboard204Response{}, nil
}

func (h *handlers) GetDashboardCatalogue(context.Context, api.GetDashboardCatalogueRequestObject) (api.GetDashboardCatalogueResponseObject, error) {
	type measure struct {
		Key        string   `json:"key"`
		Unit       string   `json:"unit"`
		Dimensions []string `json:"dimensions"`
	}
	type dataset struct {
		Key        string    `json:"key"`
		Measures   []measure `json:"measures"`
		Dimensions []string  `json:"dimensions"`
		Splits     []string  `json:"splits"`
		Filters    []string  `json:"filters"`
	}
	list := make([]dataset, 0, len(dashboard.Catalogue))
	for _, d := range dashboard.Catalogue {
		item := dataset{Key: d.Key, Dimensions: nonNil(d.Dimensions), Splits: nonNil(d.Splits), Filters: nonNil(d.Filters)}
		for _, m := range d.Measures {
			item.Measures = append(item.Measures, measure{Key: m.Key, Unit: m.Unit, Dimensions: m.Dimensions})
		}
		list = append(list, item)
	}
	out, err := convert[api.DashboardCatalogue](map[string]any{"datasets": list, "visuals": dashboard.Visuals})
	return api.GetDashboardCatalogue200JSONResponse(out), err
}

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func (h *handlers) RunDashboardQueries(ctx context.Context, request api.RunDashboardQueriesRequestObject) (api.RunDashboardQueriesResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	body := request.Body
	if body.Days < 1 || body.Days > 366 || len(body.Queries) > 120 {
		return nil, fail(http.StatusBadRequest, "bad_request", "days or queries out of range")
	}
	queries, err := convert[[]dashboard.Query](body.Queries)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "unreadable queries")
	}
	results, err := dashboard.Run(ctx, h.db, dashboard.Scope{Group: body.GroupId, Days: body.Days, Now: time.Now()}, queries)
	if errors.Is(err, dashboard.ErrInvalid) {
		return nil, badCards(err)
	}
	if err != nil {
		return nil, err
	}
	out := make(api.RunDashboardQueries200JSONResponse, 0, len(results))
	for _, r := range results {
		view := api.CardResult{Unit: api.CardResultUnit(r.Unit), Value: r.Value, Previous: r.Previous, Rows: make([]api.CardRow, 0, len(r.Rows))}
		if r.Error != "" {
			view.Unit = api.Count
			view.Error = &r.Error
		}
		for _, row := range r.Rows {
			view.Rows = append(view.Rows, api.CardRow{
				Key: row.Key, Label: optional(row.Label), Split: optional(row.Split), SplitLabel: optional(row.SplitLabel),
				Value: row.Value, Attributes: attributes(row.Attributes),
			})
		}
		out = append(out, view)
	}
	return out, nil
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func attributes(m map[string]string) *map[string]string {
	if len(m) == 0 {
		return nil
	}
	return &m
}

// ownerName is what other users see of a dashboard's owner: the name rather than the address.
func ownerName(p auth.Principal) string {
	if p.Name != "" {
		return p.Name
	}
	return p.Label()
}
