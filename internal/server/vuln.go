package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/software"
	"drydock/internal/store"
)

var cveIDRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

var vulnIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{2,79}$`)

func narrow(f *float64) *float32 {
	if f == nil {
		return nil
	}
	v := float32(*f)
	return &v
}

func vulnerabilityView(v store.Vulnerability) api.Vulnerability {
	packages := v.Packages
	if packages == nil {
		packages = []string{}
	}
	view := api.Vulnerability{
		Id: v.ID, Severity: api.VulnSeverity(v.Severity), Score: float32(v.Score), Epss: narrow(v.EPSS), Percentile: narrow(v.Percentile),
		Exploited: v.Exploited, Ransomware: v.Ransomware, Machines: v.Machines, Accepted: v.Accepted, Packages: packages, Fixable: v.Fixable,
	}
	if v.Title != "" {
		view.Title = &v.Title
	}
	if v.Summary != "" {
		view.Summary = &v.Summary
	}
	return view
}

func (h *handlers) ListVulnerabilityStacks(ctx context.Context, request api.ListVulnerabilityStacksRequestObject) (api.ListVulnerabilityStacksResponseObject, error) {
	list, err := h.db.VulnStacks(ctx, request.Params.Group)
	if err != nil {
		return nil, err
	}
	out := make(api.ListVulnerabilityStacks200JSONResponse, 0, len(list))
	for _, st := range list {
		name := st.Name
		if st.Kind == "app" {
			if known, ok := software.StackName(st.Name); ok {
				name = known
			}
		}
		view := api.VulnStack{Key: st.Key, Kind: api.VulnStackKind(st.Kind), Name: name, Machines: st.Machines, Total: st.Total, Exploited: st.Exploited}
		view.BySeverity.Critical, view.BySeverity.High, view.BySeverity.Medium = st.BySeverity["critical"], st.BySeverity["high"], st.BySeverity["medium"]
		view.BySeverity.Low, view.BySeverity.Unknown = st.BySeverity["low"], st.BySeverity["unknown"]
		out = append(out, view)
	}
	return out, nil
}

// cveRecord returns what the CVE List says of a CVE; a record never read is
// fetched at once, briefly, so that the page does not wait for the next
// synchronisation.
func (h *handlers) cveRecord(ctx context.Context, cve string) *api.CVERecord {
	r, err := h.db.CVERecord(ctx, cve)
	if errors.Is(err, store.ErrNotFound) && h.feeds != nil && cveIDRE.MatchString(cve) {
		quick, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if h.feeds.Describe(quick, cve) == nil {
			r, err = h.db.CVERecord(ctx, cve)
		}
	}
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			h.logger.Warn("cve record not read", "cve", cve, "error", err)
		}
		return nil
	}
	if r.State == "MISSING" {
		return nil
	}
	out := &api.CVERecord{
		State: api.CVERecordState(r.State), Assigner: r.Assigner, Title: r.Title, Description: r.Description, Published: r.Published, Updated: r.Updated,
		FetchedAt: r.FetchedAt, Url: "https://www.cve.org/CVERecord?id=" + url.QueryEscape(cve),
	}
	out.Weaknesses = make([]api.CVEWeakness, 0, len(r.Weaknesses))
	for _, w := range r.Weaknesses {
		out.Weaknesses = append(out.Weaknesses, api.CVEWeakness{Id: w.ID, Name: w.Name})
	}
	out.References = make([]api.CVEReference, 0, len(r.References))
	for _, ref := range r.References {
		item := api.CVEReference{Url: ref.URL}
		if ref.Name != "" {
			item.Name = &ref.Name
		}
		if len(ref.Tags) > 0 {
			item.Tags = &ref.Tags
		}
		out.References = append(out.References, item)
	}
	return out
}

func (h *handlers) ListVulnerabilities(ctx context.Context, request api.ListVulnerabilitiesRequestObject) (api.ListVulnerabilitiesResponseObject, error) {
	p := request.Params
	filter := store.VulnFilter{MachineID: p.Machine, GroupID: p.Group}
	if p.Q != nil {
		filter.Query = strings.ToLower(strings.TrimSpace(*p.Q))
	}
	if p.Severity != nil {
		if !p.Severity.Valid() {
			return nil, fail(http.StatusBadRequest, "bad_request", "unknown severity")
		}
		filter.Severity = string(*p.Severity)
	}
	filter.Exploited = p.Exploited != nil && *p.Exploited
	if p.Stack != nil {
		filter.Stack = *p.Stack
	}
	list, err := h.db.ListVulnerabilities(ctx, filter, 1000)
	if err != nil {
		return nil, err
	}
	out := make(api.ListVulnerabilities200JSONResponse, 0, len(list))
	for _, v := range list {
		out = append(out, vulnerabilityView(v))
	}
	return out, nil
}

func (h *handlers) GetVulnerability(ctx context.Context, request api.GetVulnerabilityRequestObject) (api.GetVulnerabilityResponseObject, error) {
	if !vulnIDRE.MatchString(request.VulnId) {
		return nil, fail(http.StatusNotFound, "not_found", "no such resource")
	}
	v, err := h.db.Vulnerability(ctx, request.VulnId)
	if err != nil {
		return nil, storeFailure(err)
	}
	base := vulnerabilityView(v.Vulnerability)
	out := api.GetVulnerability200JSONResponse{
		Id: base.Id, Severity: base.Severity, Score: base.Score, Epss: base.Epss, Percentile: base.Percentile, Exploited: base.Exploited,
		Ransomware: base.Ransomware, Machines: base.Machines, Accepted: base.Accepted, Packages: base.Packages, Fixable: base.Fixable,
		Advisories: make([]api.Advisory, 0, len(v.Advisories)), Affected: make([]api.AffectedPackage, 0, len(v.Affected)),
		Title: base.Title, Summary: base.Summary, Record: h.cveRecord(ctx, request.VulnId),
	}
	if v.ExploitedName != "" {
		out.ExploitedName = &v.ExploitedName
	}
	if v.ExploitedSince != nil {
		out.ExploitedSince = &openapi_types.Date{Time: *v.ExploitedSince}
	}
	for _, a := range v.Advisories {
		out.Advisories = append(out.Advisories, api.Advisory{
			Id: a.ID, Summary: a.Summary, Details: a.Details, Url: a.URL, Severity: api.VulnSeverity(a.Severity), Score: float32(a.Score), Published: a.Published,
		})
	}
	for _, a := range v.Affected {
		out.Affected = append(out.Affected, api.AffectedPackage{
			Machine: api.MachineRef{Id: a.MachineID, Name: a.MachineName}, AdvisoryId: a.AdvisoryID, Package: a.Package,
			Installed: a.Installed, Fixed: a.Fixed, Image: a.Image, Accepted: a.Accepted,
		})
	}
	return out, nil
}

func (h *handlers) ListVulnerabilityFeeds(ctx context.Context, _ api.ListVulnerabilityFeedsRequestObject) (api.ListVulnerabilityFeedsResponseObject, error) {
	feeds, err := h.db.Feeds(ctx)
	if err != nil {
		return nil, err
	}
	out := api.ListVulnerabilityFeeds200JSONResponse{Enabled: h.feeds != nil, Feeds: make([]api.Feed, 0, len(feeds))}
	for _, f := range feeds {
		releases := f.Ecosystems
		if releases == nil {
			releases = []string{}
		}
		out.Feeds = append(out.Feeds, api.Feed{Name: f.Name, FetchedAt: f.FetchedAt, TriedAt: f.TriedAt, Error: f.Error, Entries: f.Entries, Releases: releases})
	}
	return out, nil
}

func (h *handlers) SyncVulnerabilityFeeds(ctx context.Context, _ api.SyncVulnerabilityFeedsRequestObject) (api.SyncVulnerabilityFeedsResponseObject, error) {
	if h.feeds == nil {
		return nil, fail(http.StatusConflict, "feeds_disabled", "this server is configured not to read vulnerability feeds")
	}
	p := caller(ctx)
	h.audit(ctx, store.AuditEvent{Actor: p.Label(), ActorID: &p.UserID, Action: "vulnfeeds.sync", Outcome: store.OutcomeSuccess, SourceIP: sourceIPFrom(ctx)})
	h.feeds.Trigger()
	return api.SyncVulnerabilityFeeds202Response{}, nil
}

func riskView(r store.RiskAcceptance) api.RiskAcceptance {
	return api.RiskAcceptance{
		Id: r.ID, Cve: r.CVE, MachineId: r.MachineID, GroupId: r.GroupID, Target: r.Target, Justification: r.Justification, ExpiresAt: r.ExpiresAt,
		RequestedBy: r.RequestedLabel, ApprovedBy: r.ApprovedLabel, ApprovedAt: r.ApprovedAt, RevokedBy: r.RevokedLabel, RevokedAt: r.RevokedAt,
		State: api.RiskAcceptanceState(r.State), CreatedAt: r.CreatedAt,
	}
}

func (h *handlers) ListRiskAcceptances(ctx context.Context, request api.ListRiskAcceptancesRequestObject) (api.ListRiskAcceptancesResponseObject, error) {
	cve := ""
	if request.Params.Cve != nil {
		cve = *request.Params.Cve
	}
	list, err := h.db.ListRiskAcceptances(ctx, cve)
	if err != nil {
		return nil, err
	}
	out := make(api.ListRiskAcceptances200JSONResponse, 0, len(list))
	for _, r := range list {
		out = append(out, riskView(r))
	}
	return out, nil
}

func (h *handlers) CreateRiskAcceptance(ctx context.Context, request api.CreateRiskAcceptanceRequestObject) (api.CreateRiskAcceptanceResponseObject, error) {
	body := request.Body
	if body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	justification := strings.TrimSpace(body.Justification)
	switch {
	case !vulnIDRE.MatchString(body.Cve):
		return nil, fail(http.StatusBadRequest, "invalid_reference", "the vulnerability identifier is not valid")
	case utf8.RuneCountInString(justification) < minJustification || len(justification) > maxJustification:
		return nil, fail(http.StatusBadRequest, "justification_required", "a justification of at least 10 characters is required")
	case !body.ExpiresAt.After(time.Now()) || body.ExpiresAt.After(time.Now().Add(maxWaiverDuration)):
		return nil, fail(http.StatusBadRequest, "invalid_expiry", "the expiry date must be in the future, one year away at most")
	case (body.MachineId == nil) == (body.GroupId == nil):
		return nil, fail(http.StatusBadRequest, "invalid_reference", "a risk acceptance covers either a machine or a group")
	}
	p := caller(ctx)
	in := store.RiskInput{
		CVE: body.Cve, MachineID: body.MachineId, GroupID: body.GroupId, Justification: justification, ExpiresAt: body.ExpiresAt,
		RequestedBy: p.UserID, RequestedLabel: p.Label(),
	}
	r, err := h.db.CreateRiskAcceptance(ctx, in, h.event(ctx, "risk.request", ""))
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CreateRiskAcceptance201JSONResponse(riskView(r)), nil
}

func (h *handlers) ApproveRiskAcceptance(ctx context.Context, request api.ApproveRiskAcceptanceRequestObject) (api.ApproveRiskAcceptanceResponseObject, error) {
	p := caller(ctx)
	r, err := h.db.ApproveRiskAcceptance(ctx, request.RiskId, p.UserID, p.Label(), h.event(ctx, "risk.approve", ""))
	switch {
	case errors.Is(err, store.ErrSamePerson):
		return nil, fail(http.StatusForbidden, "same_person", "a risk acceptance is approved by someone else than its author")
	case errors.Is(err, store.ErrNotFound):
		return nil, fail(http.StatusConflict, "waiver_not_pending", "this request no longer waits for an approval")
	case err != nil:
		return nil, storeFailure(err)
	}
	return api.ApproveRiskAcceptance200JSONResponse(riskView(r)), nil
}

func (h *handlers) RevokeRiskAcceptance(ctx context.Context, request api.RevokeRiskAcceptanceRequestObject) (api.RevokeRiskAcceptanceResponseObject, error) {
	p := caller(ctx)
	current, err := h.db.RiskAcceptance(ctx, request.RiskId)
	if err != nil {
		return nil, storeFailure(err)
	}
	// An administrator ends any acceptance; an operator only the ones they asked for.
	if p.Role != auth.RoleAdmin && current.RequestedBy != p.UserID {
		return nil, fail(http.StatusForbidden, "forbidden", "only an administrator or the author ends a risk acceptance")
	}
	r, err := h.db.RevokeRiskAcceptance(ctx, request.RiskId, p.Label(), h.event(ctx, "risk.revoke", ""))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, fail(http.StatusConflict, "waiver_ended", "this risk acceptance has already ended")
	case err != nil:
		return nil, storeFailure(err)
	}
	return api.RevokeRiskAcceptance200JSONResponse(riskView(r)), nil
}
