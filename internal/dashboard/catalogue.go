// Package dashboard computes the cards of the dashboards. A card asks a
// dataset of the catalogue for a measure, grouped by a dimension; there is
// no free query, so a card reads only what the catalogue exposes.
package dashboard

import (
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
)

// Units of a measure.
const (
	UnitCount   = "count"
	UnitPercent = "percent"
	UnitDays    = "days"
)

// Visuals a card can use.
var Visuals = []string{"indicator", "line", "area", "bars", "columns", "donut", "table", "heatmap"}

// Filter names.
const (
	FilterGroup      = "group"
	FilterSeverity   = "severityMin"
	FilterExploited  = "exploited"
	FilterFixable    = "fixable"
	FilterMinAge     = "minAgeDays"
	FilterStatus     = "status"
	FilterSupport    = "support"
	FilterReboot     = "reboot"
	FilterEvaluation = "evaluation"
	FilterExpires    = "expiresWithinDays"
	FilterState      = "state"
	FilterKind       = "kind"
)

// Measure is what a card counts or averages.
type Measure struct {
	Key  string
	Unit string
	// Dimensions are those the measure can be grouped by; "" is none.
	Dimensions []string
}

// Dataset is a family of facts with what can be asked of it.
type Dataset struct {
	Key        string
	Measures   []Measure
	Dimensions []string
	// Splits are the dimensions a second level can use.
	Splits  []string
	Filters []string
}

// Catalogue lists everything a card can ask.
var Catalogue = []Dataset{
	{
		Key: "vulnerabilities",
		Measures: []Measure{
			{Key: "cves", Unit: UnitCount, Dimensions: []string{"", "day", "machine", "group", "severity", "os", "package", "cve", "age"}},
			{Key: "machines", Unit: UnitCount, Dimensions: []string{"", "day", "group", "severity", "os", "package", "cve"}},
			{Key: "findings", Unit: UnitCount, Dimensions: []string{"", "day", "machine", "group", "severity", "os", "package", "age"}},
			{Key: "maxEpss", Unit: UnitPercent, Dimensions: []string{"", "machine", "group", "os", "package"}},
			{Key: "medianAge", Unit: UnitDays, Dimensions: []string{"", "machine", "group", "severity", "os"}},
			{Key: "medianFixDays", Unit: UnitDays, Dimensions: []string{"", "group", "severity", "os"}},
		},
		Dimensions: []string{"day", "machine", "group", "severity", "os", "package", "cve", "age"},
		Splits:     []string{"severity", "group", "os"},
		Filters:    []string{FilterGroup, FilterSeverity, FilterExploited, FilterFixable, FilterMinAge},
	},
	{
		Key: "compliance",
		Measures: []Measure{
			{Key: "score", Unit: UnitPercent, Dimensions: []string{"", "day", "group", "machine", "os"}},
			{Key: "waivedScore", Unit: UnitPercent, Dimensions: []string{"", "day", "group"}},
		},
		Dimensions: []string{"day", "group", "machine", "os"},
	},
	{
		Key: "machines",
		Measures: []Measure{
			{Key: "machines", Unit: UnitCount, Dimensions: []string{"", "status", "os", "group", "support", "eol", "reboot", "evaluation", "machine"}},
			{Key: "share", Unit: UnitPercent, Dimensions: []string{"", "status", "os", "group", "support", "reboot", "evaluation"}},
		},
		Dimensions: []string{"status", "os", "group", "support", "eol", "reboot", "evaluation", "machine"},
		Splits:     []string{"status", "support", "evaluation", "reboot"},
		Filters:    []string{FilterGroup, FilterStatus, FilterSupport, FilterReboot, FilterEvaluation},
	},
	{
		Key: "exceptions",
		Measures: []Measure{
			{Key: "exceptions", Unit: UnitCount, Dimensions: []string{"", "kind", "state", "expiry", "group", "item"}},
		},
		Dimensions: []string{"kind", "state", "expiry", "group", "item"},
		Splits:     []string{"kind", "state"},
		Filters:    []string{FilterGroup, FilterExpires, FilterState, FilterKind},
	},
	{
		Key: "operations",
		Measures: []Measure{
			{Key: "jobs", Unit: UnitCount, Dimensions: []string{"", "day", "kind", "status", "machine"}},
		},
		Dimensions: []string{"day", "kind", "status", "machine"},
		Splits:     []string{"kind", "status"},
		Filters:    []string{FilterGroup, FilterKind, FilterStatus},
	},
	{
		Key: "software",
		Measures: []Measure{
			{Key: "machines", Unit: UnitCount, Dimensions: []string{"package"}},
		},
		Dimensions: []string{"package"},
		Filters:    []string{FilterGroup},
	},
}

// Values the enumerated filters accept.
var (
	severities  = []string{"low", "medium", "high", "critical"}
	statusValue = map[string][]string{
		"machines":   {"ok", "failing"},
		"operations": {"succeeded", "failed", "running"},
	}
	kindValue = map[string][]string{
		"exceptions": {"waiver", "risk"},
		"operations": {"evaluation", "check", "apply"},
	}
	supportValues    = []string{"ended", "ending", "supported", "unknown"}
	evaluationValues = []string{"recent", "stale", "never"}
	stateValues      = []string{"pending", "active"}
)

// MaxLimit is the most rows a card shows.
const MaxLimit = 50

// Filters narrow the facts of a card. A nil or empty field does not filter.
type Filters struct {
	Group       *uuid.UUID `json:"groupId,omitempty"`
	SeverityMin string     `json:"severityMin,omitempty"`
	Exploited   *bool      `json:"exploited,omitempty"`
	Fixable     *bool      `json:"fixable,omitempty"`
	MinAgeDays  *int       `json:"minAgeDays,omitempty"`
	Status      string     `json:"status,omitempty"`
	Support     string     `json:"support,omitempty"`
	Reboot      *bool      `json:"reboot,omitempty"`
	Evaluation  string     `json:"evaluation,omitempty"`
	ExpiresDays *int       `json:"expiresWithinDays,omitempty"`
	State       string     `json:"state,omitempty"`
	Kind        string     `json:"kind,omitempty"`
}

// Query is what a card asks.
type Query struct {
	Dataset   string  `json:"dataset"`
	Measure   string  `json:"measure"`
	Dimension string  `json:"dimension,omitempty"`
	Split     string  `json:"split,omitempty"`
	Filters   Filters `json:"filters"`
	// Limit keeps the first rows, 0 for the default of 10.
	Limit int `json:"limit,omitempty"`
}

// ErrInvalid wraps the reason a query is refused.
var ErrInvalid = errors.New("invalid card query")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func dataset(key string) *Dataset {
	for i := range Catalogue {
		if Catalogue[i].Key == key {
			return &Catalogue[i]
		}
	}
	return nil
}

func (d *Dataset) measure(key string) *Measure {
	for i := range d.Measures {
		if d.Measures[i].Key == key {
			return &d.Measures[i]
		}
	}
	return nil
}

// Validate refuses a query the catalogue does not offer.
func Validate(q Query) error {
	d := dataset(q.Dataset)
	if d == nil {
		return invalid("unknown dataset %q", q.Dataset)
	}
	m := d.measure(q.Measure)
	if m == nil {
		return invalid("unknown measure %q", q.Measure)
	}
	if !slices.Contains(m.Dimensions, q.Dimension) {
		return invalid("measure %q cannot be grouped by %q", q.Measure, q.Dimension)
	}
	if q.Split != "" && (q.Dimension == "" || q.Split == q.Dimension || !slices.Contains(d.Splits, q.Split) || !slices.Contains(m.Dimensions, q.Split)) {
		return invalid("cannot split by %q", q.Split)
	}
	if q.Limit < 0 || q.Limit > MaxLimit {
		return invalid("limit out of range")
	}
	f := q.Filters
	used := map[string]bool{
		FilterGroup: f.Group != nil, FilterSeverity: f.SeverityMin != "", FilterExploited: f.Exploited != nil,
		FilterFixable: f.Fixable != nil, FilterMinAge: f.MinAgeDays != nil, FilterStatus: f.Status != "",
		FilterSupport: f.Support != "", FilterReboot: f.Reboot != nil, FilterEvaluation: f.Evaluation != "",
		FilterExpires: f.ExpiresDays != nil, FilterState: f.State != "", FilterKind: f.Kind != "",
	}
	for name, on := range used {
		if on && !slices.Contains(d.Filters, name) {
			return invalid("dataset %q has no filter %q", d.Key, name)
		}
	}
	switch {
	case f.SeverityMin != "" && !slices.Contains(severities, f.SeverityMin):
		return invalid("unknown severity")
	case f.MinAgeDays != nil && (*f.MinAgeDays < 0 || *f.MinAgeDays > 3650):
		return invalid("age out of range")
	case f.ExpiresDays != nil && (*f.ExpiresDays < 0 || *f.ExpiresDays > 3650):
		return invalid("expiry out of range")
	case f.Status != "" && !slices.Contains(statusValue[d.Key], f.Status):
		return invalid("unknown status")
	case f.Kind != "" && !slices.Contains(kindValue[d.Key], f.Kind):
		return invalid("unknown kind")
	case f.Support != "" && !slices.Contains(supportValues, f.Support):
		return invalid("unknown support")
	case f.Evaluation != "" && !slices.Contains(evaluationValues, f.Evaluation):
		return invalid("unknown evaluation")
	case f.State != "" && !slices.Contains(stateValues, f.State):
		return invalid("unknown state")
	}
	return nil
}

// UnitOf returns the unit of a valid query.
func UnitOf(q Query) string {
	if d := dataset(q.Dataset); d != nil {
		if m := d.measure(q.Measure); m != nil {
			return m.Unit
		}
	}
	return UnitCount
}
