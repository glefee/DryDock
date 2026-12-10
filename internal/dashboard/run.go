package dashboard

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

// Source reads the facts the cards are computed from.
type Source interface {
	VulnFacts(ctx context.Context, since time.Time) ([]store.VulnFact, []store.AcceptanceSpan, error)
	MachineFacts(ctx context.Context) ([]store.MachineFact, error)
	SupportEnds(ctx context.Context) (map[[2]string]*time.Time, error)
	ExceptionFacts(ctx context.Context) ([]store.ExceptionFact, error)
	JobFacts(ctx context.Context, since time.Time) ([]store.JobFact, error)
	GroupFacts(ctx context.Context) (map[uuid.UUID]string, map[uuid.UUID][]uuid.UUID, error)
	TopPackages(ctx context.Context, ids []uuid.UUID, limit int) ([]store.PackageCount, error)
	ComplianceSummary(ctx context.Context, groupID *uuid.UUID, days int, compare time.Duration, now time.Time) (store.ComplianceSummary, error)
}

// Scope is what every card of a dashboard shares: a group of machines, or
// the whole fleet, and a number of days.
type Scope struct {
	Group *uuid.UUID
	Days  int
	Now   time.Time
}

// Row is one value of a card. Key identifies what it counts; Label names
// it when the key is not a word the interface translates.
type Row struct {
	Key        string
	Label      string
	Split      string
	SplitLabel string
	Value      float64
	Attributes map[string]string
}

// Result is the answer to a query. Value and Previous are set when the
// query has no dimension; Previous is the value at the start of the period.
type Result struct {
	Unit     string
	Value    *float64
	Previous *float64
	Rows     []Row
	// Error is set, and nothing else, when the query is refused.
	Error string
}

// Run answers the queries, reading each kind of fact once.
func Run(ctx context.Context, src Source, scope Scope, queries []Query) ([]Result, error) {
	if scope.Days < 1 || scope.Days > 366 {
		return nil, invalid("days out of range")
	}
	r := &runner{ctx: ctx, src: src, scope: scope, day0: startOfDay(scope.Now).AddDate(0, 0, -(scope.Days - 1))}
	out := make([]Result, len(queries))
	for i, q := range queries {
		if err := Validate(q); err != nil {
			out[i] = Result{Error: err.Error()}
			continue
		}
		res, err := r.run(q)
		if errors.Is(err, ErrInvalid) {
			out[i] = Result{Error: err.Error()}
			continue
		}
		if err != nil {
			return nil, err
		}
		res.Unit = UnitOf(q)
		out[i] = res
	}
	return out, nil
}

type runner struct {
	ctx   context.Context
	src   Source
	scope Scope
	day0  time.Time

	groupsRead bool
	groupNames map[uuid.UUID]string
	members    map[uuid.UUID][]uuid.UUID

	vulns    []store.VulnFact
	spans    []store.AcceptanceSpan
	vulnRead bool

	machines     []store.MachineFact
	supportEnds  map[[2]string]*time.Time
	machinesRead bool

	exceptions     []store.ExceptionFact
	exceptionsRead bool

	jobs     []store.JobFact
	jobsRead bool

	summaries map[string]store.ComplianceSummary
}

func startOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func (r *runner) groups() error {
	if r.groupsRead {
		return nil
	}
	var err error
	r.groupNames, r.members, err = r.src.GroupFacts(r.ctx)
	r.groupsRead = err == nil
	return err
}

// inGroups tells whether a machine belongs to the scope and to the card group.
func (r *runner) inGroups(machine uuid.UUID, card *uuid.UUID) bool {
	for _, g := range []*uuid.UUID{r.scope.Group, card} {
		if g != nil && !slices.Contains(r.members[machine], *g) {
			return false
		}
	}
	return true
}

func (r *runner) groupKeys(machine uuid.UUID) []keyed {
	ids := r.members[machine]
	if len(ids) == 0 {
		return []keyed{{key: "none"}}
	}
	out := make([]keyed, 0, len(ids))
	for _, id := range ids {
		out = append(out, keyed{key: id.String(), label: r.groupNames[id]})
	}
	return out
}

func (r *runner) run(q Query) (Result, error) {
	if err := r.groups(); err != nil {
		return Result{}, err
	}
	switch q.Dataset {
	case "vulnerabilities":
		return r.vulnerabilities(q)
	case "compliance":
		return r.compliance(q)
	case "machines":
		return r.machineQuery(q)
	case "exceptions":
		return r.exceptionQuery(q)
	case "operations":
		return r.operations(q)
	case "software":
		return r.software(q)
	}
	return Result{}, invalid("unknown dataset")
}

// keyed is a value of a dimension.
type keyed struct{ key, label string }

func one(key, label string) []keyed { return []keyed{{key, label}} }

// aggregate groups facts by a dimension and an optional split, and applies
// the measure to each group. A measure answers false when it has no value.
func aggregate[F any](facts []F, dim, split func(F) []keyed, measure func([]F) (float64, bool)) (rows []Row, totals map[string]float64) {
	type cell struct{ key, split string }
	groups := map[cell][]F{}
	byKey := map[string][]F{}
	labels := map[string]string{}
	for _, f := range facts {
		for _, k := range dim(f) {
			labels[k.key] = k.label
			byKey[k.key] = append(byKey[k.key], f)
			if split == nil {
				continue
			}
			for _, s := range split(f) {
				labels["\x00"+s.key] = s.label
				groups[cell{k.key, s.key}] = append(groups[cell{k.key, s.key}], f)
			}
		}
	}
	totals = map[string]float64{}
	for key, list := range byKey {
		v, ok := measure(list)
		if !ok {
			continue
		}
		totals[key] = v
		if split == nil {
			rows = append(rows, Row{Key: key, Label: labels[key], Value: v})
		}
	}
	for c, list := range groups {
		if v, ok := measure(list); ok {
			rows = append(rows, Row{Key: c.key, Label: labels[c.key], Split: c.split, SplitLabel: labels["\x00"+c.split], Value: v})
		}
	}
	return rows, totals
}

// Dimensions whose values have a natural order, in that order.
var ordered = map[string][]string{
	"severity":   {"critical", "high", "medium", "low", "unknown"},
	"age":        {"0-7", "8-15", "16-30", "31-90", "90+"},
	"support":    {"ended", "ending", "supported", "unknown"},
	"evaluation": {"recent", "stale", "never"},
	"reboot":     {"yes", "no", "unknown"},
	"state":      {"pending", "active"},
	"kind":       {"waiver", "risk", "evaluation", "check", "apply"},
}

// arrange orders the rows and keeps the first keys of a ranked dimension.
func arrange(rows []Row, totals map[string]float64, dim string, limit int) []Row {
	if limit == 0 {
		limit = 10
	}
	position := func(key string) int {
		if order, ok := ordered[dim]; ok {
			if i := slices.Index(order, key); i >= 0 {
				return i
			}
			return len(order)
		}
		return 0
	}
	splitPos := func(r Row) int {
		for _, order := range ordered {
			if i := slices.Index(order, r.Split); i >= 0 {
				return i
			}
		}
		return 0
	}
	natural := ordered[dim] != nil || dim == "day" || dim == "eol" || dim == "expiry"
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Key != b.Key {
			if natural {
				if pa, pb := position(a.Key), position(b.Key); pa != pb {
					return pa < pb
				}
				return a.Key < b.Key
			}
			if totals[a.Key] != totals[b.Key] {
				return totals[a.Key] > totals[b.Key]
			}
			return cmp.Compare(a.Label+a.Key, b.Label+b.Key) < 0
		}
		if pa, pb := splitPos(a), splitPos(b); pa != pb {
			return pa < pb
		}
		return a.SplitLabel+a.Split < b.SplitLabel+b.Split
	})
	if natural {
		return rows
	}
	kept := map[string]bool{}
	out := rows[:0]
	for _, row := range rows {
		if !kept[row.Key] {
			if len(kept) == limit {
				continue
			}
			kept[row.Key] = true
		}
		out = append(out, row)
	}
	return out
}

func count[F any](list []F) (float64, bool) { return float64(len(list)), true }

func distinct[F any](key func(F) string) func([]F) (float64, bool) {
	return func(list []F) (float64, bool) {
		seen := map[string]bool{}
		for _, f := range list {
			seen[key(f)] = true
		}
		return float64(len(seen)), true
	}
}

func median(values []float64) (float64, bool) {
	if len(values) == 0 {
		return 0, false
	}
	slices.Sort(values)
	n := len(values)
	if n%2 == 1 {
		return values[n/2], true
	}
	return (values[n/2-1] + values[n/2]) / 2, true
}

func days(d time.Duration) float64 { return math.Floor(d.Hours() / 24) }

func ptr(v float64) *float64 { return &v }

// dayKeys are the days of the scope, oldest first, and the instant each ends.
func (r *runner) dayKeys() ([]string, []time.Time) {
	keys := make([]string, r.scope.Days)
	ends := make([]time.Time, r.scope.Days)
	for i := range keys {
		d := r.day0.AddDate(0, 0, i)
		keys[i] = d.Format(time.DateOnly)
		ends[i] = d.AddDate(0, 0, 1)
		if ends[i].After(r.scope.Now) {
			ends[i] = r.scope.Now
		}
	}
	return keys, ends
}

// fillDays adds a zero for the days without a row, when zero means nothing happened.
func (r *runner) fillDays(rows []Row) []Row {
	keys, _ := r.dayKeys()
	have := map[string]bool{}
	for _, row := range rows {
		have[row.Key] = true
	}
	for _, k := range keys {
		if !have[k] {
			rows = append(rows, Row{Key: k})
		}
	}
	return rows
}

func formatFloat(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
