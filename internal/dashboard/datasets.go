package dashboard

import (
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

func ageBucket(d float64) string {
	switch {
	case d <= 7:
		return "0-7"
	case d <= 15:
		return "8-15"
	case d <= 30:
		return "16-30"
	case d <= 90:
		return "31-90"
	}
	return "90+"
}

func (r *runner) readVulns() error {
	if r.vulnRead {
		return nil
	}
	var err error
	r.vulns, r.spans, err = r.src.VulnFacts(r.ctx, r.day0)
	r.vulnRead = err == nil
	return err
}

// accepted tells whether a risk acceptance covered the fact at t.
func (r *runner) accepted(f store.VulnFact, t time.Time) bool {
	for _, s := range r.spans {
		if s.CVE != f.CVE || t.Before(s.From) || !t.Before(s.To) {
			continue
		}
		if s.MachineID != nil && *s.MachineID == f.MachineID || s.GroupID != nil && slices.Contains(r.members[f.MachineID], *s.GroupID) {
			return true
		}
	}
	return false
}

// openAt keeps the facts open and not accepted at t.
func (r *runner) openAt(facts []store.VulnFact, t time.Time) []store.VulnFact {
	var out []store.VulnFact
	for _, f := range facts {
		if f.FirstSeen.After(t) || f.ResolvedAt != nil && !f.ResolvedAt.After(t) || r.accepted(f, t) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (r *runner) vulnerabilities(q Query) (Result, error) {
	if err := r.readVulns(); err != nil {
		return Result{}, err
	}
	now := r.scope.Now
	f := q.Filters
	var facts []store.VulnFact
	for _, v := range r.vulns {
		switch {
		case !r.inGroups(v.MachineID, f.Group),
			f.SeverityMin != "" && severityRank[v.Severity] < severityRank[f.SeverityMin],
			f.Exploited != nil && v.KEV != *f.Exploited,
			f.Fixable != nil && (v.ResolvedAt != nil || v.Fixable != *f.Fixable),
			f.MinAgeDays != nil && days(now.Sub(v.FirstSeen)) < float64(*f.MinAgeDays):
			continue
		}
		facts = append(facts, v)
	}

	var measure func([]store.VulnFact) (float64, bool)
	switch q.Measure {
	case "cves":
		measure = distinct(func(v store.VulnFact) string { return v.CVE })
	case "machines":
		measure = distinct(func(v store.VulnFact) string { return v.MachineID.String() })
	case "findings":
		measure = count[store.VulnFact]
	case "maxEpss":
		measure = func(list []store.VulnFact) (float64, bool) {
			best, ok := 0.0, false
			for _, v := range list {
				if v.EPSS != nil {
					best, ok = max(best, *v.EPSS*100), true
				}
			}
			return best, ok
		}
	case "medianAge":
		measure = func(list []store.VulnFact) (float64, bool) {
			ages := make([]float64, 0, len(list))
			for _, v := range list {
				ages = append(ages, days(now.Sub(v.FirstSeen)))
			}
			return median(ages)
		}
	case "medianFixDays":
		measure = func(list []store.VulnFact) (float64, bool) {
			var fixes []float64
			for _, v := range list {
				if v.ResolvedAt != nil {
					fixes = append(fixes, days(v.ResolvedAt.Sub(v.FirstSeen)))
				}
			}
			return median(fixes)
		}
	}

	dim := func(name string) func(store.VulnFact) []keyed {
		switch name {
		case "machine":
			return func(v store.VulnFact) []keyed { return one(v.MachineID.String(), v.Machine) }
		case "group":
			return func(v store.VulnFact) []keyed { return r.groupKeys(v.MachineID) }
		case "severity":
			return func(v store.VulnFact) []keyed { return one(v.Severity, "") }
		case "os":
			return func(v store.VulnFact) []keyed { return one(v.OS, v.OS) }
		case "package":
			return func(v store.VulnFact) []keyed { return one(v.Package, v.Package) }
		case "cve":
			return func(v store.VulnFact) []keyed { return one(v.CVE, v.CVE) }
		case "age":
			return func(v store.VulnFact) []keyed { return one(ageBucket(days(now.Sub(v.FirstSeen))), "") }
		}
		return nil
	}

	// Fixes are counted over the period; everything else is what is open.
	current := r.openAt(facts, now)
	if q.Measure == "medianFixDays" {
		current = nil
		for _, v := range facts {
			if v.ResolvedAt != nil && !v.ResolvedAt.Before(r.day0) {
				current = append(current, v)
			}
		}
	}
	if q.Dimension == "package" {
		current = slices.DeleteFunc(current, func(v store.VulnFact) bool { return v.Package == "" })
	}

	switch q.Dimension {
	case "":
		res := Result{}
		if v, ok := measure(current); ok {
			res.Value = ptr(v)
		}
		if q.Measure != "medianFixDays" && q.Measure != "medianAge" {
			if v, ok := measure(r.openAt(facts, r.day0)); ok {
				res.Previous = ptr(v)
			}
		}
		return res, nil
	case "day":
		keys, ends := r.dayKeys()
		var rows []Row
		for i, key := range keys {
			open := r.openAt(facts, ends[i])
			if q.Split == "" {
				v, _ := measure(open)
				rows = append(rows, Row{Key: key, Value: v})
				continue
			}
			parts, _ := aggregate(open, dim(q.Split), nil, measure)
			for _, p := range parts {
				rows = append(rows, Row{Key: key, Split: p.Key, SplitLabel: p.Label, Value: p.Value})
			}
		}
		return Result{Rows: rows}, nil
	}

	var split func(store.VulnFact) []keyed
	if q.Split != "" {
		split = dim(q.Split)
	}
	rows, totals := aggregate(current, dim(q.Dimension), split, measure)
	rows = arrange(rows, totals, q.Dimension, q.Limit)
	if q.Dimension == "cve" {
		rows = r.cveRows(rows, current)
	}
	return Result{Rows: rows}, nil
}

// cveRows orders the CVEs by urgency and adds what a table shows of them.
func (r *runner) cveRows(rows []Row, open []store.VulnFact) []Row {
	type info struct {
		kev      bool
		epss     float64
		score    float64
		severity string
		age      float64
		machines map[uuid.UUID]bool
	}
	infos := map[string]*info{}
	for _, v := range open {
		in := infos[v.CVE]
		if in == nil {
			in = &info{machines: map[uuid.UUID]bool{}}
			infos[v.CVE] = in
		}
		in.kev = in.kev || v.KEV
		if v.EPSS != nil {
			in.epss = max(in.epss, *v.EPSS)
		}
		in.score = max(in.score, v.Score)
		if severityRank[v.Severity] > severityRank[in.severity] {
			in.severity = v.Severity
		}
		in.age = max(in.age, days(r.scope.Now.Sub(v.FirstSeen)))
		in.machines[v.MachineID] = true
	}
	for i := range rows {
		in := infos[rows[i].Key]
		if in == nil {
			continue
		}
		rows[i].Attributes = map[string]string{
			"kev": fmt.Sprint(in.kev), "epss": formatFloat(in.epss * 100), "cvss": formatFloat(in.score),
			"severity": in.severity, "machines": fmt.Sprint(len(in.machines)), "ageDays": formatFloat(in.age),
		}
	}
	slices.SortStableFunc(rows, func(a, b Row) int {
		ia, ib := infos[a.Key], infos[b.Key]
		if ia == nil || ib == nil {
			return 0
		}
		switch {
		case ia.kev != ib.kev:
			if ia.kev {
				return -1
			}
			return 1
		case ia.epss != ib.epss:
			if ia.epss > ib.epss {
				return -1
			}
			return 1
		case severityRank[ia.severity] != severityRank[ib.severity]:
			return severityRank[ib.severity] - severityRank[ia.severity]
		}
		return 0
	})
	return rows
}

func (r *runner) compliance(q Query) (Result, error) {
	if q.Dimension == "machine" || q.Dimension == "os" {
		if err := r.readMachines(); err != nil {
			return Result{}, err
		}
		var facts []store.MachineFact
		for _, m := range r.machines {
			if m.Score != nil && r.inGroups(m.ID, nil) {
				facts = append(facts, m)
			}
		}
		dim := func(m store.MachineFact) []keyed { return one(m.ID.String(), m.Name) }
		if q.Dimension == "os" {
			dim = func(m store.MachineFact) []keyed { return one(m.OS, m.OS) }
		}
		rows, totals := aggregate(facts, dim, nil, func(list []store.MachineFact) (float64, bool) {
			sum := 0.0
			for _, m := range list {
				sum += *m.Score
			}
			return sum / float64(len(list)), len(list) > 0
		})
		// The least compliant first: they are the ones to look at.
		for k, v := range totals {
			totals[k] = 100 - v
		}
		return Result{Rows: arrange(rows, totals, q.Dimension, q.Limit)}, nil
	}

	key := fmt.Sprint(r.scope.Group)
	p, ok := r.summaries[key]
	if !ok {
		var err error
		if p, err = r.src.ComplianceSummary(r.ctx, r.scope.Group, r.scope.Days, time.Duration(r.scope.Days)*24*time.Hour, r.scope.Now); err != nil {
			return Result{}, err
		}
		if r.summaries == nil {
			r.summaries = map[string]store.ComplianceSummary{}
		}
		r.summaries[key] = p
	}
	waived := q.Measure == "waivedScore"
	switch q.Dimension {
	case "":
		res := Result{Value: p.Score, Previous: p.Before}
		if waived {
			res.Value, res.Previous = p.Waived, nil
			if len(p.History) > 0 && p.Before != nil {
				res.Previous = ptr(p.History[0].Waived)
			}
		}
		return res, nil
	case "day":
		var rows []Row
		for _, d := range p.History {
			v := d.Score
			if waived {
				v = d.Waived
			}
			rows = append(rows, Row{Key: d.Day.Format(time.DateOnly), Value: v})
		}
		return Result{Rows: rows}, nil
	}
	var rows []Row
	totals := map[string]float64{}
	for _, g := range p.Groups {
		v := g.Score
		if waived {
			v = g.Waived
		}
		if v == nil {
			continue
		}
		rows = append(rows, Row{Key: g.ID.String(), Label: g.Name, Value: *v})
		totals[g.ID.String()] = 100 - *v
	}
	return Result{Rows: arrange(rows, totals, "group", q.Limit)}, nil
}

func (r *runner) readMachines() error {
	if r.machinesRead {
		return nil
	}
	var err error
	if r.machines, err = r.src.MachineFacts(r.ctx); err != nil {
		return err
	}
	if r.supportEnds, err = r.src.SupportEnds(r.ctx); err != nil {
		return err
	}
	r.machinesRead = true
	return nil
}

func (r *runner) support(m store.MachineFact) (string, *time.Time) {
	eol, known := r.supportEnds[[2]string{m.OSID, m.OSVersion}]
	switch {
	case !known:
		return "unknown", nil
	case eol == nil:
		return "supported", nil
	case !eol.After(r.scope.Now):
		return "ended", eol
	case eol.Before(r.scope.Now.AddDate(0, 6, 0)):
		return "ending", eol
	}
	return "supported", eol
}

func (r *runner) evaluation(m store.MachineFact) string {
	switch {
	case m.EvaluatedAt == nil:
		return "never"
	case r.scope.Now.Sub(*m.EvaluatedAt) <= 7*24*time.Hour:
		return "recent"
	}
	return "stale"
}

func reboot(m store.MachineFact) string {
	switch {
	case m.Reboot == nil:
		return "unknown"
	case *m.Reboot:
		return "yes"
	}
	return "no"
}

func (r *runner) machineQuery(q Query) (Result, error) {
	if err := r.readMachines(); err != nil {
		return Result{}, err
	}
	f := q.Filters
	var scoped, facts []store.MachineFact
	for _, m := range r.machines {
		if !r.inGroups(m.ID, f.Group) {
			continue
		}
		scoped = append(scoped, m)
		support, _ := r.support(m)
		failing := m.Status != "ok" && m.Status != "unknown"
		switch {
		case f.Status == "ok" && m.Status != "ok", f.Status == "failing" && !failing,
			f.Support != "" && support != f.Support,
			f.Reboot != nil && (m.Reboot == nil || *m.Reboot != *f.Reboot),
			f.Evaluation != "" && r.evaluation(m) != f.Evaluation:
			continue
		}
		facts = append(facts, m)
	}
	measure := count[store.MachineFact]
	if q.Measure == "share" {
		measure = func(list []store.MachineFact) (float64, bool) {
			if len(scoped) == 0 {
				return 0, false
			}
			return float64(len(list)) * 100 / float64(len(scoped)), true
		}
	}
	dim := func(name string) func(store.MachineFact) []keyed {
		switch name {
		case "status":
			return func(m store.MachineFact) []keyed { return one(m.Status, "") }
		case "os":
			return func(m store.MachineFact) []keyed { return one(m.OS, m.OS) }
		case "group":
			return func(m store.MachineFact) []keyed { return r.groupKeys(m.ID) }
		case "support":
			return func(m store.MachineFact) []keyed { s, _ := r.support(m); return one(s, "") }
		case "eol":
			return func(m store.MachineFact) []keyed {
				s, eol := r.support(m)
				if eol == nil {
					return nil
				}
				if s == "ended" {
					return one("ended", "")
				}
				return one(fmt.Sprintf("%d-Q%d", eol.Year(), (int(eol.Month())+2)/3), "")
			}
		case "reboot":
			return func(m store.MachineFact) []keyed { return one(reboot(m), "") }
		case "evaluation":
			return func(m store.MachineFact) []keyed { return one(r.evaluation(m), "") }
		case "machine":
			return func(m store.MachineFact) []keyed { return one(m.ID.String(), m.Name) }
		}
		return nil
	}
	if q.Dimension == "" {
		v, ok := measure(facts)
		res := Result{}
		if ok {
			res.Value = ptr(v)
		}
		return res, nil
	}
	var split func(store.MachineFact) []keyed
	if q.Split != "" {
		split = dim(q.Split)
	}
	rows, totals := aggregate(facts, dim(q.Dimension), split, measure)
	if q.Dimension == "eol" {
		slices.SortFunc(rows, func(a, b Row) int {
			if (a.Key == "ended") != (b.Key == "ended") {
				if a.Key == "ended" {
					return -1
				}
				return 1
			}
			if a.Key < b.Key {
				return -1
			}
			return 1
		})
	} else {
		rows = arrange(rows, totals, q.Dimension, q.Limit)
	}
	if q.Dimension == "machine" {
		byID := map[string]store.MachineFact{}
		for _, m := range facts {
			byID[m.ID.String()] = m
		}
		for i := range rows {
			m := byID[rows[i].Key]
			s, eol := r.support(m)
			rows[i].Attributes = map[string]string{"status": m.Status, "os": m.OS, "support": s, "evaluation": r.evaluation(m), "reboot": reboot(m)}
			if eol != nil {
				rows[i].Attributes["eol"] = eol.Format(time.DateOnly)
			}
			if m.EvaluatedAt != nil {
				rows[i].Attributes["evaluatedAt"] = m.EvaluatedAt.UTC().Format(time.RFC3339)
			}
		}
	}
	return Result{Rows: rows}, nil
}

func (r *runner) exceptionQuery(q Query) (Result, error) {
	if !r.exceptionsRead {
		var err error
		if r.exceptions, err = r.src.ExceptionFacts(r.ctx); err != nil {
			return Result{}, err
		}
		r.exceptionsRead = true
	}
	f := q.Filters
	covers := func(e store.ExceptionFact, g *uuid.UUID) bool {
		if g == nil {
			return true
		}
		if e.GroupID != nil {
			return *e.GroupID == *g
		}
		return e.MachineID != nil && slices.Contains(r.members[*e.MachineID], *g)
	}
	state := func(e store.ExceptionFact) string {
		if e.Approved {
			return "active"
		}
		return "pending"
	}
	var facts []store.ExceptionFact
	for _, e := range r.exceptions {
		switch {
		case !covers(e, r.scope.Group), !covers(e, f.Group),
			f.Kind != "" && e.Kind != f.Kind,
			f.State != "" && state(e) != f.State,
			f.ExpiresDays != nil && e.Expires.After(r.scope.Now.AddDate(0, 0, *f.ExpiresDays)):
			continue
		}
		facts = append(facts, e)
	}
	dim := func(name string) func(store.ExceptionFact) []keyed {
		switch name {
		case "kind":
			return func(e store.ExceptionFact) []keyed { return one(e.Kind, "") }
		case "state":
			return func(e store.ExceptionFact) []keyed { return one(state(e), "") }
		case "expiry":
			return func(e store.ExceptionFact) []keyed { return one(e.Expires.UTC().Format("2006-01"), "") }
		case "group":
			return func(e store.ExceptionFact) []keyed {
				if e.GroupID != nil {
					return one(e.GroupID.String(), e.Target)
				}
				return r.groupKeys(*e.MachineID)
			}
		case "item":
			return func(e store.ExceptionFact) []keyed { return one(e.ID.String(), e.Subject) }
		}
		return nil
	}
	if q.Dimension == "" {
		return Result{Value: ptr(float64(len(facts)))}, nil
	}
	var split func(store.ExceptionFact) []keyed
	if q.Split != "" {
		split = dim(q.Split)
	}
	rows, totals := aggregate(facts, dim(q.Dimension), split, count[store.ExceptionFact])
	if q.Dimension == "item" {
		// The nearest expiry first.
		byID := map[string]store.ExceptionFact{}
		for _, e := range facts {
			byID[e.ID.String()] = e
			totals[e.ID.String()] = -float64(e.Expires.Unix())
		}
		rows = arrange(rows, totals, "item", q.Limit)
		for i := range rows {
			e := byID[rows[i].Key]
			rows[i].Attributes = map[string]string{"kind": e.Kind, "state": state(e), "target": e.Target, "expires": e.Expires.UTC().Format(time.RFC3339)}
		}
		return Result{Rows: rows}, nil
	}
	return Result{Rows: arrange(rows, totals, q.Dimension, q.Limit)}, nil
}

func (r *runner) operations(q Query) (Result, error) {
	if !r.jobsRead {
		var err error
		if r.jobs, err = r.src.JobFacts(r.ctx, r.day0); err != nil {
			return Result{}, err
		}
		r.jobsRead = true
	}
	f := q.Filters
	status := func(j store.JobFact) string {
		if j.Status == "queued" {
			return "running"
		}
		return j.Status
	}
	var facts []store.JobFact
	for _, j := range r.jobs {
		if !r.inGroups(j.MachineID, f.Group) || f.Kind != "" && j.Kind != f.Kind || f.Status != "" && status(j) != f.Status {
			continue
		}
		facts = append(facts, j)
	}
	dim := func(name string) func(store.JobFact) []keyed {
		switch name {
		case "day":
			return func(j store.JobFact) []keyed { return one(j.CreatedAt.UTC().Format(time.DateOnly), "") }
		case "kind":
			return func(j store.JobFact) []keyed { return one(j.Kind, "") }
		case "status":
			return func(j store.JobFact) []keyed { return one(status(j), "") }
		case "machine":
			return func(j store.JobFact) []keyed { return one(j.MachineID.String(), j.Machine) }
		}
		return nil
	}
	if q.Dimension == "" {
		return Result{Value: ptr(float64(len(facts)))}, nil
	}
	var split func(store.JobFact) []keyed
	if q.Split != "" {
		split = dim(q.Split)
	}
	rows, totals := aggregate(facts, dim(q.Dimension), split, count[store.JobFact])
	if q.Dimension == "day" {
		rows = r.fillDays(rows)
	}
	return Result{Rows: arrange(rows, totals, q.Dimension, q.Limit)}, nil
}

func (r *runner) software(q Query) (Result, error) {
	var ids []uuid.UUID
	if r.scope.Group != nil || q.Filters.Group != nil {
		ids = []uuid.UUID{}
		for machine := range r.members {
			if r.inGroups(machine, q.Filters.Group) {
				ids = append(ids, machine)
			}
		}
	}
	limit := q.Limit
	if limit == 0 {
		limit = 10
	}
	list, err := r.src.TopPackages(r.ctx, ids, limit)
	if err != nil {
		return Result{}, err
	}
	rows := make([]Row, 0, len(list))
	for _, p := range list {
		rows = append(rows, Row{Key: p.Name, Label: p.Name, Value: float64(p.Machines)})
	}
	return Result{Rows: rows}, nil
}
