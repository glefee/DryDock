package dashboard

// Default dashboards: they cannot be changed, only duplicated.
const (
	Direction = "direction"
	Technical = "technical"
)

// Default is a dashboard Drydock provides.
type Default struct {
	ID    string
	Cards []Card
}

func yes() *bool                { v := true; return &v }
func atLeast(n int) *int        { return &n }
func target(v float64) *float64 { return &v }

func card(id string, width int, visual string, q Query) Card {
	return Card{ID: id, TitleKey: "dash.card." + id, DescriptionKey: "dash.card." + id + ".about", Width: width, Visual: visual, Query: q}
}

// Defaults are the dashboards every user sees.
var Defaults = []Default{
	{ID: Direction, Cards: []Card{
		card("compliance", 2, "indicator", Query{Dataset: "compliance", Measure: "score"}),
		card("exploited", 2, "indicator", Query{Dataset: "vulnerabilities", Measure: "cves", Filters: Filters{Exploited: yes()}}),
		func() Card {
			c := card("fixDelay", 2, "indicator", Query{Dataset: "vulnerabilities", Measure: "medianFixDays", Filters: Filters{SeverityMin: "high"}})
			c.Target = target(15)
			return c
		}(),
		card("overdue", 2, "indicator", Query{Dataset: "vulnerabilities", Measure: "cves", Filters: Filters{SeverityMin: "high", MinAgeDays: atLeast(15)}}),
		card("unsupported", 2, "indicator", Query{Dataset: "machines", Measure: "machines", Filters: Filters{Support: "ended"}}),
		card("coverage", 2, "indicator", Query{Dataset: "machines", Measure: "share", Filters: Filters{Evaluation: "recent"}}),
		func() Card {
			c := card("complianceTrend", 8, "line", Query{Dataset: "compliance", Measure: "score", Dimension: "day"})
			c.ExtraMeasures = []string{"waivedScore"}
			return c
		}(),
		card("severities", 4, "donut", Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "severity"}),
		card("exposedMachines", 6, "bars", Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "machine", Split: "severity", Limit: 10}),
		card("cveTrend", 6, "area", Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "day", Split: "severity"}),
		func() Card {
			c := card("groups", 4, "bars", Query{Dataset: "compliance", Measure: "score", Dimension: "group"})
			c.Target = target(85)
			return c
		}(),
		card("cveAge", 4, "columns", Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "age", Filters: Filters{SeverityMin: "high"}}),
		card("endOfSupport", 4, "columns", Query{Dataset: "machines", Measure: "machines", Dimension: "eol"}),
		card("priorities", 8, "table", Query{Dataset: "vulnerabilities", Measure: "machines", Dimension: "cve", Limit: 8}),
		card("expiring", 4, "table", Query{Dataset: "exceptions", Measure: "exceptions", Dimension: "item", Filters: Filters{ExpiresDays: atLeast(30)}, Limit: 8}),
	}},
	{ID: Technical, Cards: []Card{
		card("failing", 2, "indicator", Query{Dataset: "machines", Measure: "machines", Filters: Filters{Status: "failing"}}),
		card("reboot", 2, "indicator", Query{Dataset: "machines", Measure: "machines", Filters: Filters{Reboot: yes()}}),
		card("stale", 2, "indicator", Query{Dataset: "machines", Measure: "machines", Filters: Filters{Evaluation: "stale"}}),
		card("failedJobs", 2, "indicator", Query{Dataset: "operations", Measure: "jobs", Filters: Filters{Status: "failed"}}),
		card("fixable", 2, "indicator", Query{Dataset: "vulnerabilities", Measure: "cves", Filters: Filters{Fixable: yes()}}),
		card("pending", 2, "indicator", Query{Dataset: "exceptions", Measure: "exceptions", Filters: Filters{State: "pending"}}),
		card("jobs", 8, "columns", Query{Dataset: "operations", Measure: "jobs", Dimension: "day", Split: "status"}),
		card("status", 4, "donut", Query{Dataset: "machines", Measure: "machines", Dimension: "status"}),
		card("packages", 6, "bars", Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "package", Split: "severity", Limit: 10}),
		card("fixableMachines", 6, "bars", Query{Dataset: "vulnerabilities", Measure: "findings", Dimension: "machine", Filters: Filters{Fixable: yes()}, Limit: 10}),
		card("systems", 4, "bars", Query{Dataset: "machines", Measure: "machines", Dimension: "os"}),
		card("groupSeverity", 4, "heatmap", Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "group", Split: "severity"}),
		card("evaluation", 4, "donut", Query{Dataset: "machines", Measure: "machines", Dimension: "evaluation"}),
		card("failingMachines", 8, "table", Query{Dataset: "machines", Measure: "machines", Dimension: "machine", Filters: Filters{Status: "failing"}, Limit: 10}),
		card("software", 4, "bars", Query{Dataset: "software", Measure: "machines", Dimension: "package", Limit: 8}),
	}},
}

// DefaultByID returns a default dashboard, or false.
func DefaultByID(id string) (Default, bool) {
	for _, d := range Defaults {
		if d.ID == id {
			return d, true
		}
	}
	return Default{}, false
}
