package scap

// Scored is a rule and its outcome, as a score needs them.
type Scored struct {
	// Groups are the groups that hold the rule, outermost first.
	Groups []string
	Weight float64
	Result string
}

// counted reports whether an outcome takes part in a score.
func counted(result string) bool {
	switch result {
	case "notapplicable", "notchecked", "informational", "notselected", "":
		return false
	}
	return true
}

type node struct {
	children map[string]*node
	order    []*node
	weight   float64
	rule     bool
	passed   bool
}

// Score computes the default XCCDF score, out of 100, the way OpenSCAP does:
// a group scores the weighted mean of its rules and groups, and outcomes that
// are not applicable, not checked or informational are left out. A caller
// leaves a rule out by giving it such an outcome. Without any counted rule
// the score is 0.
func Score(rules []Scored) float64 {
	root := &node{children: map[string]*node{}}
	for _, r := range rules {
		if !counted(r.Result) {
			continue
		}
		at := root
		for _, group := range r.Groups {
			next := at.children[group]
			if next == nil {
				next = &node{children: map[string]*node{}, weight: 1}
				at.children[group] = next
				at.order = append(at.order, next)
			}
			at = next
		}
		at.order = append(at.order, &node{rule: true, weight: r.Weight, passed: r.Result == "pass" || r.Result == "fixed"})
	}
	score, ok := root.score()
	if !ok {
		return 0
	}
	return score
}

func (n *node) score() (float64, bool) {
	if n.rule {
		if n.passed {
			return 100, true
		}
		return 0, true
	}
	var sum, weights float64
	found := false
	for _, child := range n.order {
		score, ok := child.score()
		if !ok {
			continue
		}
		found = true
		sum += score * child.weight
		weights += child.weight
	}
	if !found {
		return 0, false
	}
	if weights == 0 {
		return 0, true
	}
	return sum / weights, true
}
