// Package scap reads SCAP content: the benchmark of a source data stream and
// the results of an evaluation. Both are untrusted XML. The decoder resolves
// no external entity and every text kept is bounded.
package scap

import (
	"encoding/xml"
	"errors"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Limits on what a document may hold.
const (
	MaxProfiles = 200
	MaxRules    = 20000
	maxDepth    = 32
	maxTitle    = 300
	maxText     = 8000
)

// Fix systems of XCCDF.
const (
	fixAnsible = "urn:xccdf:fix:script:ansible"
	fixBash    = "urn:xccdf:fix:script:sh"
)

// ErrInvalid reports content that is not a usable XCCDF 1.2 document.
var ErrInvalid = errors.New("not a usable SCAP document")

var (
	idRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,254}$`)
	spaceRE    = regexp.MustCompile(`[ \t]*\n[ \t\n]*\n[ \t\n]*`)
	severities = map[string]bool{"unknown": true, "info": true, "low": true, "medium": true, "high": true}
)

// ValidID reports whether s can be a profile or rule identifier. Identifiers
// travel to machines as command arguments.
func ValidID(s string) bool { return idRE.MatchString(s) }

// Benchmark is the checklist of a data stream.
type Benchmark struct {
	ID       string
	Title    string
	Version  string
	Profiles []Profile
	Rules    []Rule

	selects map[string]map[string]bool
	values  map[string]value
	refines map[string]map[string]refine
}

// Selected returns the rules a profile selects, in the order of the benchmark.
func (b *Benchmark) Selected(profile string) ([]Rule, bool) {
	selects, ok := b.selects[profile]
	if !ok {
		return nil, false
	}
	var rules []Rule
	for _, rule := range b.Rules {
		selected, set := selects[rule.ID]
		if !set {
			selected = rule.selected
		}
		if selected {
			rules = append(rules, rule)
		}
	}
	return rules, true
}

// Profile is a selection of rules.
type Profile struct {
	ID          string
	Title       string
	Description string
	// Rules, Ansible and Bash count the selected rules and those that carry
	// a fix in each language.
	Rules   int
	Ansible int
	Bash    int
}

// Rule is a check of the benchmark.
type Rule struct {
	ID          string
	Title       string
	Severity    string
	Description string
	Rationale   string
	HasAnsible  bool
	HasBash     bool
	// Ansible and Bash are the fixes Drydock can reproduce, nil otherwise.
	Ansible Fix
	Bash    Fix
	// Groups are the groups that hold the rule, outermost first.
	Groups []string
	// Weight is the weight of the rule in a score, 1 by default.
	Weight float64

	selected bool
}

type rawProfile struct {
	Profile
	selects map[string]bool
	refines map[string]refine
}

// ParseBenchmark reads the first XCCDF 1.2 benchmark found in r, alone or
// inside a source data stream.
func ParseBenchmark(r io.Reader) (*Benchmark, error) {
	dec := newDecoder(r)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "Benchmark" && isXCCDF(start.Name) {
			return parseBenchmark(dec, start)
		}
	}
}

func newDecoder(r io.Reader) *xml.Decoder {
	//nolint:gosec // G709: tokens are read one by one into bounded fields; encoding/xml expands no entity and fetches nothing
	dec := xml.NewDecoder(r)
	dec.Strict = true
	// Only UTF-8 is read, and no entity beyond the five of XML.
	dec.CharsetReader = func(string, io.Reader) (io.Reader, error) { return nil, ErrInvalid }
	return dec
}

func isXCCDF(name xml.Name) bool { return name.Space == "http://checklists.nist.gov/xccdf/1.2" }

func attr(start xml.StartElement, name string) string {
	for _, a := range start.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func parseBenchmark(dec *xml.Decoder, root xml.StartElement) (*Benchmark, error) {
	b := &Benchmark{ID: attr(root, "id"), values: map[string]value{}, refines: map[string]map[string]refine{}}
	if !ValidID(b.ID) {
		return nil, ErrInvalid
	}
	var profiles []rawProfile
	var groups []string
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		switch el := tok.(type) {
		case xml.StartElement:
			switch {
			case el.Name.Local == "Rule":
				rule, err := parseRule(dec, el)
				if err != nil {
					return nil, err
				}
				if len(b.Rules) == MaxRules {
					return nil, ErrInvalid
				}
				rule.Groups = append([]string(nil), groups...)
				b.Rules = append(b.Rules, rule)
			case el.Name.Local == "Profile":
				profile, err := parseProfile(dec, el)
				if err != nil {
					return nil, err
				}
				if len(profiles) == MaxProfiles {
					return nil, ErrInvalid
				}
				profiles = append(profiles, profile)
			case el.Name.Local == "Value":
				id := attr(el, "id")
				v, err := parseValue(dec)
				if err != nil || !ValidID(id) || len(b.values) == maxValues {
					return nil, ErrInvalid
				}
				b.values[id] = v
			case el.Name.Local == "Group":
				depth++
				id := attr(el, "id")
				if !ValidID(id) || depth > maxDepth {
					return nil, ErrInvalid
				}
				groups = append(groups, id)
			case depth == 0 && el.Name.Local == "title":
				if b.Title, err = text(dec, maxTitle); err != nil {
					return nil, err
				}
			case depth == 0 && el.Name.Local == "version":
				if b.Version, err = text(dec, 100); err != nil {
					return nil, err
				}
			case depth == 0:
				if err := dec.Skip(); err != nil {
					return nil, ErrInvalid
				}
			}
		case xml.EndElement:
			if el.Name.Local == "Group" && depth > 0 {
				depth--
				groups = groups[:depth]
				continue
			}
			if el.Name.Local == "Benchmark" {
				return finish(b, profiles)
			}
		}
	}
}

func finish(b *Benchmark, profiles []rawProfile) (*Benchmark, error) {
	if len(b.Rules) == 0 || len(profiles) == 0 {
		return nil, ErrInvalid
	}
	seen := make(map[string]bool, len(b.Rules))
	for _, rule := range b.Rules {
		if seen[rule.ID] {
			return nil, ErrInvalid
		}
		seen[rule.ID] = true
	}
	b.selects = make(map[string]map[string]bool, len(profiles))
	for _, p := range profiles {
		if _, dup := b.selects[p.ID]; dup {
			return nil, ErrInvalid
		}
		b.selects[p.ID] = p.selects
		b.refines[p.ID] = p.refines
		rules, _ := b.Selected(p.ID)
		for _, rule := range rules {
			p.Rules++
			if rule.HasAnsible {
				p.Ansible++
			}
			if rule.HasBash {
				p.Bash++
			}
		}
		b.Profiles = append(b.Profiles, p.Profile)
	}
	return b, nil
}

func parseRule(dec *xml.Decoder, start xml.StartElement) (Rule, error) {
	rule := Rule{ID: attr(start, "id"), Severity: attr(start, "severity"), Weight: 1, selected: attr(start, "selected") != "false"}
	if w, err := strconv.ParseFloat(attr(start, "weight"), 64); err == nil && w >= 0 && w <= 1000 {
		rule.Weight = w
	}
	if !ValidID(rule.ID) {
		return Rule{}, ErrInvalid
	}
	if !severities[rule.Severity] {
		rule.Severity = "unknown"
	}
	err := children(dec, func(el xml.StartElement) (handled bool, err error) {
		switch el.Name.Local {
		case "title":
			rule.Title, err = text(dec, maxTitle)
		case "description":
			rule.Description, err = text(dec, maxText)
		case "rationale":
			rule.Rationale, err = text(dec, maxText)
		case "fix":
			system := attr(el, "system")
			if system != fixAnsible && system != fixBash {
				return false, nil
			}
			var fix Fix
			fix, err = parseFix(dec)
			// The first fix of a language is the one OpenSCAP would use.
			if system == fixAnsible && !rule.HasAnsible {
				rule.HasAnsible, rule.Ansible = true, fix
			}
			if system == fixBash && !rule.HasBash {
				rule.HasBash, rule.Bash = true, fix
			}
		default:
			return false, nil
		}
		return true, err
	})
	return rule, err
}

func parseProfile(dec *xml.Decoder, start xml.StartElement) (rawProfile, error) {
	p := rawProfile{Profile: Profile{ID: attr(start, "id")}, selects: map[string]bool{}, refines: map[string]refine{}}
	if !ValidID(p.ID) {
		return rawProfile{}, ErrInvalid
	}
	err := children(dec, func(el xml.StartElement) (handled bool, err error) {
		switch el.Name.Local {
		case "title":
			p.Title, err = text(dec, maxTitle)
		case "description":
			p.Description, err = text(dec, maxText)
		case "select":
			p.selects[attr(el, "idref")] = attr(el, "selected") == "true"
			return false, nil
		case "refine-value":
			if selector := attr(el, "selector"); selector != "" {
				p.refines[attr(el, "idref")] = refine{selector: selector}
			}
			return false, nil
		case "set-value":
			var content string
			content, err = raw(dec, maxValueText)
			p.refines[attr(el, "idref")] = refine{set: &content}
		default:
			return false, nil
		}
		return true, err
	})
	return p, err
}

// children calls visit for each child element, up to the end of the current
// one. A child that visit does not consume is skipped.
func children(dec *xml.Decoder, visit func(xml.StartElement) (bool, error)) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return ErrInvalid
		}
		switch el := tok.(type) {
		case xml.StartElement:
			handled, err := visit(el)
			if err != nil {
				return err
			}
			if !handled {
				if err := dec.Skip(); err != nil {
					return ErrInvalid
				}
			}
		case xml.EndElement:
			return nil
		}
	}
}

// text returns the character data of the current element and of its
// descendants, as plain text of at most limit bytes.
func text(dec *xml.Decoder, limit int) (string, error) {
	var b strings.Builder
	for depth := 1; depth > 0; {
		tok, err := dec.Token()
		if err != nil {
			return "", ErrInvalid
		}
		switch el := tok.(type) {
		case xml.StartElement:
			depth++
			if el.Name.Local == "br" || el.Name.Local == "p" || el.Name.Local == "li" || el.Name.Local == "pre" {
				b.WriteString("\n\n")
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if b.Len() < limit {
				b.Write(el)
			}
		}
	}
	return tidy(b.String(), limit), nil
}

// tidy drops control characters, joins wrapped lines and keeps paragraphs.
func tidy(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	paragraphs := spaceRE.Split(strings.TrimSpace(s), -1)
	for i, p := range paragraphs {
		paragraphs[i] = strings.Join(strings.Fields(p), " ")
	}
	s = strings.Join(paragraphs, "\n\n")
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

// Outcomes of a rule, as XCCDF names them.
var outcomes = map[string]bool{
	"pass": true, "fail": true, "error": true, "unknown": true, "notapplicable": true,
	"notchecked": true, "notselected": true, "informational": true, "fixed": true,
}

// Results is the outcome of an evaluation.
type Results struct {
	Profile  string
	Started  time.Time
	Finished time.Time
	// Score is the XCCDF score out of 100.
	Score float64
	Rules []RuleResult
}

// RuleResult is the outcome of one rule.
type RuleResult struct {
	Rule     string
	Result   string
	Severity string
}

// ParseResults reads the first TestResult found in r. Rules that were not
// selected are left out.
func ParseResults(r io.Reader) (*Results, error) {
	dec := newDecoder(r)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "TestResult" || !isXCCDF(start.Name) {
			continue
		}
		res := &Results{Started: timestamp(attr(start, "start-time")), Finished: timestamp(attr(start, "end-time"))}
		err = children(dec, func(el xml.StartElement) (bool, error) {
			switch el.Name.Local {
			case "profile":
				res.Profile = attr(el, "idref")
			case "score":
				value, err := text(dec, 40)
				if err != nil {
					return true, err
				}
				if attr(el, "system") == "urn:xccdf:scoring:default" || res.Score == 0 {
					res.Score = score(value, attr(el, "maximum"))
				}
				return true, nil
			case "rule-result":
				rr := RuleResult{Rule: attr(el, "idref"), Severity: attr(el, "severity")}
				if !ValidID(rr.Rule) || len(res.Rules) == MaxRules {
					return true, ErrInvalid
				}
				if !severities[rr.Severity] {
					rr.Severity = "unknown"
				}
				err := children(dec, func(child xml.StartElement) (bool, error) {
					if child.Name.Local != "result" {
						return false, nil
					}
					var err error
					rr.Result, err = text(dec, 40)
					return true, err
				})
				if err != nil {
					return true, err
				}
				if !outcomes[rr.Result] {
					return true, ErrInvalid
				}
				if rr.Result != "notselected" {
					res.Rules = append(res.Rules, rr)
				}
				return true, nil
			}
			return false, nil
		})
		if err != nil {
			return nil, err
		}
		if res.Profile != "" && !ValidID(res.Profile) {
			return nil, ErrInvalid
		}
		return res, nil
	}
}

func timestamp(s string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// score brings an XCCDF score to a scale of 100, or 0 when it is unusable.
func score(value, maximum string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil || math.IsNaN(v) || v < 0 {
		return 0
	}
	limit := 100.0
	if m, err := strconv.ParseFloat(maximum, 64); err == nil && m > 0 {
		limit = m
	}
	return math.Min(100, 100*v/limit)
}
