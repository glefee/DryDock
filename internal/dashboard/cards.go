package dashboard

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Card is a tile of a dashboard. A default card names its title and
// description by a message key the interface translates.
type Card struct {
	ID             string `json:"id"`
	Title          string `json:"title,omitempty"`
	TitleKey       string `json:"titleKey,omitempty"`
	Description    string `json:"description,omitempty"`
	DescriptionKey string `json:"descriptionKey,omitempty"`
	Width          int    `json:"width"`
	Visual         string `json:"visual"`
	Query          Query  `json:"query"`
	// ExtraMeasures are drawn with the measure of the query, same grouping.
	ExtraMeasures []string `json:"extraMeasures,omitempty"`
	Target        *float64 `json:"target,omitempty"`
}

// Queries returns the query of the card and one per extra measure.
func (c Card) Queries() []Query {
	out := []Query{c.Query}
	for _, m := range c.ExtraMeasures {
		q := c.Query
		q.Measure = m
		out = append(out, q)
	}
	return out
}

// Limits of a dashboard.
const (
	MaxCards       = 40
	MaxName        = 80
	MaxDescription = 400
)

var (
	cardID     = regexp.MustCompile(`^[a-zA-Z0-9-]{1,40}$`)
	messageKey = regexp.MustCompile(`^dash\.card\.[a-zA-Z0-9]{1,40}(\.about)?$`)
	widths     = []int{2, 3, 4, 6, 8, 12}
)

// ValidText refuses an empty or too long name, or one with control characters.
func ValidText(s string, limit int, required bool) bool {
	if required && strings.TrimSpace(s) == "" {
		return false
	}
	if utf8.RuneCountInString(s) > limit || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 && r != '\n' || r == 0x7f })
}

// ValidateCards refuses cards a dashboard cannot hold.
func ValidateCards(cards []Card) error {
	if len(cards) > MaxCards {
		return invalid("too many cards")
	}
	seen := map[string]bool{}
	for _, c := range cards {
		if !cardID.MatchString(c.ID) || seen[c.ID] {
			return invalid("card identifier")
		}
		seen[c.ID] = true
		if !ValidText(c.Title, MaxName, false) || !ValidText(c.Description, MaxDescription, false) {
			return invalid("card text")
		}
		if c.Title == "" && c.TitleKey == "" {
			return invalid("card without a title")
		}
		for _, key := range []string{c.TitleKey, c.DescriptionKey} {
			if key != "" && !messageKey.MatchString(key) {
				return invalid("card message key")
			}
		}
		if !slices.Contains(widths, c.Width) {
			return invalid("card width")
		}
		if c.Target != nil && (*c.Target < 0 || *c.Target > 1e6) {
			return invalid("card target")
		}
		if len(c.ExtraMeasures) > 2 {
			return invalid("too many measures")
		}
		for _, q := range c.Queries() {
			if err := Validate(q); err != nil {
				return err
			}
		}
		if err := fits(c.Visual, c.Query); err != nil {
			return err
		}
	}
	return nil
}

// fits refuses a visual that cannot show the query.
func fits(visual string, q Query) error {
	ok := false
	switch visual {
	case "indicator":
		ok = q.Dimension == ""
	case "line", "area":
		ok = q.Dimension == "day"
	case "bars", "columns", "table":
		ok = q.Dimension != ""
	case "donut":
		ok = q.Dimension != "" && q.Dimension != "day" && q.Split == ""
	case "heatmap":
		ok = q.Dimension != "" && q.Split != ""
	default:
		return invalid("unknown visual %q", visual)
	}
	if !ok {
		return invalid("visual %q cannot show this query", visual)
	}
	return nil
}
