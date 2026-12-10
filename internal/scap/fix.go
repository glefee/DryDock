package scap

import (
	"encoding/xml"
	"strings"
)

// Limits on the fixes and values of a benchmark.
const (
	maxFixBytes  = 512 << 10
	maxValues    = 10000
	maxSelectors = 200
	maxValueText = 4000
)

// Segment is a piece of a fix: literal text, or the value of a variable.
type Segment struct {
	Text string `json:"t,omitempty"`
	Sub  string `json:"sub,omitempty"`
}

// Fix is the remediation of a rule in one language, as the benchmark gives
// it: the variables are not resolved yet.
type Fix []Segment

// Resolve returns the fix with its variables replaced by values. It reports
// false when a value is missing or could change the structure of the code.
func (f Fix) Resolve(values map[string]string) (string, bool) {
	var b strings.Builder
	for _, s := range f {
		if s.Sub == "" {
			b.WriteString(s.Text)
			continue
		}
		v, ok := values[s.Sub]
		if !ok || strings.ContainsAny(v, "\r\n") {
			return "", false
		}
		b.WriteString(v)
	}
	return b.String(), true
}

// Variables returns the identifiers of the values the fix refers to.
func (f Fix) Variables() []string {
	var ids []string
	for _, s := range f {
		if s.Sub != "" {
			ids = append(ids, s.Sub)
		}
	}
	return ids
}

type value struct {
	fallback  string
	selectors map[string]string
}

// Values returns, for a profile, the value of each variable a fix refers to.
func (b *Benchmark) Values(profile string) map[string]string {
	refined := b.refines[profile]
	out := map[string]string{}
	for _, rule := range b.Rules {
		for _, fix := range []Fix{rule.Ansible, rule.Bash} {
			for _, id := range fix.Variables() {
				v, known := b.values[id]
				if !known {
					continue
				}
				out[id] = v.fallback
				if r, ok := refined[id]; ok {
					if r.set != nil {
						out[id] = *r.set
					} else if chosen, ok := v.selectors[r.selector]; ok {
						out[id] = chosen
					}
				}
			}
		}
	}
	return out
}

type refine struct {
	selector string
	set      *string
}

// parseFix reads a fix element. It returns nil for a fix Drydock cannot
// reproduce exactly: too large, or holding an element other than sub.
func parseFix(dec *xml.Decoder) (Fix, error) {
	var fix Fix
	var b strings.Builder
	size, usable := 0, true
	flush := func() {
		if b.Len() > 0 {
			fix = append(fix, Segment{Text: clean(b.String())})
			b.Reset()
		}
	}
	for depth := 1; depth > 0; {
		tok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		switch el := tok.(type) {
		case xml.StartElement:
			depth++
			id := attr(el, "idref")
			if depth != 2 || el.Name.Local != "sub" || !ValidID(id) {
				usable = false
				continue
			}
			flush()
			fix = append(fix, Segment{Sub: id})
		case xml.EndElement:
			depth--
		case xml.CharData:
			if size += len(el); size > maxFixBytes {
				usable = false
			}
			if usable && depth == 1 {
				b.Write(el)
			}
		}
	}
	flush()
	if !usable || len(fix) == 0 {
		return nil, nil
	}
	return fix, nil
}

// clean keeps the text of a fix as written, without control characters.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

func parseValue(dec *xml.Decoder) (value, error) {
	v := value{selectors: map[string]string{}}
	first, hasDefault := true, false
	err := children(dec, func(el xml.StartElement) (bool, error) {
		if el.Name.Local != "value" {
			return false, nil
		}
		selector := attr(el, "selector")
		content, err := raw(dec, maxValueText)
		if err != nil {
			return true, err
		}
		if len(v.selectors) == maxSelectors {
			return true, ErrInvalid
		}
		switch {
		case selector == "":
			v.fallback, hasDefault = content, true
		case first && !hasDefault:
			v.fallback = content
		}
		if selector != "" {
			v.selectors[selector] = content
		}
		first = false
		return true, nil
	})
	return v, err
}

// raw returns the character data of the current element, untouched but for
// control characters, and refuses more than limit bytes.
func raw(dec *xml.Decoder, limit int) (string, error) {
	var b strings.Builder
	for depth := 1; depth > 0; {
		tok, err := dec.Token()
		if err != nil {
			return "", ErrInvalid
		}
		switch el := tok.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if b.Len()+len(el) > limit {
				return "", ErrInvalid
			}
			b.Write(el)
		}
	}
	return clean(b.String()), nil
}
