package vulnfeed

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Limits on a CVE record.
const (
	MaxRecordBytes  = 4 << 20
	maxDescription  = 4000
	maxTitle        = 300
	maxReferences   = 40
	maxReferenceURL = 500
	maxWeaknesses   = 10
)

var cweRE = regexp.MustCompile(`^CWE-[0-9]{1,6}$`)

// Weakness is a CWE a record names.
type Weakness struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Reference is a link a record gives.
type Reference struct {
	URL  string   `json:"url"`
	Name string   `json:"name,omitempty"`
	Tags []string `json:"tags,omitempty"`
}

// CVERecord is what the CVE List says of a vulnerability, as the CVE
// Services API of MITRE serves it (format 5).
type CVERecord struct {
	CVE string
	// State is "PUBLISHED" or "REJECTED".
	State       string
	Assigner    string
	Title       string
	Description string
	Weaknesses  []Weakness
	References  []Reference
	Published   *time.Time
	Updated     *time.Time
}

type cveJSON struct {
	DataType    string `json:"dataType"`
	CVEMetadata struct {
		CVEID         string `json:"cveId"`
		State         string `json:"state"`
		AssignerShort string `json:"assignerShortName"`
		DatePublished string `json:"datePublished"`
		DateUpdated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cveContainer   `json:"cna"`
		ADP []cveContainer `json:"adp"`
	} `json:"containers"`
}

type cveContainer struct {
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	RejectedReasons []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"rejectedReasons"`
	ProblemTypes []struct {
		Descriptions []struct {
			CWEID       string `json:"cweId"`
			Description string `json:"description"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
	References []struct {
		URL  string   `json:"url"`
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

// ReadCVERecord reads the record of a CVE; the record must be about that CVE.
func ReadCVERecord(r io.Reader, cve string) (CVERecord, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxRecordBytes+1))
	if err != nil {
		return CVERecord{}, err
	}
	if len(raw) > MaxRecordBytes {
		return CVERecord{}, fmt.Errorf("%w: record too large", ErrInvalid)
	}
	var in cveJSON
	if err := json.Unmarshal(raw, &in); err != nil {
		return CVERecord{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	meta := in.CVEMetadata
	if in.DataType != "CVE_RECORD" || meta.CVEID != cve || !cveRE.MatchString(cve) || (meta.State != "PUBLISHED" && meta.State != "REJECTED") {
		return CVERecord{}, fmt.Errorf("%w: not the record of %s", ErrInvalid, cve)
	}
	out := CVERecord{CVE: cve, State: meta.State, Assigner: line(meta.AssignerShort, 80)}
	out.Published, out.Updated = date(meta.DatePublished), date(meta.DateUpdated)
	cna := in.Containers.CNA
	out.Title = line(cna.Title, maxTitle)
	texts := cna.Descriptions
	if meta.State == "REJECTED" {
		texts = cna.RejectedReasons
	}
	for _, d := range texts {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") || out.Description == "" {
			out.Description = text(d.Value, maxDescription)
			if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
				break
			}
		}
	}
	// The CNA names weaknesses; an ADP such as CISA's often adds them.
	seen := map[string]bool{}
	for _, c := range append([]cveContainer{cna}, in.Containers.ADP...) {
		for _, p := range c.ProblemTypes {
			for _, d := range p.Descriptions {
				id := strings.TrimSpace(d.CWEID)
				if !cweRE.MatchString(id) || seen[id] || len(out.Weaknesses) >= maxWeaknesses {
					continue
				}
				seen[id] = true
				name := line(strings.TrimPrefix(strings.TrimSpace(d.Description), id), 200)
				out.Weaknesses = append(out.Weaknesses, Weakness{ID: id, Name: strings.TrimLeft(name, " :")})
			}
		}
	}
	links := map[string]bool{}
	for _, ref := range cna.References {
		u, err := url.Parse(ref.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || len(ref.URL) > maxReferenceURL || links[ref.URL] {
			continue
		}
		if len(out.References) >= maxReferences {
			break
		}
		links[ref.URL] = true
		item := Reference{URL: u.String(), Name: line(ref.Name, 200)}
		for _, tag := range ref.Tags {
			if t := line(tag, 40); t != "" && len(item.Tags) < 5 {
				item.Tags = append(item.Tags, t)
			}
		}
		out.References = append(out.References, item)
	}
	return out, nil
}

func date(s string) *time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// text keeps a description readable and harmless: printable characters and
// line breaks, without the controls that reorder text on screen.
func text(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t':
			return ' '
		case unicode.Is(unicode.Bidi_Control, r), unicode.IsControl(r), r == '\u200b', r == '\ufeff':
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	for strings.Contains(s, "\n\n\n") {
		s = strings.ReplaceAll(s, "\n\n\n", "\n\n")
	}
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "") + "…"
	}
	return s
}

// line is text on a single line.
func line(s string, limit int) string {
	return text(strings.Join(strings.Fields(s), " "), limit)
}
