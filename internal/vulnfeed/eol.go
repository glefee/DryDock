package vulnfeed

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"
)

// DefaultEOLURL is the base address of the endoflife.date API.
const DefaultEOLURL = "https://endoflife.date/api/v1/products"

// Cycle is a release of a product and its support dates.
type Cycle struct {
	// Name is the release, "9" for Rocky Linux 9, "3.20" for Alpine 3.20.
	Name string
	// EOL is when security support ends; zero when no date is announced.
	EOL time.Time
	// ActiveSupport is when ordinary updates end, before security support.
	ActiveSupport time.Time
	// Latest is the newest point release, "9.9".
	Latest string
}

var cycleRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,29}$`)

// ReadEOL reads the answer of the endoflife.date API for one product.
func ReadEOL(r io.Reader) ([]Cycle, error) {
	var doc struct {
		Result struct {
			Releases []struct {
				Name     string `json:"name"`
				EOLFrom  string `json:"eolFrom"`
				EOASFrom string `json:"eoasFrom"`
				Latest   *struct {
					Name string `json:"name"`
				} `json:"latest"`
			} `json:"releases"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 4<<20)).Decode(&doc); err != nil || len(doc.Result.Releases) == 0 || len(doc.Result.Releases) > 1000 {
		return nil, ErrInvalid
	}
	var out []Cycle
	for _, release := range doc.Result.Releases {
		if !cycleRE.MatchString(release.Name) {
			continue
		}
		c := Cycle{Name: release.Name}
		c.EOL, _ = time.Parse("2006-01-02", release.EOLFrom)
		c.ActiveSupport, _ = time.Parse("2006-01-02", release.EOASFrom)
		if release.Latest != nil && cycleRE.MatchString(release.Latest.Name) {
			c.Latest = release.Latest.Name
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, ErrInvalid
	}
	return out, nil
}

// products names, on endoflife.date, the distributions /etc/os-release
// identifies, and how many parts of VERSION_ID name a release.
var products = map[string]struct {
	name  string
	parts int
}{
	"rocky":         {"rocky-linux", 1},
	"almalinux":     {"almalinux", 1},
	"rhel":          {"rhel", 1},
	"centos":        {"centos", 1},
	"ol":            {"oracle-linux", 1},
	"debian":        {"debian", 1},
	"ubuntu":        {"ubuntu", 2},
	"alpine":        {"alpine-linux", 2},
	"fedora":        {"fedora", 1},
	"sles":          {"sles", 1},
	"opensuse-leap": {"opensuse", 2},
}

// Product returns the endoflife.date product and release of a distribution:
// "rocky-linux" and "9" for rocky 9.8. It reports false for one it does not know.
func Product(osID, osVersion string) (product, cycle string, ok bool) {
	p, known := products[osID]
	if !known || osVersion == "" {
		return "", "", false
	}
	parts := strings.SplitN(osVersion, ".", p.parts+1)
	if len(parts) < p.parts {
		return "", "", false
	}
	cycle = strings.Join(parts[:p.parts], ".")
	if !cycleRE.MatchString(cycle) {
		return "", "", false
	}
	return p.name, cycle, true
}
