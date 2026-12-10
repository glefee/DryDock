package software

import (
	"net/url"
	"strconv"
	"time"
)

// BOM is a CycloneDX 1.5 bill of materials.
type BOM struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`
}

// Metadata describes how and for what a BOM was made.
type Metadata struct {
	Timestamp string     `json:"timestamp"`
	Tools     []Tool     `json:"tools"`
	Component *Component `json:"component,omitempty"`
}

// Tool names the software that made a BOM.
type Tool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Component is an entry of a BOM.
type Component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	BOMRef  string `json:"bom-ref,omitempty"`
}

// Subject is the machine a BOM describes.
type Subject struct {
	Name string
	// Distribution is the ID of /etc/os-release, "rocky" or "debian".
	Distribution string
	OSVersion    string
	CollectedAt  time.Time
}

// NewBOM lists the packages and the container images of a machine.
func NewBOM(serial, toolVersion string, subject Subject, packages []Package, images []Image) BOM {
	return newBOM(serial, toolVersion, subject, Component{Type: "device", Name: subject.Name, BOMRef: "machine"}, packages, images)
}

// NewImageBOM lists the packages found inside a container image. The
// subject names the image and the distribution it is built on.
func NewImageBOM(serial, toolVersion string, subject Subject, imageID string, packages []Package) BOM {
	return newBOM(serial, toolVersion, subject, Component{Type: "container", Name: subject.Name, Version: imageID, BOMRef: "image"}, packages, nil)
}

func newBOM(serial, toolVersion string, subject Subject, described Component, packages []Package, images []Image) BOM {
	bom := BOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.5", SerialNumber: "urn:uuid:" + serial, Version: 1,
		Metadata: Metadata{
			Timestamp: subject.CollectedAt.UTC().Format(time.RFC3339),
			Tools:     []Tool{{Vendor: "Drydock", Name: "drydock", Version: toolVersion}},
			Component: &described,
		},
		Components: make([]Component, 0, len(packages)+len(images)+1),
	}
	if subject.Distribution != "" {
		bom.Components = append(bom.Components, Component{Type: "operating-system", Name: subject.Distribution, Version: subject.OSVersion})
	}
	for _, p := range packages {
		bom.Components = append(bom.Components, Component{Type: "library", Name: p.Name, Version: p.EVR(), PURL: packageURL(p, subject.Distribution)})
	}
	for _, i := range images {
		if i.Repository == "" {
			continue
		}
		c := Component{Type: "container", Name: i.Repository, Version: i.Tag}
		if i.Digest != "" {
			c.Version = i.Digest
		}
		bom.Components = append(bom.Components, c)
	}
	return bom
}

// packageURL builds the purl of a package, as the purl specification
// defines the rpm, deb and apk types.
func packageURL(p Package, distribution string) string {
	version := p.Version
	if p.Release != "" {
		version += "-" + p.Release
	}
	query := url.Values{}
	if p.Arch != "" {
		query.Set("arch", p.Arch)
	}
	// A deb version carries its epoch; an rpm epoch is a qualifier.
	if p.Epoch > 0 && p.Manager == "deb" {
		version = strconv.Itoa(p.Epoch) + ":" + version
	} else if p.Epoch > 0 {
		query.Set("epoch", strconv.Itoa(p.Epoch))
	}
	if distribution == "" {
		distribution = "unknown"
	}
	purl := "pkg:" + p.Manager + "/" + url.PathEscape(distribution) + "/" + url.PathEscape(p.Name) + "@" + url.PathEscape(version)
	if len(query) > 0 {
		purl += "?" + query.Encode()
	}
	return purl
}
