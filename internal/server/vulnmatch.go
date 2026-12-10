package server

import (
	"context"
	"slices"
	"strings"

	"github.com/google/uuid"

	"drydock/internal/software"
	"drydock/internal/store"
	"drydock/internal/vercmp"
	"drydock/internal/vulnfeed"
)

// MatchDatabase is what matching needs from the persistence layer.
type MatchDatabase interface {
	InstalledSoftware(ctx context.Context, machineID uuid.UUID) (store.Installed, error)
	Candidates(ctx context.Context, ecosystem string, packages []string) ([]store.Candidate, error)
	ReplaceFindings(ctx context.Context, machineID uuid.UUID, findings []store.Finding) error
}

// Match compares what a machine carries with the advisories of its
// distribution and stores the findings.
func Match(ctx context.Context, db MatchDatabase, machineID uuid.UUID) error {
	installed, err := db.InstalledSoftware(ctx, machineID)
	if err != nil {
		return err
	}
	findings, err := matchPackages(ctx, db, installed.OSID, installed.OSVersion, running(installed.Packages, installed.Kernel), "", "")
	if err != nil {
		return err
	}
	for _, image := range installed.Images {
		inside, err := matchPackages(ctx, db, image.OSID, image.OSVersion, image.Packages, image.ID, image.Name)
		if err != nil {
			return err
		}
		findings = append(findings, inside...)
	}
	return db.ReplaceFindings(ctx, machineID, findings)
}

// running keeps, of the kernel packages of an rpm machine, the version that
// runs: a newer kernel that waits for a reboot protects nothing yet. When
// the running kernel is not among the packages, they are left as they are.
func running(packages []software.Package, kernel string) []software.Package {
	isRunning := func(p software.Package) bool {
		return p.Manager == "rpm" && strings.HasPrefix(p.Name, "kernel") && p.Version+"-"+p.Release+"."+p.Arch == kernel
	}
	if kernel == "" || !slices.ContainsFunc(packages, isRunning) {
		return packages
	}
	// Packages built with the kernel share its version and release.
	versions := map[string]bool{}
	for _, p := range packages {
		if isRunning(p) {
			versions[p.Version+"-"+p.Release] = true
		}
	}
	out := make([]software.Package, 0, len(packages))
	for _, p := range packages {
		if p.Manager == "rpm" && strings.HasPrefix(p.Name, "kernel") && !versions[p.Version+"-"+p.Release] && installedTwice(packages, p.Name) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func installedTwice(packages []software.Package, name string) bool {
	n := 0
	for _, p := range packages {
		if p.Name == name {
			n++
		}
	}
	return n > 1
}

// matchPackages returns the advisories that apply to the packages of a
// release. The version a distribution gives as fixed already accounts for
// the patches it backports: no upstream version is compared.
func matchPackages(ctx context.Context, db MatchDatabase, osID, osVersion string, packages []software.Package, imageID, image string) ([]store.Finding, error) {
	_, ecosystem, ok := vulnfeed.Release(osID, osVersion)
	if !ok || len(packages) == 0 {
		return nil, nil
	}
	// A package installed in several versions, a kernel for instance, counts
	// for its newest one: the others are not what runs after a reboot.
	newest := map[string]software.Package{}
	var names []string
	for _, p := range packages {
		name := vulnfeed.MatchName(p.Manager, p.Name, p.Source)
		known, seen := newest[name+"\x00"+p.Name]
		if !seen {
			names = append(names, name)
		}
		if c, _ := vercmp.Compare(p.Manager, p.EVR(), known.EVR()); !seen || c > 0 {
			newest[name+"\x00"+p.Name] = p
		}
	}
	candidates, err := db.Candidates(ctx, ecosystem, names)
	if err != nil {
		return nil, err
	}
	byName := map[string][]store.Candidate{}
	for _, c := range candidates {
		byName[c.Package] = append(byName[c.Package], c)
	}
	var findings []store.Finding
	seen := map[string]bool{}
	for _, p := range newest {
		for _, c := range byName[vulnfeed.MatchName(p.Manager, p.Name, p.Source)] {
			if !affected(p, c) || seen[c.AdvisoryID+"\x00"+p.Name] {
				continue
			}
			seen[c.AdvisoryID+"\x00"+p.Name] = true
			findings = append(findings, store.Finding{AdvisoryID: c.AdvisoryID, Package: p.Name, Installed: p.EVR(), Fixed: c.Fixed, ImageID: imageID, Image: image, Stack: stackOf(p, imageID)})
		}
	}
	return findings, nil
}

// affected reports whether the installed version lies in the range of an advisory.
func affected(p software.Package, c store.Candidate) bool {
	installed := p.EVR()
	if c.Introduced != "0" && c.Introduced != "" {
		if cmp, ok := vercmp.Compare(p.Manager, installed, c.Introduced); !ok || cmp < 0 {
			return false
		}
	}
	if c.Fixed == "" {
		return true
	}
	cmp, ok := vercmp.Compare(p.Manager, installed, c.Fixed)
	return ok && cmp < 0
}

// stackOf tells what a vulnerable package belongs to: an image, an
// application stack, or else the operating system.
func stackOf(p software.Package, imageID string) string {
	if imageID != "" {
		return "image"
	}
	for _, name := range []string{p.Name, p.Source} {
		if id, _, ok := software.StackOf(name); ok && name != "" {
			return "app:" + id
		}
	}
	return "os"
}
