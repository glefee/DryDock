// Package software reads what the audit wrapper lists on a machine:
// packages, services, containers and images. The listing is untrusted text:
// every field is cleaned and bounded, and what does not fit is dropped.
package software

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits on a listing.
const (
	MaxPackages   = 30000
	MaxServices   = 5000
	MaxContainers = 5000
	MaxImages     = 5000
	// MaxImageContents bounds the images whose packages are kept, and
	// MaxImagePackages the packages kept for all of them together.
	MaxImageContents = 100
	MaxImagePackages = 200000
	maxField         = 300
	maxLine          = 4096
)

var (
	osRE      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)
	ownerRE   = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	imageIDRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	kernelRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,99}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:+-]{0,199}$`)
)

// ErrInvalid reports a listing that is not complete or not a listing.
var ErrInvalid = errors.New("not a usable software listing")

// Package is an installed package.
type Package struct {
	// Manager is "rpm" or "deb".
	Manager string
	Name    string
	Epoch   int
	Version string
	// Release is empty for a deb package: its version holds everything.
	Release string
	Arch    string
	// Source is the source package the binary package was built from.
	Source string
}

// EVR returns the version as the package manager prints it.
func (p Package) EVR() string {
	v := p.Version
	if p.Release != "" {
		v += "-" + p.Release
	}
	if p.Epoch > 0 {
		v = strconv.Itoa(p.Epoch) + ":" + v
	}
	return v
}

// Service is a systemd service that is running or enabled.
type Service struct {
	Name    string
	Running bool
	Enabled bool
}

// Container is a container of root, running or not.
type Container struct {
	// Engine is "podman" or "docker".
	Engine string
	ID     string
	Name   string
	Image  string
	State  string
	// Owner is the account a rootless container belongs to, empty for root.
	Owner string
}

// Image is a container image held by an engine.
type Image struct {
	Engine     string
	ID         string
	Repository string
	Tag        string
	Digest     string
	// Owner is the account a rootless image store belongs to, empty for root.
	Owner string
}

// ImageContent is what the package database of an image lists.
type ImageContent struct {
	// ImageID is "sha256:" and 64 hexadecimal digits.
	ImageID   string
	OSID      string
	OSVersion string
	// Packages have the manager "deb" or "apk".
	Packages []Package
}

// Inventory is the software found on a machine.
type Inventory struct {
	// OSID and OSVersion are ID and VERSION_ID of /etc/os-release: "rocky" and "9.8".
	OSID       string
	OSVersion  string
	Packages   []Package
	Services   []Service
	Containers []Container
	Images     []Image
	// Kernel is the running kernel, as "uname -r" prints it.
	Kernel string
	// Reboot says whether the machine waits for a reboot; nil when it
	// cannot tell. RebootPackages are the updates that wait for it.
	Reboot         *bool
	RebootPackages []string
	// RestartServices run code an update replaced: they need a restart.
	// Nil when the machine cannot tell.
	RestartServices []string
	// Contents lists the packages inside the images of root's Podman.
	Contents []ImageContent
	// Engines gives the version of each container engine that answers.
	Engines map[string]string
}

// Parse reads the output of "audit software".
func Parse(r io.Reader) (*Inventory, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, maxLine), maxLine)
	if !scanner.Scan() || !strings.HasPrefix(scanner.Text(), "drydock-software ") {
		return nil, ErrInvalid
	}
	inv := &Inventory{Engines: map[string]string{}}
	services := map[string]*Service{}
	var order []string
	section, complete, imagePackages := "", false, 0
	contents := map[string]*ImageContent{}
	var contentOrder []string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if section == "restart services" && inv.RestartServices == nil {
				inv.RestartServices = []string{}
			}
			if section == "end" {
				complete = true
				break
			}
			continue
		}
		fields, ok := split(line)
		if !ok {
			continue
		}
		kind, arg, _ := strings.Cut(section, " ")
		// "podman user NAME" names the rootless store of an account.
		owner := ""
		if engine, name, found := strings.Cut(arg, " user "); found && engine == "podman" && ownerRE.MatchString(name) && (kind == "containers" || kind == "images") {
			arg, owner = engine, name
		}
		switch {
		case section == "os" && len(fields) == 1:
			if key, value, ok := osField(fields[0]); ok && key == "id" {
				inv.OSID = strings.ToLower(value)
			} else if ok {
				inv.OSVersion = value
			}
		case section == "kernel" && len(fields) == 1 && kernelRE.MatchString(fields[0]):
			inv.Kernel = fields[0]
		case section == "reboot" && len(fields) == 1 && (fields[0] == "yes" || fields[0] == "no"):
			required := fields[0] == "yes"
			inv.Reboot = &required
		case section == "reboot packages" && len(fields) == 1 && nameRE.MatchString(fields[0]) && len(inv.RebootPackages) < 200:
			inv.RebootPackages = append(inv.RebootPackages, fields[0])
		case section == "restart services" && len(fields) == 1 && nameRE.MatchString(fields[0]) && len(inv.RestartServices) < 500:
			inv.RestartServices = append(inv.RestartServices, strings.TrimSuffix(fields[0], ".service"))
		case section == "packages rpm" && len(fields) == 6 && len(inv.Packages) < MaxPackages:
			epoch, err := strconv.Atoi(fields[1])
			// gpg-pubkey entries are the keys rpm trusts, not software.
			if err != nil || epoch < 0 || fields[0] == "" || fields[2] == "" || fields[0] == "gpg-pubkey" {
				continue
			}
			inv.Packages = append(inv.Packages, Package{
				Manager: "rpm", Name: fields[0], Epoch: epoch, Version: fields[2], Release: fields[3], Arch: fields[4], Source: sourceName(fields[5]),
			})
		case section == "packages deb" && len(fields) == 4 && len(inv.Packages) < MaxPackages:
			if p, ok := versioned("deb", fields); ok {
				inv.Packages = append(inv.Packages, p)
			}
		case kind == "services" && len(fields) == 1 && strings.HasSuffix(fields[0], ".service"):
			name := strings.TrimSuffix(fields[0], ".service")
			s := services[name]
			if s == nil {
				if len(services) == MaxServices {
					continue
				}
				s = &Service{Name: name}
				services[name] = s
				order = append(order, name)
			}
			s.Running = s.Running || arg == "running"
			s.Enabled = s.Enabled || arg == "enabled"
		case kind == "engine" && knownEngine(arg) && len(fields) == 1:
			inv.Engines[arg] = fields[0]
		case kind == "containers" && knownEngine(arg) && len(fields) == 4 && len(inv.Containers) < MaxContainers:
			inv.Containers = append(inv.Containers, Container{Engine: arg, ID: fields[0], Name: fields[1], Image: fields[2], State: strings.ToLower(fields[3]), Owner: owner})
		case kind == "images" && knownEngine(arg) && len(fields) == 4 && len(inv.Images) < MaxImages:
			inv.Images = append(inv.Images, Image{Engine: arg, ID: fields[0], Repository: none(fields[1]), Tag: none(fields[2]), Digest: none(fields[3]), Owner: owner})
		case kind == "image-os" || kind == "image-packages":
			parts := strings.Fields(arg)
			if len(parts) < 2 || parts[0] != "podman" || !imageIDRE.MatchString(parts[1]) {
				continue
			}
			content := contents[parts[1]]
			if content == nil {
				if len(contents) == MaxImageContents {
					continue
				}
				content = &ImageContent{ImageID: parts[1]}
				contents[parts[1]] = content
				contentOrder = append(contentOrder, parts[1])
			}
			switch {
			case kind == "image-os" && len(parts) == 2 && len(fields) == 1:
				if key, value, ok := osField(fields[0]); ok && key == "id" {
					content.OSID = strings.ToLower(value)
				} else if ok {
					content.OSVersion = value
				}
			case kind == "image-packages" && len(parts) == 3 && (parts[2] == "deb" || parts[2] == "apk") && len(fields) == 4 && imagePackages < MaxImagePackages:
				if p, ok := versioned(parts[2], fields); ok {
					content.Packages = append(content.Packages, p)
					imagePackages++
				}
			}
		}
	}
	// A listing cut short must not pass for a machine that lost its packages.
	if scanner.Err() != nil || !complete {
		return nil, ErrInvalid
	}
	for _, name := range order {
		inv.Services = append(inv.Services, *services[name])
	}
	for _, id := range contentOrder {
		inv.Contents = append(inv.Contents, *contents[id])
	}
	return inv, nil
}

// versioned reads a package whose version holds its epoch, as deb and apk
// print it: name, version, architecture, source.
func versioned(manager string, fields []string) (Package, bool) {
	if fields[0] == "" || fields[1] == "" {
		return Package{}, false
	}
	p := Package{Manager: manager, Name: fields[0], Version: fields[1], Arch: fields[2], Source: fields[3]}
	if epoch, rest, found := strings.Cut(p.Version, ":"); found && manager == "deb" {
		if n, err := strconv.Atoi(epoch); err == nil && n >= 0 {
			p.Epoch, p.Version = n, rest
		}
	}
	return p, true
}

// osField reads "id=rocky" or "version=9.8". The two lines of os-release
// come in no fixed order: each says what it is.
func osField(line string) (key, value string, ok bool) {
	key, value, found := strings.Cut(line, "=")
	if !found || (key != "id" && key != "version") || !osRE.MatchString(value) {
		return "", "", false
	}
	return key, value, true
}

func knownEngine(name string) bool { return name == "podman" || name == "docker" }

// none clears the placeholder the engines print for a missing value.
func none(s string) string {
	if s == "<none>" {
		return ""
	}
	return s
}

// sourceName turns "bash-5.1.8-9.el9.src.rpm" into "bash".
func sourceName(srpm string) string {
	name := strings.TrimSuffix(srpm, ".src.rpm")
	if name == srpm {
		return ""
	}
	for range 2 {
		i := strings.LastIndexByte(name, '-')
		if i <= 0 {
			return ""
		}
		name = name[:i]
	}
	return name
}

// split cuts a line into its tab-separated fields and refuses a line that
// holds anything else than short printable text.
func split(line string) ([]string, bool) {
	if line == "" || !utf8.ValidString(line) {
		return nil, false
	}
	fields := strings.Split(line, "\t")
	for i, f := range fields {
		f = strings.TrimSpace(f)
		if len(f) > maxField {
			return nil, false
		}
		for _, r := range f {
			if r < 0x20 || r == 0x7f {
				return nil, false
			}
		}
		fields[i] = f
	}
	return fields, true
}
