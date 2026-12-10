// Package naming holds the rules that names, addresses and tags obey, whether
// they are typed by a user or read from an inventory source.
package naming

import (
	"net"
	"regexp"
)

var (
	machineRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$`)
	// Group names are labels for people: letters of any alphabet are allowed.
	groupRE    = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._'’-]{0,79}$`)
	hostnameRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	usernameRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	tagRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
)

// Limits on what a machine carries.
const (
	MaxDescription = 500
	MaxTags        = 20
	MaxGroups      = 50
)

// Name reports whether s names a machine, an SSH key or a source.
func Name(s string) bool { return machineRE.MatchString(s) }

// Group reports whether s names a group.
func Group(s string) bool { return groupRE.MatchString(s) }

// Tag reports whether s is a tag.
func Tag(s string) bool { return tagRE.MatchString(s) }

// Address reports whether s is an IP address or a host name.
func Address(s string) bool {
	return net.ParseIP(s) != nil || (len(s) <= 253 && hostnameRE.MatchString(s))
}

// Port reports whether n is a TCP port.
func Port(n int) bool { return n >= 1 && n <= 65535 }

// Username reports whether s is an account Drydock may connect with: a
// dedicated one, never root.
func Username(s string) bool { return usernameRE.MatchString(s) && s != "root" }
