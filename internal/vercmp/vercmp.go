// Package vercmp orders package versions the way each package manager does:
// rpm, dpkg and apk. A vulnerability is matched by comparing the installed
// version with the first fixed one, so a wrong order is a wrong finding.
package vercmp

import (
	"strconv"
	"strings"
)

// Compare returns -1, 0 or 1 as version a is older than, the same as or
// newer than b, for the package manager "rpm", "deb" or "apk". Versions hold
// their epoch and release, as the manager prints them. The second result is
// false for an unknown manager.
func Compare(manager, a, b string) (int, bool) {
	switch manager {
	case "rpm":
		return RPM(a, b), true
	case "deb":
		return Deb(a, b), true
	case "apk":
		return APK(a, b), true
	}
	return 0, false
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// epoch splits "1:2.3" into 1 and "2.3"; a version without epoch has epoch 0.
func epoch(v string) (int, string) {
	if head, rest, found := strings.Cut(v, ":"); found {
		if n, err := strconv.Atoi(head); err == nil && n >= 0 {
			return n, rest
		}
	}
	return 0, v
}

// RPM compares two "epoch:version-release" strings as rpm does.
func RPM(a, b string) int {
	ea, a := epoch(a)
	eb, b := epoch(b)
	if ea != eb {
		return sign(ea - eb)
	}
	va, ra, hasRA := cutRelease(a)
	vb, rb, hasRB := cutRelease(b)
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	// A version without a release is older than the same one with a release.
	switch {
	case !hasRA && !hasRB:
		return 0
	case !hasRA:
		return -1
	case !hasRB:
		return 1
	}
	return rpmvercmp(ra, rb)
}

// cutRelease splits "version-release" at its last hyphen.
func cutRelease(s string) (version, release string, found bool) {
	i := strings.LastIndex(s, "-")
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// rpmvercmp is the segment comparison of rpm (lib/rpmvercmp.c).
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isDigit(a[i]) && !isAlpha(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isDigit(b[j]) && !isAlpha(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		// A tilde sorts before everything, even the end of the string.
		ta, tb := i < len(a) && a[i] == '~', j < len(b) && b[j] == '~'
		if ta || tb {
			if !ta {
				return 1
			}
			if !tb {
				return -1
			}
			i++
			j++
			continue
		}
		// A caret sorts after the end of the string and before anything else.
		ca, cb := i < len(a) && a[i] == '^', j < len(b) && b[j] == '^'
		if ca || cb {
			switch {
			case i >= len(a):
				return -1
			case j >= len(b):
				return 1
			case !ca:
				return 1
			case !cb:
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		si, sj := i, j
		numeric := isDigit(a[i])
		if numeric {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		sa, sb := a[si:i], b[sj:j]
		// Segments of different kinds: the numeric one is newer.
		if sb == "" {
			if numeric {
				return 1
			}
			return -1
		}
		if numeric {
			if c := compareNumbers(sa, sb); c != 0 {
				return c
			}
		} else if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i >= len(a):
		return -1
	}
	return 1
}

// compareNumbers orders two strings of digits of any length.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

// Deb compares two "epoch:upstream-revision" strings as dpkg does.
func Deb(a, b string) int {
	ea, a := epoch(a)
	eb, b := epoch(b)
	if ea != eb {
		return sign(ea - eb)
	}
	ua, ra, _ := cutRelease(a)
	ub, rb, _ := cutRelease(b)
	if c := debPart(ua, ub); c != 0 {
		return c
	}
	return debPart(ra, rb)
}

// debOrder ranks a character in the non-digit parts of a Debian version:
// tilde first, then the end of the part, then letters, then the rest.
func debOrder(s string, i int) int {
	if i >= len(s) || isDigit(s[i]) {
		return 0
	}
	c := s[i]
	switch {
	case c == '~':
		return -1
	case isAlpha(c):
		return int(c)
	}
	return int(c) + 256
}

func debPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if c := debOrder(a, i) - debOrder(b, j); c != 0 {
				return sign(c)
			}
			i++
			j++
		}
		si, sj := i, j
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if c := compareNumbers(a[min(si, len(a)):min(i, len(a))], b[min(sj, len(b)):min(j, len(b))]); c != 0 {
			return c
		}
	}
	return 0
}
