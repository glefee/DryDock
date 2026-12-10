package vercmp

import (
	"strconv"
	"strings"
)

// apkSuffixes ranks the suffixes of an Alpine version: those before a
// release sort below it, those after sort above.
var apkSuffixes = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

type apkVersion struct {
	numbers  []string
	letter   byte
	suffixes []apkSuffix
	revision int
}

type apkSuffix struct {
	rank   int
	number int
}

// parseAPK reads "1.2.3b_rc1_p2-r4". Text it does not understand is left
// out: two versions that differ only there compare as equal.
func parseAPK(v string) apkVersion {
	// Without a revision, a version is older than its revision 0.
	out := apkVersion{revision: -1}
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		if n, err := strconv.Atoi(v[i+2:]); err == nil {
			out.revision, v = n, v[:i]
		}
	}
	main, rest, _ := strings.Cut(v, "_")
	if n := len(main); n > 0 && main[n-1] >= 'a' && main[n-1] <= 'z' {
		out.letter, main = main[n-1], main[:n-1]
	}
	out.numbers = strings.Split(main, ".")
	if rest == "" {
		return out
	}
	for _, s := range strings.Split(rest, "_") {
		name := strings.TrimRight(s, "0123456789")
		rank, known := apkSuffixes[name]
		if !known {
			continue
		}
		number, _ := strconv.Atoi(s[len(name):])
		out.suffixes = append(out.suffixes, apkSuffix{rank: rank, number: number})
	}
	return out
}

// APK compares two Alpine package versions as apk does.
func APK(a, b string) int {
	va, vb := parseAPK(a), parseAPK(b)
	for i := 0; i < len(va.numbers) || i < len(vb.numbers); i++ {
		switch {
		case i >= len(va.numbers):
			return -1
		case i >= len(vb.numbers):
			return 1
		}
		na, nb := va.numbers[i], vb.numbers[i]
		// After the first, a component with a leading zero is compared as text.
		if i > 0 && (strings.HasPrefix(na, "0") || strings.HasPrefix(nb, "0")) && isNumber(na) && isNumber(nb) {
			if c := strings.Compare(na, nb); c != 0 {
				return c
			}
			continue
		}
		if isNumber(na) && isNumber(nb) {
			if c := compareNumbers(na, nb); c != 0 {
				return c
			}
		} else if c := strings.Compare(na, nb); c != 0 {
			return c
		}
	}
	if va.letter != vb.letter {
		return sign(int(va.letter) - int(vb.letter))
	}
	for i := 0; i < len(va.suffixes) || i < len(vb.suffixes); i++ {
		var sa, sb apkSuffix
		if i < len(va.suffixes) {
			sa = va.suffixes[i]
		}
		if i < len(vb.suffixes) {
			sb = vb.suffixes[i]
		}
		if sa.rank != sb.rank {
			return sign(sa.rank - sb.rank)
		}
		if sa.number != sb.number {
			return sign(sa.number - sb.number)
		}
	}
	return sign(va.revision - vb.revision)
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}
