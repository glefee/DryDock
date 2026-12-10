package vercmp

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

type pair struct {
	older, newer string
}

func check(t *testing.T, manager string, cmp func(a, b string) int, pairs []pair, same [][2]string) {
	t.Helper()
	for _, p := range pairs {
		if got := cmp(p.older, p.newer); got != -1 {
			t.Errorf("%s: %q vs %q = %d, want -1", manager, p.older, p.newer, got)
		}
		if got := cmp(p.newer, p.older); got != 1 {
			t.Errorf("%s: %q vs %q = %d, want 1", manager, p.newer, p.older, got)
		}
	}
	for _, s := range same {
		if got := cmp(s[0], s[1]); got != 0 {
			t.Errorf("%s: %q vs %q = %d, want 0", manager, s[0], s[1], got)
		}
	}
}

func TestRPM(t *testing.T) {
	check(t, "rpm", RPM, []pair{
		{"1.0", "2.0"},
		{"2.0", "2.0.1"},
		{"2.0.1", "2.0.1a"},
		{"5.5p1", "5.5p2"},
		{"5.5p1", "5.5p10"},
		{"xyz10", "xyz10.1"},
		{"xyz.4", "8"},
		{"10xyz", "10.1xyz"},
		{"xyz10", "xyz102"},
		{"1.9", "1.0010"},  // 10 > 9 as numbers
		{"2.5a", "2.50"},   // the numeric segment decides first
		{"1.0~rc1", "1.0"}, // a tilde sorts before the release
		{"1.0~rc1", "1.0~rc2"},
		{"1.0~rc1~git123", "1.0~rc1"},
		{"1.0", "1.0^"}, // a caret sorts after it
		{"1.0^git1", "1.0^git2"},
		{"1.0^git1", "1.01"},
		{"1.0~rc1", "1.0^git1"},
		// Epochs and releases, as distributions really write them.
		{"1.20.1-14.el9_2", "1.20.1-14.el9_2.1"},
		{"1:1.20.1-14.el9_2.1", "1:1.20.1-20.el9"},
		{"9.9-1", "1:1.0-1"},
		{"3.0.7-27.el9", "3.0.7-27.el9.0.2"},
		{"5.14.0-427.13.1.el9_4", "5.14.0-427.42.1.el9_4"},
		{"5.14.0-427.42.1.el9_4", "5.14.0-503.11.1.el9_5"},
		{"1:3.0.1-41.el9_0", "1:3.0.1-43.el9_0"},
		{"1.0", "1.0-1"}, // without a release, older than with one
		{"1:1.14.1-9.module+el8.0.0+184+e34fea82", "1:1.14.1-9.module+el8.4.0+542+81547229"},
		{"2.34-60.el9", "2.34-100.el9_4.2"},
	}, [][2]string{
		{"1.0", "1.0"},
		{"1.0", "1..0"},
		{"1_0", "1.0"},
		{"0:1.0-1", "1.0-1"},
		{"1.05", "1.5"},
		{"1.0~rc1", "1.0~rc1"},
	})
}

func TestDeb(t *testing.T) {
	check(t, "deb", Deb, []pair{
		{"1.0", "1.1"},
		{"1.0-1", "1.0-2"},
		{"1.0-1", "1.0-1+deb12u1"},
		{"1.0-1~bpo12+1", "1.0-1"},
		{"1.0~rc1-1", "1.0-1"},
		{"1.0~~", "1.0~"},
		{"1.0", "1.0a"},
		{"1.0a", "1.0+"},     // letters sort before other characters
		{"9.9-1", "1:0.1-1"}, // the epoch decides
		{"3.0.11-1~deb12u2", "3.0.15-1~deb12u1"},
		{"3.0.15-1~deb12u1", "3.0.15-1"},
		{"2.36-9+deb12u7", "2.36-9+deb12u10"},
		{"1.2.13.dfsg-1", "1.2.13.dfsg-1+b1"},
		{"1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u5"},
		{"2.6.2", "2.6.10"},
		{"1.0-1", "1.0.0-1"},
	}, [][2]string{
		{"1.0-1", "1.0-1"},
		{"0:1.0-1", "1.0-1"},
		{"1.0", "1.0-0"},
		{"1.00", "1.0"},
	})
}

func TestAPK(t *testing.T) {
	check(t, "apk", APK, []pair{
		{"1.2.5-r0", "1.2.5-r1"},
		{"1.2.5-r9", "1.2.5-r10"},
		{"1.2.4-r5", "1.2.5-r0"},
		{"3.3.2-r0", "3.3.2-r1"},
		{"3.3.2-r4", "3.3.10-r0"},
		{"1.36.1-r29", "1.37.0-r0"},
		{"1.0_alpha1", "1.0_beta1"},
		{"1.0_beta2", "1.0_rc1"},
		{"1.0_rc1", "1.0"},
		{"1.0", "1.0_p1"},
		{"1.0_p1", "1.0_p2"},
		{"1.0", "1.0a"},
		{"1.0a", "1.0b"},
		{"1.0", "1.0.1"},
		{"2.4.54-r0", "2.4.55-r0"},
		{"9.7_p1-r4", "9.8_p1-r0"},
		{"1.0_git20230101", "1.0_git20240101"},
		{"1.0", "1.0-r0"}, // without a revision, older than revision 0
	}, [][2]string{
		{"1.2.5-r0", "1.2.5-r0"},
		{"1.0", "1.0"},
	})
}

func TestCompare(t *testing.T) {
	if c, ok := Compare("rpm", "1-1", "1-2"); !ok || c != -1 {
		t.Errorf("rpm through Compare = %d, %v", c, ok)
	}
	if _, ok := Compare("pip", "1", "2"); ok {
		t.Error("an unknown manager was compared")
	}
	// Hostile versions must not panic.
	for _, v := range []string{"", ":", "-", "~", "^", "1:", "-r", "_", "\x00", "999999999999999999999999999999"} {
		for _, m := range []string{"rpm", "deb", "apk"} {
			Compare(m, v, "1.0")
			Compare(m, "1.0", v)
			Compare(m, v, v)
		}
	}
}

// TestAgainstTheRealTools replays pairs of versions taken from public
// advisories and ordered by rpm, dpkg and apk themselves. Each line of the
// reference holds "manager result a b".
func TestAgainstTheRealTools(t *testing.T) {
	raw, err := os.ReadFile("testdata/reference.txt")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 {
			t.Fatalf("malformed reference line %q", line)
		}
		want, _ := strconv.Atoi(f[1])
		if got, _ := Compare(f[0], f[2], f[3]); got != want {
			t.Errorf("%s: %q vs %q = %d, the tool says %d", f[0], f[2], f[3], got, want)
		}
		checked++
	}
	if checked < 1500 {
		t.Errorf("only %d pairs checked", checked)
	}
}
