package vercmp

import "testing"

// FuzzCompare checks that any two versions, as a machine may print them, are
// ordered consistently: a version equals itself and swapping reverses the order.
func FuzzCompare(f *testing.F) {
	for _, seed := range [][2]string{
		{"1:2.3-4.el9", "2.3-5.el9"}, {"1.0~rc1", "1.0"}, {"2.36.1-r2", "2.36.1_p1-r0"}, {"", "0"}, {"a.b.c", "1..2"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, manager := range []string{"rpm", "deb", "apk"} {
			ab, _ := Compare(manager, a, b)
			ba, _ := Compare(manager, b, a)
			if ab != -ba {
				t.Errorf("%s: Compare(%q, %q) = %d but Compare(%q, %q) = %d", manager, a, b, ab, b, a, ba)
			}
			if same, _ := Compare(manager, a, a); same != 0 {
				t.Errorf("%s: Compare(%q, %q) = %d", manager, a, a, same)
			}
		}
	})
}
