package software

import (
	"strings"
	"testing"
)

// FuzzParse feeds the parser what a compromised machine could send.
func FuzzParse(f *testing.F) {
	f.Add(listing)
	f.Add("drydock-software 1\n[end]\n")
	f.Add("drydock-software 1\n[packages rpm]\n\x00\t\t\n")
	f.Fuzz(func(t *testing.T, text string) {
		inv, err := Parse(strings.NewReader(text))
		if err == nil && inv == nil {
			t.Error("no inventory and no error")
		}
	})
}
