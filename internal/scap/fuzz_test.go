package scap

import (
	"bytes"
	"os"
	"testing"
)

// FuzzParseResults feeds the parser results a compromised machine could send.
func FuzzParseResults(f *testing.F) {
	if seed, err := os.ReadFile("testdata/results.xml"); err == nil {
		f.Add(seed)
	}
	f.Add([]byte(`<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><TestResult/></Benchmark>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseResults(bytes.NewReader(data))
	})
}

// FuzzParseBenchmark feeds the parser a baseline file an administrator uploads.
func FuzzParseBenchmark(f *testing.F) {
	if seed, err := os.ReadFile("testdata/benchmark.xml"); err == nil {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseBenchmark(bytes.NewReader(data))
	})
}
