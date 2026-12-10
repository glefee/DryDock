// Package cvss computes the base score of a CVSS 3.0 or 3.1 vector.
package cvss

import (
	"math"
	"strings"
)

// Severity names, as the CVSS specification rates a base score.
const (
	None     = "none"
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

var weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// Base returns the base score of a "CVSS:3.x/..." vector, from 0 to 10. It
// reports false for another version or a vector that lacks a base metric.
func Base(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return 0, false
	}
	metrics := map[string]string{}
	for _, p := range parts[1:] {
		name, value, found := strings.Cut(p, ":")
		if !found {
			return 0, false
		}
		metrics[name] = value
	}
	values := map[string]float64{}
	for name, table := range weights {
		w, ok := table[metrics[name]]
		if !ok {
			return 0, false
		}
		values[name] = w
	}
	changed := metrics["S"] == "C"
	if !changed && metrics["S"] != "U" {
		return 0, false
	}
	// Privileges required weigh more when the scope changes.
	pr, ok := map[string][2]float64{"N": {0.85, 0.85}, "L": {0.62, 0.68}, "H": {0.27, 0.5}}[metrics["PR"]]
	if !ok {
		return 0, false
	}
	required := pr[0]
	if changed {
		required = pr[1]
	}

	iss := 1 - (1-values["C"])*(1-values["I"])*(1-values["A"])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * values["AV"] * values["AC"] * required * values["UI"]
	score := math.Min(impact+exploitability, 10)
	if changed {
		score = math.Min(1.08*(impact+exploitability), 10)
	}
	return roundUp(score), true
}

// roundUp rounds to one decimal, upwards, as the 3.1 specification defines
// it to avoid floating-point surprises.
func roundUp(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}

// Rating names the severity of a base score.
func Rating(score float64) string {
	switch {
	case score >= 9:
		return Critical
	case score >= 7:
		return High
	case score >= 4:
		return Medium
	case score > 0:
		return Low
	}
	return None
}
