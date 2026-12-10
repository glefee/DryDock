package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"drydock/internal/api"
	"drydock/internal/store"
)

// label escapes a Prometheus label value: backslash, quote and new line.
func label(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// writeMetrics writes the metrics in the Prometheus text format.
func writeMetrics(out io.Writer, m store.Metrics) {
	var w strings.Builder
	defer func() { _, _ = io.WriteString(out, w.String()) }()
	gauge := func(name, help string) {
		fmt.Fprintf(&w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	gauge("drydock_machines", "Machines in the inventory, not archived.")
	fmt.Fprintf(&w, "drydock_machines %d\n", m.Machines)
	gauge("drydock_machines_unreachable", "Machines whose last probe did not reach them.")
	fmt.Fprintf(&w, "drydock_machines_unreachable %d\n", m.Unreachable)
	gauge("drydock_machines_reboot_required", "Machines that say they wait for a reboot.")
	fmt.Fprintf(&w, "drydock_machines_reboot_required %d\n", m.RebootRequired)

	gauge("drydock_vulnerabilities", "Vulnerabilities found in the fleet, by severity, without accepted risks.")
	for _, severity := range []string{"critical", "high", "medium", "low", "unknown"} {
		fmt.Fprintf(&w, "drydock_vulnerabilities{severity=%q} %d\n", severity, m.Vulnerabilities[severity])
	}
	gauge("drydock_vulnerabilities_exploited", "Vulnerabilities of the fleet in the known exploited catalogue.")
	fmt.Fprintf(&w, "drydock_vulnerabilities_exploited %d\n", m.Exploited)

	gauge("drydock_compliance_score", "Latest compliance score of a machine for a profile, in percent.")
	for _, s := range m.Scores {
		fmt.Fprintf(&w, "drydock_compliance_score{machine=\"%s\",profile=\"%s\"} %g\n", label(s.Machine), label(s.Profile), s.Score)
	}
	gauge("drydock_jobs", "Jobs queued or running, by kind.")
	for _, j := range m.Jobs {
		fmt.Fprintf(&w, "drydock_jobs{kind=\"%s\",status=\"%s\"} %d\n", label(j.Kind), label(j.Status), j.Count)
	}
	gauge("drydock_feed_age_seconds", "Age of the last successful reading of a feed.")
	names := make([]string, 0, len(m.FeedAge))
	for name := range m.FeedAge {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&w, "drydock_feed_age_seconds{feed=\"%s\"} %.0f\n", label(name), m.FeedAge[name].Seconds())
	}
	gauge("drydock_approvals_pending", "Waivers and risk acceptances that wait for an approval.")
	fmt.Fprintf(&w, "drydock_approvals_pending{kind=\"waiver\"} %d\n", m.PendingWaivers)
	fmt.Fprintf(&w, "drydock_approvals_pending{kind=\"risk\"} %d\n", m.PendingRisks)
}

func (h *handlers) GetMetrics(ctx context.Context, _ api.GetMetricsRequestObject) (api.GetMetricsResponseObject, error) {
	m, err := h.db.Metrics(ctx)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	writeMetrics(&b, m)
	return metricsResponse(b.String()), nil
}

// metricsResponse carries the version of the text format, which Prometheus reads.
type metricsResponse string

func (r metricsResponse) VisitGetMetricsResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, err := io.WriteString(w, string(r))
	return err
}
