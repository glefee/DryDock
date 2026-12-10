package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"drydock/internal/api"
)

// session returns a client for the recorded server.
func session() (*api.ClientWithResponses, error) {
	cfg, err := recorded()
	if err != nil {
		return nil, err
	}
	return clientFor(cfg)
}

func baseline(args []string, stdout io.Writer) error {
	const usage = "usage: drydock baseline list | drydock baseline load -name NAME FILE"
	if len(args) == 0 {
		return errors.New(usage)
	}
	client, err := session()
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		resp, err := client.ListBaselinesWithResponse(ctx)
		if err != nil {
			return fmt.Errorf("reach the server: %w", err)
		}
		if resp.JSON200 == nil {
			return apiFailure(resp.Status(), resp.JSON401, resp.JSON403)
		}
		return printBaselines(stdout, *resp.JSON200)
	case "load":
		fs := flag.NewFlagSet("baseline load", flag.ContinueOnError)
		name := fs.String("name", "", "name of the baseline in Drydock")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *name == "" || fs.NArg() != 1 {
			return errors.New(usage)
		}
		file, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		resp, err := client.CreateBaselineWithBodyWithResponse(ctx, &api.CreateBaselineParams{Name: *name}, "application/xml", file)
		if err != nil {
			return fmt.Errorf("reach the server: %w", err)
		}
		if resp.JSON201 == nil {
			return apiFailure(resp.Status(), resp.JSON400, resp.JSON401, resp.JSON403, resp.JSON409)
		}
		return printBaselines(stdout, []api.Baseline{*resp.JSON201})
	default:
		return errors.New(usage)
	}
}

func printBaselines(stdout io.Writer, baselines []api.Baseline) error {
	w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, b := range baselines {
		_, _ = fmt.Fprintf(w, "%s\t%s %s\tsha256 %s\n", b.Name, b.Title, b.Version, b.Sha256)
		for _, p := range b.Profiles {
			_, _ = fmt.Fprintf(w, "  %s\t%s\t%d rules\n", p.Id, p.Title, p.Rules)
		}
	}
	return w.Flush()
}

// machineNamed finds a machine by its exact name.
func machineNamed(ctx context.Context, client *api.ClientWithResponses, name string) (api.Machine, error) {
	resp, err := client.ListMachinesWithResponse(ctx, &api.ListMachinesParams{Q: &name})
	if err != nil {
		return api.Machine{}, fmt.Errorf("reach the server: %w", err)
	}
	if resp.JSON200 == nil {
		return api.Machine{}, apiFailure(resp.Status(), resp.JSON401, resp.JSON403)
	}
	for _, m := range *resp.JSON200 {
		if strings.EqualFold(m.Name, name) {
			return m, nil
		}
	}
	return api.Machine{}, fmt.Errorf("no machine named %q", name)
}

func evaluate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	baselineName := fs.String("baseline", "", "baseline to evaluate against (default: the one assigned to the machine)")
	profile := fs.String("profile", "", "profile of the baseline")
	wait := fs.Bool("wait", false, "wait for the evaluation and print its result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (*baselineName == "") != (*profile == "") {
		return errors.New("usage: drydock evaluate [-baseline NAME -profile ID] [-wait] MACHINE")
	}
	client, err := session()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	machine, err := machineNamed(ctx, client, fs.Arg(0))
	if err != nil {
		return err
	}
	var body api.AssignmentRequest
	if *baselineName != "" {
		list, err := client.ListBaselinesWithResponse(ctx)
		if err != nil {
			return fmt.Errorf("reach the server: %w", err)
		}
		if list.JSON200 == nil {
			return apiFailure(list.Status(), list.JSON401, list.JSON403)
		}
		for _, b := range *list.JSON200 {
			if strings.EqualFold(b.Name, *baselineName) {
				body.BaselineId, body.ProfileId = &b.Id, profile
			}
		}
		if body.BaselineId == nil {
			return fmt.Errorf("no baseline named %q", *baselineName)
		}
	}
	resp, err := client.EvaluateMachineWithResponse(ctx, machine.Id, body)
	if err != nil {
		return fmt.Errorf("reach the server: %w", err)
	}
	if resp.JSON202 == nil {
		return apiFailure(resp.Status(), resp.JSON400, resp.JSON401, resp.JSON403, resp.JSON404, resp.JSON409)
	}
	job := *resp.JSON202
	if _, err := fmt.Fprintf(stdout, "Evaluation of %s queued: %s, %s (job %s).\n", machine.Name, job.BaselineName, job.ProfileTitle, job.Id); err != nil || !*wait {
		return err
	}
	for job.Status == "queued" || job.Status == "running" {
		select {
		case <-ctx.Done():
			return errors.New("the evaluation is still running; see the web interface")
		case <-time.After(2 * time.Second):
		}
		got, err := client.GetJobWithResponse(ctx, job.Id)
		if err != nil {
			return fmt.Errorf("reach the server: %w", err)
		}
		if got.JSON200 == nil {
			return apiFailure(got.Status(), got.JSON401, got.JSON403, got.JSON404)
		}
		job = *got.JSON200
	}
	if job.Status != "succeeded" || job.ReportId == nil {
		return fmt.Errorf("the evaluation ended as %s %s", job.Status, job.Error)
	}
	return printReport(ctx, stdout, client, *job.ReportId)
}

func report(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: drydock report MACHINE")
	}
	client, err := session()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	machine, err := machineNamed(ctx, client, args[0])
	if err != nil {
		return err
	}
	resp, err := client.ListMachineReportsWithResponse(ctx, machine.Id)
	if err != nil {
		return fmt.Errorf("reach the server: %w", err)
	}
	if resp.JSON200 == nil {
		return apiFailure(resp.Status(), resp.JSON401, resp.JSON403, resp.JSON404)
	}
	if len(*resp.JSON200) == 0 {
		return fmt.Errorf("%s has no report yet", machine.Name)
	}
	return printReport(ctx, stdout, client, (*resp.JSON200)[0].Id)
}

func printReport(ctx context.Context, stdout io.Writer, client *api.ClientWithResponses, id [16]byte) error {
	resp, err := client.GetReportWithResponse(ctx, id)
	if err != nil {
		return fmt.Errorf("reach the server: %w", err)
	}
	if resp.JSON200 == nil {
		return apiFailure(resp.Status(), resp.JSON401, resp.JSON403, resp.JSON404)
	}
	r := *resp.JSON200
	w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "machine\t%s\nbaseline\t%s\nprofile\t%s\nevaluated\t%s\nscore\t%.2f\npassed\t%d\nfailed\t%d\nother\t%d\n",
		r.Machine.Name, r.BaselineName, r.ProfileTitle, r.FinishedAt.Local().Format("2006-01-02 15:04"), r.Score, r.Passed, r.Failed, r.Other)
	if r.Rules != nil {
		for _, rule := range *r.Rules {
			if rule.Result == "fail" {
				_, _ = fmt.Fprintf(w, "fail\t%s\t%s\n", rule.Severity, rule.Title)
			}
		}
	}
	return w.Flush()
}
