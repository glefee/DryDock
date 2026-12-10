package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
)

const remediationUsage = "usage: drydock remediation prepare [-rule ID]... MACHINE | show ID | check ID"

// ruleList collects the -rule flags.
type ruleList []string

func (l *ruleList) String() string     { return strings.Join(*l, ",") }
func (l *ruleList) Set(v string) error { *l = append(*l, v); return nil }

// remediation prepares, shows and simulates remediations. Applying one takes
// an interactive session: it is done in the web interface.
func remediation(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(remediationUsage)
	}
	client, err := session()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()

	switch args[0] {
	case "prepare":
		fs := flag.NewFlagSet("remediation prepare", flag.ContinueOnError)
		var rules ruleList
		fs.Var(&rules, "rule", "failed rule to remediate, repeatable (default: every failed rule)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New(remediationUsage)
		}
		return prepareRemediation(ctx, stdout, client, fs.Arg(0), rules)
	case "show", "check":
		if len(args) != 2 {
			return errors.New(remediationUsage)
		}
		id, err := uuid.Parse(args[1])
		if err != nil {
			return errors.New("the remediation identifier is not valid")
		}
		x, err := readRemediation(ctx, client, id)
		if err != nil {
			return err
		}
		if args[0] == "show" {
			return printRemediation(stdout, x)
		}
		return checkRemediation(ctx, stdout, client, x)
	default:
		return errors.New(remediationUsage)
	}
}

func prepareRemediation(ctx context.Context, stdout io.Writer, client *api.ClientWithResponses, name string, rules []string) error {
	machine, err := machineNamed(ctx, client, name)
	if err != nil {
		return err
	}
	reports, err := client.ListMachineReportsWithResponse(ctx, machine.Id)
	if err != nil {
		return fmt.Errorf("reach the server: %w", err)
	}
	if reports.JSON200 == nil {
		return apiFailure(reports.Status(), reports.JSON401, reports.JSON403, reports.JSON404)
	}
	if len(*reports.JSON200) == 0 {
		return fmt.Errorf("%s has no report yet", machine.Name)
	}
	body := api.RemediationRequest{ReportId: (*reports.JSON200)[0].Id}
	if len(rules) > 0 {
		body.RuleIds = &rules
	}
	resp, err := client.CreateRemediationWithResponse(ctx, body)
	if err != nil {
		return fmt.Errorf("reach the server: %w", err)
	}
	if resp.JSON201 == nil {
		return apiFailure(resp.Status(), resp.JSON400, resp.JSON401, resp.JSON403, resp.JSON404, resp.JSON409)
	}
	return printRemediation(stdout, *resp.JSON201)
}

func readRemediation(ctx context.Context, client *api.ClientWithResponses, id uuid.UUID) (api.Remediation, error) {
	resp, err := client.GetRemediationWithResponse(ctx, id)
	if err != nil {
		return api.Remediation{}, fmt.Errorf("reach the server: %w", err)
	}
	if resp.JSON200 == nil {
		return api.Remediation{}, apiFailure(resp.Status(), resp.JSON401, resp.JSON403, resp.JSON404)
	}
	return *resp.JSON200, nil
}

func printRemediation(stdout io.Writer, x api.Remediation) error {
	_, err := fmt.Fprintf(stdout, "remediation  %s\nmachine      %s\nprofile      %s · %s\nstatus       %s\nsha256       %s\nrules        %d in the playbook\n",
		x.Id, x.Machine.Name, x.BaselineName, x.ProfileTitle, x.Status, x.Sha256, x.Included)
	if err != nil {
		return err
	}
	if x.Rules != nil {
		for _, r := range *x.Rules {
			if !r.Included && r.Reason != nil {
				if _, err := fmt.Fprintf(stdout, "left out     %s (%s)\n", r.RuleId, *r.Reason); err != nil {
					return err
				}
			}
		}
	}
	if x.Playbook != nil {
		_, err = fmt.Fprintf(stdout, "\n%s", *x.Playbook)
	}
	return err
}

// checkRemediation simulates a remediation and prints what Ansible answered.
func checkRemediation(ctx context.Context, stdout io.Writer, client *api.ClientWithResponses, x api.Remediation) error {
	resp, err := client.CheckRemediationWithResponse(ctx, x.Id, api.RunRequest{Sha256: x.Sha256})
	if err != nil {
		return fmt.Errorf("reach the server: %w", err)
	}
	if resp.JSON202 == nil {
		return apiFailure(resp.Status(), resp.JSON400, resp.JSON401, resp.JSON403, resp.JSON404, resp.JSON409)
	}
	job := *resp.JSON202
	for job.Status == api.JobStatusQueued || job.Status == api.JobStatusRunning {
		select {
		case <-ctx.Done():
			return errors.New("the simulation did not end in time")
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
	if job.Output != nil {
		if _, err := fmt.Fprintln(stdout, *job.Output); err != nil {
			return err
		}
	}
	if job.Status != api.JobStatusSucceeded {
		return fmt.Errorf("the simulation ended as %s: %s", job.Status, job.Error)
	}
	return nil
}
