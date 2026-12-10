package server

import (
	"context"
	"errors"
	"net/http"

	"drydock/internal/api"
	"drydock/internal/sshprobe"
)

func (h *handlers) SetMachineHypervisor(ctx context.Context, request api.SetMachineHypervisorRequestObject) (api.SetMachineHypervisorResponseObject, error) {
	body := request.Body
	if body == nil || (body.MachineId == nil && (body.Domain == nil || *body.Domain == "")) {
		m, err := h.db.SetHypervisor(ctx, request.MachineId, nil, "", h.event(ctx, "machine.hypervisor", ""))
		if err != nil {
			return nil, storeFailure(err)
		}
		return api.SetMachineHypervisor200JSONResponse(machineView(m)), nil
	}
	if body.MachineId == nil || body.Domain == nil || !domainRE.MatchString(*body.Domain) || *body.MachineId == request.MachineId {
		return nil, fail(http.StatusBadRequest, "invalid_hypervisor", "a host other than the machine and a domain name are required")
	}
	// The host says whether it lets Drydock snapshot this domain.
	target, code := h.runner.target(ctx, *body.MachineId)
	if code != "" {
		return nil, fail(http.StatusConflict, "hypervisor_unreachable", "the host is unknown, or its host key is not verified")
	}
	if _, err := h.runner.exec(ctx, target, sshprobe.CmdSnapshotCheck+*body.Domain, nil, 4096); err != nil {
		var failure *sshprobe.ExecError
		switch {
		case !errors.As(err, &failure) || failure.Status != sshprobe.StatusOK:
			return nil, fail(http.StatusConflict, "hypervisor_unreachable", "the host cannot be reached")
		case failure.ExitCode == 77:
			return nil, fail(http.StatusConflict, "snapshot_not_allowed", "the host does not list this domain for Drydock")
		case failure.ExitCode == 66:
			return nil, fail(http.StatusConflict, "snapshot_no_domain", "the host has no such domain")
		default:
			return nil, fail(http.StatusConflict, "snapshot_wrapper_refused", "the snapshot wrapper is absent on the host, or sudo refuses it")
		}
	}
	m, err := h.db.SetHypervisor(ctx, request.MachineId, body.MachineId, *body.Domain, h.event(ctx, "machine.hypervisor", ""))
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.SetMachineHypervisor200JSONResponse(machineView(m)), nil
}
