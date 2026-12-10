package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"drydock/internal/api"
	"drydock/internal/naming"
	"drydock/internal/netscan"
	"drydock/internal/store"
)

// ScanFunc looks for SSH servers; netscan.Scanner unless a test replaces it.
type ScanFunc func(ctx context.Context, addresses []netip.Addr, port int) []netscan.Host

// scanTimeout bounds a scan, below the write timeout of the server.
const scanTimeout = 45 * time.Second

func (h *handlers) ScanRange(ctx context.Context, request api.ScanRangeRequestObject) (api.ScanRangeResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	port := 22
	if request.Body.Port != nil {
		port = *request.Body.Port
	}
	if !naming.Port(port) {
		return nil, fail(http.StatusBadRequest, "invalid_address", "the port must be between 1 and 65535")
	}
	addresses, err := netscan.Addresses(request.Body.Range, h.scanNetworks)
	switch {
	case errors.Is(err, netscan.ErrTooLarge):
		return nil, fail(http.StatusBadRequest, "range_too_large", "the range holds more than 1024 addresses")
	case errors.Is(err, netscan.ErrNotAllowed):
		return nil, fail(http.StatusBadRequest, "range_not_allowed", "the range is outside the networks Drydock may scan")
	case err != nil:
		return nil, fail(http.StatusBadRequest, "invalid_range", "the range is not a CIDR block")
	}

	if !h.scanning.TryLock() {
		return nil, fail(http.StatusConflict, "scan_running", "a scan is already running")
	}
	defer h.scanning.Unlock()

	// Recorded first: no scan runs without its trace.
	scanned := strings.TrimSpace(request.Body.Range)
	event := h.event(ctx, "inventory.scan", scanned)
	event.Detail = map[string]string{"port": strconv.Itoa(port), "addresses": strconv.Itoa(len(addresses))}
	if err := h.db.AppendAudit(ctx, event); err != nil {
		return nil, err
	}

	scanCtx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	found := h.scan(scanCtx, addresses, port)

	machines, err := h.db.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return nil, err
	}
	known := make(map[string]store.Machine, 2*len(machines))
	for _, m := range machines {
		known[strings.ToLower(m.Name)] = m
		known[canonicalAddress(m.Address)] = m
	}

	result := api.ScanResult{Range: scanned, Port: port, Scanned: len(addresses), Hosts: make([]api.ScanHost, 0, len(found))}
	for _, host := range found {
		view := api.ScanHost{Address: host.Address, Banner: host.Banner}
		// A reverse DNS name is data from the network: kept only when valid.
		if naming.Name(host.Name) && naming.Address(host.Name) {
			name := strings.ToLower(host.Name)
			view.Name = &name
		}
		m, ok := known[canonicalAddress(host.Address)]
		if !ok && view.Name != nil {
			m, ok = known[*view.Name]
		}
		if ok {
			view.Machine = &api.MachineRef{Id: m.ID, Name: m.Name}
		}
		result.Hosts = append(result.Hosts, view)
	}
	return api.ScanRange200JSONResponse(result), nil
}

// canonicalAddress gives one spelling to an IP address or a host name.
func canonicalAddress(s string) string {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(s)
}
