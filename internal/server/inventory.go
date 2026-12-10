package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/naming"
	"drydock/internal/sshprobe"
	"drydock/internal/store"
)

// apiError is an error a handler returns to answer with a status and a code.
type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.code }

func fail(status int, code, message string) error {
	return &apiError{status: status, code: code, message: message}
}

// storeFailure maps the errors of the store to API errors.
func storeFailure(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fail(http.StatusNotFound, "not_found", "no such resource")
	case errors.Is(err, store.ErrConflict):
		return fail(http.StatusConflict, "conflict", "the name is already taken")
	case errors.Is(err, store.ErrInUse):
		return fail(http.StatusConflict, "in_use", "the resource is still referenced")
	case errors.Is(err, store.ErrJumpChain):
		return fail(http.StatusConflict, "jump_chain", "a jump host is reached directly, and a machine others go through has no jump host")
	case errors.Is(err, store.ErrManaged):
		return fail(http.StatusConflict, "managed_by_source", "the name and the address are set by the source of the machine")
	case errors.Is(err, store.ErrInvalidReference):
		return fail(http.StatusBadRequest, "invalid_reference", "the identity or a group does not exist")
	default:
		return err
	}
}

func (h *handlers) event(ctx context.Context, action, target string) store.AuditEvent {
	p := caller(ctx)
	return store.AuditEvent{Actor: p.Label(), ActorID: &p.UserID, Action: action, Target: target, Outcome: store.OutcomeSuccess, SourceIP: sourceIPFrom(ctx)}
}

func identityView(i store.SSHIdentity) api.Identity {
	return api.Identity{Id: i.ID, Name: i.Name, PublicKey: i.PublicKey, Fingerprint: i.Fingerprint, CreatedAt: i.CreatedAt, Machines: i.Machines, Certified: i.Certified}
}

func (h *handlers) ListIdentities(ctx context.Context, _ api.ListIdentitiesRequestObject) (api.ListIdentitiesResponseObject, error) {
	identities, err := h.db.ListSSHIdentities(ctx)
	if err != nil {
		return nil, err
	}
	views := make(api.ListIdentities200JSONResponse, 0, len(identities))
	for _, i := range identities {
		views = append(views, identityView(i))
	}
	return views, nil
}

func (h *handlers) CreateIdentity(ctx context.Context, request api.CreateIdentityRequestObject) (api.CreateIdentityResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	name := strings.TrimSpace(request.Body.Name)
	if !naming.Name(name) {
		return nil, fail(http.StatusBadRequest, "invalid_name", "the name is not valid")
	}

	identity := store.SSHIdentity{ID: uuid.New(), Name: name}
	comment := "drydock:" + name
	var privateKey []byte
	if request.Body.PrivateKey != nil && strings.TrimSpace(*request.Body.PrivateKey) != "" {
		privateKey = []byte(*request.Body.PrivateKey)
		signer, public, err := sshprobe.ParsePrivateKey(privateKey, comment)
		if err != nil {
			return nil, fail(http.StatusBadRequest, "invalid_key", err.Error())
		}
		identity.PublicKey, identity.Fingerprint = public, sshprobe.Fingerprint(signer.PublicKey())
	} else {
		var err error
		privateKey, identity.PublicKey, err = sshprobe.GenerateKey(comment)
		if err != nil {
			return nil, err
		}
		public, err := sshprobe.ParseAuthorizedKey(identity.PublicKey)
		if err != nil {
			return nil, err
		}
		identity.Fingerprint = sshprobe.Fingerprint(public)
	}

	event := h.event(ctx, "identity.create", name)
	event.Detail = map[string]string{"fingerprint": identity.Fingerprint}
	created, err := h.db.CreateSSHIdentity(ctx, identity, h.secrets.Seal(privateKey, identityContext(identity.ID)), event)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CreateIdentity201JSONResponse(identityView(created)), nil
}

// identityContext binds a sealed private key to its identity.
func identityContext(id uuid.UUID) string { return "ssh-identity:" + id.String() }

func authorityContext(id uuid.UUID) string { return "ssh-authority:" + id.String() }

func (h *handlers) DeleteIdentity(ctx context.Context, request api.DeleteIdentityRequestObject) (api.DeleteIdentityResponseObject, error) {
	if err := h.db.DeleteSSHIdentity(ctx, request.IdentityId, h.event(ctx, "identity.delete", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.DeleteIdentity204Response{}, nil
}

func (h *handlers) ListGroups(ctx context.Context, _ api.ListGroupsRequestObject) (api.ListGroupsResponseObject, error) {
	groups, err := h.db.ListMachineGroups(ctx)
	if err != nil {
		return nil, err
	}
	views := make(api.ListGroups200JSONResponse, 0, len(groups))
	for _, g := range groups {
		views = append(views, api.Group{Id: g.ID, Name: g.Name, Description: g.Description, Machines: g.Machines, Baseline: assignmentView(g.Baseline)})
	}
	return views, nil
}

func (h *handlers) CreateGroup(ctx context.Context, request api.CreateGroupRequestObject) (api.CreateGroupResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	name := strings.TrimSpace(request.Body.Name)
	description := ""
	if request.Body.Description != nil {
		description = strings.TrimSpace(*request.Body.Description)
	}
	if !naming.Group(name) || len(description) > naming.MaxDescription {
		return nil, fail(http.StatusBadRequest, "invalid_name", "the name or the description is not valid")
	}
	g, err := h.db.CreateMachineGroup(ctx, name, description, h.event(ctx, "group.create", name))
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CreateGroup201JSONResponse{Id: g.ID, Name: g.Name, Description: g.Description}, nil
}

func (h *handlers) DeleteGroup(ctx context.Context, request api.DeleteGroupRequestObject) (api.DeleteGroupResponseObject, error) {
	if err := h.db.DeleteMachineGroup(ctx, request.GroupId, h.event(ctx, "group.delete", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.DeleteGroup204Response{}, nil
}

func fingerprintOf(authorizedKey *string) *string {
	if authorizedKey == nil {
		return nil
	}
	key, err := sshprobe.ParseAuthorizedKey(*authorizedKey)
	if err != nil {
		return nil
	}
	fp := sshprobe.Fingerprint(key)
	return &fp
}

func machineView(m store.Machine) api.Machine {
	groups := make([]api.GroupRef, 0, len(m.Groups))
	for _, g := range m.Groups {
		groups = append(groups, api.GroupRef{Id: g.ID, Name: g.Name, FromSource: g.FromSource})
	}
	tags, sourceTags := m.Tags, m.SourceTags
	if tags == nil {
		tags = []string{}
	}
	if sourceTags == nil {
		sourceTags = []string{}
	}
	var from *api.SourceRef
	if m.SourceID != nil && m.SourceName != nil {
		from = &api.SourceRef{Id: *m.SourceID, Name: *m.SourceName}
	}
	var jump *api.MachineRef
	if m.JumpHost != nil {
		jump = &api.MachineRef{Id: m.JumpHost.ID, Name: m.JumpHost.Name}
	}
	var host *api.Hypervisor
	if m.Hypervisor != nil {
		host = &api.Hypervisor{Id: m.Hypervisor.ID, Name: m.Hypervisor.Name, Domain: m.Hypervisor.Domain}
	}
	return api.Machine{
		Hypervisor: host, JumpHost: jump, JumpFor: m.JumpFor,
		Source: from, SourceTags: sourceTags, MissingSince: m.MissingSince, Baseline: assignmentView(m.Baseline),
		Id: m.ID, Name: m.Name, Address: m.Address, Port: m.Port, Username: m.Username, IdentityId: m.IdentityID,
		Description: m.Description, Tags: tags, Groups: groups,
		Status: api.MachineStatus(m.Status), CheckedAt: m.CheckedAt, SudoProfile: api.MachineSudoProfile(m.SudoProfile),
		TrustedHostKey: fingerprintOf(m.HostKey), PresentedHostKey: fingerprintOf(m.PresentedHostKey),
		Facts:     api.MachineFacts{OsName: m.OSName, OsVersion: m.OSVersion, Kernel: m.Kernel, Arch: m.Arch},
		CreatedAt: m.CreatedAt,
	}
}

// machineInput validates what a user sets on a machine.
func machineInput(body *api.MachineRequest) (store.MachineInput, error) {
	if body == nil {
		return store.MachineInput{}, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	in := store.MachineInput{
		Name: strings.TrimSpace(body.Name), Address: strings.TrimSpace(body.Address),
		Username: strings.TrimSpace(body.Username), IdentityID: body.IdentityId, Port: 22, Tags: []string{},
		JumpHostID: body.JumpHostId,
	}
	if body.Port != nil {
		in.Port = *body.Port
	}
	if body.Description != nil {
		in.Description = strings.TrimSpace(*body.Description)
	}
	if !naming.Name(in.Name) || len(in.Description) > naming.MaxDescription {
		return in, fail(http.StatusBadRequest, "invalid_name", "the name or the description is not valid")
	}
	if !naming.Address(in.Address) {
		return in, fail(http.StatusBadRequest, "invalid_address", "the address must be a host name or an IP address")
	}
	if !naming.Port(in.Port) {
		return in, fail(http.StatusBadRequest, "invalid_address", "the port must be between 1 and 65535")
	}
	// Drydock never connects as root: the account is a dedicated one, raised
	// through sudo for a closed list of commands.
	if !naming.Username(in.Username) {
		return in, fail(http.StatusBadRequest, "invalid_username", "the account must be a dedicated one, never root")
	}
	if body.Tags != nil {
		seen := map[string]bool{}
		for _, tag := range *body.Tags {
			tag = strings.ToLower(strings.TrimSpace(tag))
			if !naming.Tag(tag) {
				return in, fail(http.StatusBadRequest, "invalid_tag", "a tag is not valid")
			}
			if !seen[tag] {
				seen[tag] = true
				in.Tags = append(in.Tags, tag)
			}
		}
		if len(in.Tags) > naming.MaxTags {
			return in, fail(http.StatusBadRequest, "invalid_tag", "too many tags")
		}
	}
	if body.GroupIds != nil {
		if len(*body.GroupIds) > naming.MaxGroups {
			return in, fail(http.StatusBadRequest, "invalid_reference", "too many groups")
		}
		seen := map[uuid.UUID]bool{}
		for _, id := range *body.GroupIds {
			if !seen[id] {
				seen[id] = true
				in.GroupIDs = append(in.GroupIDs, id)
			}
		}
	}
	return in, nil
}

func (h *handlers) ListMachines(ctx context.Context, request api.ListMachinesRequestObject) (api.ListMachinesResponseObject, error) {
	filter := store.MachineFilter{GroupID: request.Params.Group, SourceID: request.Params.Source}
	if request.Params.Q != nil {
		filter.Query = strings.TrimSpace(*request.Params.Q)
	}
	if request.Params.Tag != nil {
		filter.Tag = strings.ToLower(strings.TrimSpace(*request.Params.Tag))
	}
	if len(filter.Query) > 100 || len(filter.Tag) > 40 {
		return nil, fail(http.StatusBadRequest, "bad_request", "the filter is too long")
	}
	machines, err := h.db.ListMachines(ctx, filter)
	if err != nil {
		return nil, err
	}
	views := make(api.ListMachines200JSONResponse, 0, len(machines))
	for _, m := range machines {
		views = append(views, machineView(m))
	}
	return views, nil
}

func (h *handlers) CreateMachine(ctx context.Context, request api.CreateMachineRequestObject) (api.CreateMachineResponseObject, error) {
	in, err := machineInput(request.Body)
	if err != nil {
		return nil, err
	}
	m, err := h.db.CreateMachine(ctx, in, h.event(ctx, "machine.create", in.Name))
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CreateMachine201JSONResponse(machineView(m)), nil
}

func (h *handlers) GetMachine(ctx context.Context, request api.GetMachineRequestObject) (api.GetMachineResponseObject, error) {
	m, err := h.db.Machine(ctx, request.MachineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.GetMachine200JSONResponse(machineView(m)), nil
}

func (h *handlers) UpdateMachine(ctx context.Context, request api.UpdateMachineRequestObject) (api.UpdateMachineResponseObject, error) {
	in, err := machineInput(request.Body)
	if err != nil {
		return nil, err
	}
	m, err := h.db.UpdateMachine(ctx, request.MachineId, in, h.event(ctx, "machine.update", in.Name))
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.UpdateMachine200JSONResponse(machineView(m)), nil
}

func (h *handlers) ArchiveMachine(ctx context.Context, request api.ArchiveMachineRequestObject) (api.ArchiveMachineResponseObject, error) {
	if err := h.db.ArchiveMachine(ctx, request.MachineId, h.event(ctx, "machine.archive", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.ArchiveMachine204Response{}, nil
}

func (h *handlers) ProbeMachine(ctx context.Context, request api.ProbeMachineRequestObject) (api.ProbeMachineResponseObject, error) {
	access, err := h.db.MachineAccess(ctx, request.MachineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	if access.Jump != nil && access.Jump.Machine.HostKey == nil {
		return nil, fail(http.StatusConflict, "jump_host_unverified", "the host key of the jump host is not trusted yet")
	}
	target, err := accessTarget(h.secrets, access)
	if err != nil {
		return nil, err
	}

	result := h.probe(ctx, target)
	event := h.event(ctx, "machine.probe", access.Machine.Name)
	event.Detail = map[string]string{"machine": access.Machine.ID.String(), "status": string(result.Status)}
	if result.Status != sshprobe.StatusOK {
		event.Outcome = store.OutcomeFailure
	}
	m, err := h.db.RecordProbe(ctx, access.Machine.ID, store.ProbeRecord{
		Status: string(result.Status), PresentedHostKey: strings.TrimSpace(result.PresentedHostKey), SudoProfile: string(result.Sudo),
		OSID: result.Facts.OSID, OSName: result.Facts.OSName, OSVersion: result.Facts.OSVersion, Kernel: result.Facts.Kernel, Arch: result.Facts.Arch,
	}, event)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.ProbeMachine200JSONResponse(machineView(m)), nil
}

func (h *handlers) TrustHostKey(ctx context.Context, request api.TrustHostKeyRequestObject) (api.TrustHostKeyResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	m, err := h.db.Machine(ctx, request.MachineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	// The caller names the fingerprint they verified: if the machine has
	// presented another key since, nothing is trusted.
	presented := fingerprintOf(m.PresentedHostKey)
	if presented == nil || *presented != strings.TrimSpace(request.Body.Fingerprint) {
		return nil, fail(http.StatusConflict, "host_key_changed", "the machine presented another key since it was read")
	}
	event := h.event(ctx, "machine.trust_host_key", m.Name)
	event.Detail = map[string]string{"machine": m.ID.String(), "fingerprint": *presented}
	m, err = h.db.TrustHostKey(ctx, m.ID, *m.PresentedHostKey, event)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fail(http.StatusConflict, "host_key_changed", "the machine presented another key since it was read")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.TrustHostKey200JSONResponse(machineView(m)), nil
}
