package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/sshprobe"
	"drydock/internal/store"
)

func authorityView(a store.SSHAuthority) api.SSHAuthority {
	return api.SSHAuthority{PublicKey: a.PublicKey, Fingerprint: a.Fingerprint, CreatedBy: a.CreatedBy, CreatedAt: a.CreatedAt}
}

func (h *handlers) GetSSHAuthority(ctx context.Context, _ api.GetSSHAuthorityRequestObject) (api.GetSSHAuthorityResponseObject, error) {
	a, err := h.db.SSHAuthority(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return api.GetSSHAuthority204Response{}, nil
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.GetSSHAuthority200JSONResponse(authorityView(a)), nil
}

func (h *handlers) CreateSSHAuthority(ctx context.Context, _ api.CreateSSHAuthorityRequestObject) (api.CreateSSHAuthorityResponseObject, error) {
	a := store.SSHAuthority{ID: uuid.New(), CreatedBy: caller(ctx).Label()}
	privateKey, public, err := sshprobe.GenerateKey("drydock-ssh-authority")
	if err != nil {
		return nil, err
	}
	key, err := sshprobe.ParseAuthorizedKey(public)
	if err != nil {
		return nil, err
	}
	a.PublicKey, a.Fingerprint = public, sshprobe.Fingerprint(key)
	created, err := h.db.CreateSSHAuthority(ctx, a, h.secrets.Seal(privateKey, authorityContext(a.ID)), h.event(ctx, "ssh_authority.create", "ssh-authority"))
	if errors.Is(err, store.ErrConflict) {
		return nil, fail(http.StatusConflict, "authority_exists", "Drydock already has an SSH certificate authority")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CreateSSHAuthority201JSONResponse(authorityView(created)), nil
}

func (h *handlers) SetIdentityCertificate(ctx context.Context, request api.SetIdentityCertificateRequestObject) (api.SetIdentityCertificateResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	identity, err := h.db.SetIdentityCertified(ctx, request.IdentityId, request.Body.Certified, h.event(ctx, "identity.certificate", ""))
	if errors.Is(err, store.ErrNoAuthority) {
		return nil, fail(http.StatusConflict, "no_authority", "create the SSH certificate authority first")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.SetIdentityCertificate200JSONResponse(identityView(identity)), nil
}
