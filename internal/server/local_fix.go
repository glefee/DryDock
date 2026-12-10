package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"drydock/internal/api"
	"drydock/internal/scap"
	"drydock/internal/store"
)

const maxLocalFixBytes = 64 << 10

// validTasks reports whether code can stand under "tasks:" of a play: text
// without tabs or control characters that opens a list at its first column.
// Ansible itself judges the rest when the fix is simulated.
func validTasks(code string) bool {
	if code == "" || len(code) > maxLocalFixBytes || !utf8.ValidString(code) || !strings.HasPrefix(code, "- ") {
		return false
	}
	for _, r := range code {
		if (r < 0x20 && r != '\n') || r == 0x7f {
			return false
		}
	}
	return true
}

func localFixView(f store.LocalFix) api.LocalFix {
	return api.LocalFix{
		Id: f.ID, BaselineId: f.BaselineID, BaselineName: f.BaselineName, RuleId: f.RuleID, RuleTitle: f.RuleTitle, Version: f.Version,
		Code: f.Code, Sha256: hex.EncodeToString(f.SHA256), Note: f.Note, CreatedBy: f.CreatedLabel, CreatedAt: f.CreatedAt,
		ApprovedBy: f.ApprovedLabel, ApprovedAt: f.ApprovedAt, RetiredBy: f.RetiredLabel, RetiredAt: f.RetiredAt, State: api.LocalFixState(f.State),
	}
}

func (h *handlers) ListLocalFixes(ctx context.Context, request api.ListLocalFixesRequestObject) (api.ListLocalFixesResponseObject, error) {
	rule := ""
	if request.Params.Rule != nil {
		rule = *request.Params.Rule
	}
	fixes, err := h.db.ListLocalFixes(ctx, request.Params.Baseline, rule)
	if err != nil {
		return nil, err
	}
	views := make(api.ListLocalFixes200JSONResponse, 0, len(fixes))
	for _, f := range fixes {
		views = append(views, localFixView(f))
	}
	return views, nil
}

func (h *handlers) CreateLocalFix(ctx context.Context, request api.CreateLocalFixRequestObject) (api.CreateLocalFixResponseObject, error) {
	body := request.Body
	if body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	// Line ends are normalised before the fingerprint: what is reviewed is what runs.
	code := strings.Trim(strings.ReplaceAll(body.Code, "\r\n", "\n"), "\n")
	note := strings.TrimSpace(body.Note)
	switch {
	case !scap.ValidID(body.RuleId):
		return nil, fail(http.StatusBadRequest, "invalid_reference", "the rule does not exist in this baseline")
	case !validTasks(code):
		return nil, fail(http.StatusBadRequest, "invalid_fix", "the code is a list of Ansible tasks: it starts with \"- \", holds no tab and is 64 KiB at most")
	case utf8.RuneCountInString(note) < minJustification || len(note) > maxJustification:
		return nil, fail(http.StatusBadRequest, "justification_required", "a note of at least 10 characters is required")
	}
	p := caller(ctx)
	sum := sha256.Sum256([]byte(code))
	in := store.LocalFixInput{BaselineID: body.BaselineId, RuleID: body.RuleId, Code: code, SHA256: sum[:], Note: note, CreatedBy: p.UserID, CreatedLabel: p.Label()}
	fix, err := h.db.CreateLocalFix(ctx, in, h.event(ctx, "localfix.create", ""))
	switch {
	case errors.Is(err, store.ErrHasFix):
		return nil, fail(http.StatusConflict, "rule_has_fix", "the baseline already has an Ansible fix for this rule")
	case errors.Is(err, store.ErrConflict):
		return nil, fail(http.StatusConflict, "fix_pending", "a version of this fix already waits for its review")
	case errors.Is(err, store.ErrInvalidReference):
		return nil, fail(http.StatusBadRequest, "invalid_reference", "the rule does not exist in this baseline")
	case err != nil:
		return nil, storeFailure(err)
	}
	return api.CreateLocalFix201JSONResponse(localFixView(fix)), nil
}

func (h *handlers) ApproveLocalFix(ctx context.Context, request api.ApproveLocalFixRequestObject) (api.ApproveLocalFixResponseObject, error) {
	p := caller(ctx)
	fix, err := h.db.ApproveLocalFix(ctx, request.FixId, p.UserID, p.Label(), h.event(ctx, "localfix.approve", ""))
	switch {
	case errors.Is(err, store.ErrSamePerson):
		return nil, fail(http.StatusForbidden, "same_person", "a local fix is approved by someone else than its author")
	case errors.Is(err, store.ErrNotFound):
		return nil, fail(http.StatusConflict, "fix_not_pending", "this version no longer waits for a review")
	case err != nil:
		return nil, storeFailure(err)
	}
	return api.ApproveLocalFix200JSONResponse(localFixView(fix)), nil
}

func (h *handlers) RetireLocalFix(ctx context.Context, request api.RetireLocalFixRequestObject) (api.RetireLocalFixResponseObject, error) {
	fix, err := h.db.RetireLocalFix(ctx, request.FixId, caller(ctx).Label(), h.event(ctx, "localfix.retire", ""))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, fail(http.StatusConflict, "fix_ended", "this version is already rejected or retired")
	case err != nil:
		return nil, storeFailure(err)
	}
	return api.RetireLocalFix200JSONResponse(localFixView(fix)), nil
}
