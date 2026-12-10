package server

import (
	"context"
	"net/http"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/store"
)

// authorize enforces api.OperationPolicies; an unknown operation is refused.
func (a *authn) authorize(next api.StrictHandlerFunc, operation string) api.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		policy, known := api.OperationPolicies[operation]
		if known && policy.Public {
			return next(ctx, w, r, request)
		}

		principal, authenticated := principalFrom(ctx)
		if !authenticated {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "authentication is required")
			return nil, nil
		}
		deny := func(code, message, reason string) (any, error) {
			a.audit(ctx, store.AuditEvent{
				Actor: principal.Label(), ActorID: &principal.UserID, Action: "access.denied", Target: operation,
				Outcome: store.OutcomeDenied, Detail: map[string]string{"reason": reason}, SourceIP: sourceIPFrom(ctx),
			})
			writeError(w, http.StatusForbidden, code, message)
			return nil, nil
		}

		required, err := auth.ParseRole(policy.Role)
		if !known || err != nil {
			return deny("forbidden", "this operation is not allowed", "the operation has no access rule")
		}
		if !principal.Role.Allows(required) {
			return deny("forbidden", "your role does not allow this operation", "role "+string(principal.Role)+" is below "+policy.Role)
		}
		if policy.SessionOnly && principal.TokenID != nil {
			return deny("session_required", "this operation needs a browser session", "an API token was used")
		}
		if principal.TokenID == nil && !isSafeMethod(r.Method) && !a.sameOrigin(r) {
			return deny("cross_site_request", "the request does not come from the Drydock interface", "cross-site request")
		}
		return next(ctx, w, r, request)
	}
}

func isSafeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}
