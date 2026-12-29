package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/codify-studios/swellfin/internal/platform/principal"
)

const (
	sessionScheme  = "session"
	tokenScheme    = "serviceToken"
	requestTimeout = 10 * time.Second
)

// ErrUnauthenticated reports a missing, unknown or expired login or token.
var ErrUnauthenticated = errors.New("unauthenticated")

// Credential is what a request identifies itself with.
type Credential struct {
	Token string
	// Bearer marks a service token; otherwise Token is a session token.
	Bearer bool
}

// Authenticator returns who holds the credential, or ErrUnauthenticated.
type Authenticator func(ctx context.Context, credential Credential) (principal.Principal, error)

type callerKey struct{}

// Caller returns who sent the request.
func Caller(ctx context.Context) principal.Principal {
	caller, _ := ctx.Value(callerKey{}).(principal.Principal)

	return caller
}

// credential reads the request. With an Authorization header only that counts:
// a wrong token must not fall back to the session of a browser.
func credential(ctx huma.Context) (Credential, bool) {
	if header := ctx.Header("Authorization"); header != "" {
		scheme, token, _ := strings.Cut(header, " ")

		return Credential{Token: token, Bearer: true}, strings.EqualFold(scheme, "Bearer") && token != ""
	}

	cookie, err := huma.ReadCookie(ctx, "swellfin_session")
	if err != nil {
		return Credential{}, true
	}

	return Credential{Token: cookie.Value}, true
}

// handle authenticates before Huma reads the request, so that anonymous
// callers learn nothing about it, and limits and logs the operation.
func handle(api huma.API, authenticate Authenticator) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		startedAt := time.Now()

		timed, cancel := context.WithTimeout(ctx.Context(), requestTimeout)
		defer cancel()

		var caller principal.Principal

		defer func() {
			slog.DebugContext(
				timed,
				"api request completed",
				"operation", ctx.Operation().OperationID,
				"caller_kind", caller.Kind.String(),
				"caller_id", caller.ID.String(),
				"status", ctx.Status(),
				"duration_ms", time.Since(startedAt).Milliseconds(),
			)
		}()

		sent, ok := credential(ctx)
		err := ErrUnauthenticated

		var found principal.Principal
		if ok {
			found, err = authenticate(timed, sent)
		}

		if errors.Is(err, ErrUnauthenticated) {
			_ = huma.WriteErr(api, ctx, http.StatusUnauthorized, "authentication required")

			return
		}

		if err != nil {
			slog.ErrorContext(timed, "api authentication failed", "error", err)
			_ = huma.WriteErr(api, ctx, http.StatusInternalServerError, "authentication failed")

			return
		}

		caller = found
		next(huma.WithContext(ctx, context.WithValue(timed, callerKey{}, caller)))
	}
}
