package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/principal"
)

const (
	sessionScheme  = "session"
	requestTimeout = 10 * time.Second
)

// ErrUnauthenticated reports a missing, unknown or expired login.
var ErrUnauthenticated = errors.New("unauthenticated")

// Authenticator returns the user of a session token, or ErrUnauthenticated.
type Authenticator func(ctx context.Context, sessionToken string) (uuid.UUID, error)

type callerKey struct{}

// Caller returns who sent the request.
func Caller(ctx context.Context) principal.Principal {
	caller, _ := ctx.Value(callerKey{}).(principal.Principal)

	return caller
}

// handle authenticates before Huma reads the request, so that anonymous
// callers learn nothing about it, and limits and logs the operation.
func handle(api huma.API, authenticate Authenticator) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		startedAt := time.Now()

		timed, cancel := context.WithTimeout(ctx.Context(), requestTimeout)
		defer cancel()

		userID := uuid.Nil

		defer func() {
			slog.DebugContext(
				timed,
				"api request completed",
				"operation", ctx.Operation().OperationID,
				"user_id", userID.String(),
				"status", ctx.Status(),
				"duration_ms", time.Since(startedAt).Milliseconds(),
			)
		}()

		token := ""
		if cookie, err := huma.ReadCookie(ctx, "swellfin_session"); err == nil {
			token = cookie.Value
		}

		id, err := authenticate(timed, token)
		if errors.Is(err, ErrUnauthenticated) {
			_ = huma.WriteErr(api, ctx, http.StatusUnauthorized, "authentication required")

			return
		}

		if err != nil {
			slog.ErrorContext(timed, "api authentication failed", "error", err)
			_ = huma.WriteErr(api, ctx, http.StatusInternalServerError, "authentication failed")

			return
		}

		userID = id
		next(huma.WithContext(ctx, context.WithValue(timed, callerKey{}, principal.User(id))))
	}
}
