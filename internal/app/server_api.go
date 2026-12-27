package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/alexedwards/scs/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
)

// apiHandler serves the HTTP API.
type apiHandler struct{ http.Handler }

// newAPI registers the operations of every module.
func newAPI(
	authService *auth.Service,
	sessions *scs.SessionManager,
	workspaceService *workspaces.Service,
) apiHandler {
	api, handler := httpapi.New(sessionAuthenticator(authService, sessions))

	workspaces.RegisterRoutes(api, workspaceService)

	return apiHandler{handler}
}

func sessionAuthenticator(
	authService *auth.Service,
	sessions *scs.SessionManager,
) httpapi.Authenticator {
	return func(ctx context.Context, token string) (uuid.UUID, error) {
		userID, err := authService.SessionUser(ctx, sessions, token)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			return uuid.Nil, httpapi.ErrUnauthenticated
		}

		return userID, err
	}
}
