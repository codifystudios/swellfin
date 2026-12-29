package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/alexedwards/scs/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

// apiHandler serves the HTTP API.
type apiHandler struct{ http.Handler }

// newAPI registers the operations of every module.
func newAPI(
	authService *auth.Service,
	sessions *scs.SessionManager,
	workspaceService *workspaces.Service,
	projectService *projects.Service,
	targetService *targets.Service,
	environmentService *environments.Service,
	secretService *secrets.Service,
	tokenService *servicetokens.Service,
	realtimeService *realtime.Service,
) apiHandler {
	api, handler := httpapi.New(sessionAuthenticator(authService, sessions))

	workspaces.RegisterRoutes(api, workspaceService)
	events := realtimeService.Publisher()

	projects.RegisterRoutes(api, projectService, events)
	targets.RegisterRoutes(api, targetService, events)
	environments.RegisterRoutes(api, environmentService, events)
	secrets.RegisterRoutes(api, secretService, events)
	servicetokens.RegisterRoutes(api, tokenService)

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
