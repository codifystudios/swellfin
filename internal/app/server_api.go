package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/alexedwards/scs/v2"

	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/principal"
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
	api, handler := httpapi.New(authenticator(authService, sessions, tokenService))

	workspaces.RegisterRoutes(api, workspaceService)
	events := realtimeService.Publisher()

	projects.RegisterRoutes(api, projectService, events)
	targets.RegisterRoutes(api, targetService, events)
	environments.RegisterRoutes(api, environmentService, events)
	secrets.RegisterRoutes(api, secretService, events)
	servicetokens.RegisterRoutes(api, tokenService)

	return apiHandler{handler}
}

// authenticator accepts the session of a user or the token of a service.
func authenticator(
	authService *auth.Service,
	sessions *scs.SessionManager,
	tokenService *servicetokens.Service,
) httpapi.Authenticator {
	return func(ctx context.Context, credential httpapi.Credential) (principal.Principal, error) {
		if credential.Bearer {
			caller, err := tokenService.Authenticate(ctx, credential.Token)
			if errors.Is(err, servicetokens.ErrNotFound) {
				return principal.Principal{}, httpapi.ErrUnauthenticated
			}

			return caller, err
		}

		userID, err := authService.SessionUser(ctx, sessions, credential.Token)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			return principal.Principal{}, httpapi.ErrUnauthenticated
		}

		return principal.User(userID), err
	}
}
