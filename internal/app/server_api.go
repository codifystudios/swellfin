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
)

// apiHandler serves the HTTP API.
type apiHandler struct{ http.Handler }

// newAPI registers the operations of every module.
func newAPI(
	frontend dashboard,
	workspaceService *workspaces.Service,
	projectService *projects.Service,
	targetService *targets.Service,
	environmentService *environments.Service,
	secretService *secrets.Service,
	tokenService *servicetokens.Service,
) apiHandler {
	api, handler := httpapi.New(authenticator(frontend, tokenService))

	workspaces.RegisterRoutes(api, workspaceService)
	projects.RegisterRoutes(api, projectService, frontend.events)
	targets.RegisterRoutes(api, targetService, frontend.events)
	environments.RegisterRoutes(api, environmentService, frontend.events)
	secrets.RegisterRoutes(api, secretService, frontend.events)
	servicetokens.RegisterRoutes(api, tokenService)

	return apiHandler{handler}
}

// authenticator accepts the token of a service and, with the dashboard, the
// session of a user.
func authenticator(frontend dashboard, tokenService *servicetokens.Service) httpapi.Authenticator {
	return func(ctx context.Context, credential httpapi.Credential) (principal.Principal, error) {
		if credential.Bearer {
			caller, err := tokenService.Authenticate(ctx, credential.Token)
			if errors.Is(err, servicetokens.ErrNotFound) {
				return principal.Principal{}, httpapi.ErrUnauthenticated
			}

			return caller, err
		}

		if frontend.session == nil {
			return principal.Principal{}, httpapi.ErrUnauthenticated
		}

		return frontend.session(ctx, credential.Token)
	}
}

func sessionAuthenticator(
	authService *auth.Service,
	sessions *scs.SessionManager,
) func(context.Context, string) (principal.Principal, error) {
	return func(ctx context.Context, token string) (principal.Principal, error) {
		userID, err := authService.SessionUser(ctx, sessions, token)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			return principal.Principal{}, httpapi.ErrUnauthenticated
		}

		return principal.User(userID), err
	}
}
