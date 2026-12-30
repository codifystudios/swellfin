package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// OpenAPI returns the OpenAPI document of the HTTP API. Describing the
// operations needs no database and no running server.
func OpenAPI() ([]byte, error) {
	handler := newAPI(dashboard{}, nil, nil, nil, nil, nil, nil)

	recorder := &documentRecorder{header: http.Header{}}

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "/api/openapi.json", nil)
	if err != nil {
		return nil, err
	}

	handler.ServeHTTP(recorder, request)

	var document bytes.Buffer
	if err := json.Indent(&document, recorder.body.Bytes(), "", "  "); err != nil {
		return nil, fmt.Errorf("read OpenAPI document: %w", err)
	}

	document.WriteByte('\n')

	return document.Bytes(), nil
}

// documentRecorder keeps a response in memory.
type documentRecorder struct {
	header http.Header
	body   bytes.Buffer
}

func (r *documentRecorder) Header() http.Header         { return r.header }
func (r *documentRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }
func (r *documentRecorder) WriteHeader(int)             {}
