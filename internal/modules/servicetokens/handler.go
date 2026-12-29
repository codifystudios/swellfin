package servicetokens

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
)

const (
	collectionPath = httpapi.Prefix + "/workspaces/{workspaceId}/service-tokens"
	itemPath       = collectionPath + "/{tokenId}"
)

type handler struct {
	service *Service
}

type createBody struct {
	Name          string `json:"name" doc:"What the token is for"`
	Role          string `json:"role" enum:"admin,member,viewer"`
	ExpiresInDays *int   `json:"expiresInDays,omitempty" minimum:"1" maximum:"365" doc:"90 if left out"`
}

type createInput struct {
	httpapi.WorkspacePath
	Body createBody
}

type tokenInput struct {
	httpapi.WorkspacePath
	TokenID string `path:"tokenId" format:"uuid"`
}

// ListResponse holds the tokens of a workspace.
type ListResponse struct {
	ServiceTokens []Summary `json:"serviceTokens"`
}

// CreateResponse is the only response that contains a token.
type CreateResponse struct {
	ServiceToken Summary `json:"serviceToken"`
	Token        string  `json:"token" doc:"Shown only once"`
}

type listOutput struct{ Body ListResponse }

type createOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         CreateResponse
}

type tokenOutput struct{ Body Summary }

// RegisterRoutes adds the service token operations to the API.
func RegisterRoutes(api huma.API, service *Service) {
	h := handler{service: service}
	operation := func(id, method, path, summary string) huma.Operation {
		return httpapi.SessionOnly(httpapi.NewOperation("service-tokens", id, method, path, summary))
	}

	huma.Register(api, operation("list-service-tokens", http.MethodGet, collectionPath,
		"List service tokens"), h.list)

	create := operation("create-service-token", http.MethodPost, collectionPath, "Create a service token")
	create.DefaultStatus = http.StatusCreated
	huma.Register(api, create, h.create)

	huma.Register(api, operation("revoke-service-token", http.MethodDelete, itemPath,
		"Revoke a service token"), h.revoke)
}

func (h handler) list(ctx context.Context, input *httpapi.WorkspacePath) (*listOutput, error) {
	var workspaceID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.WorkspaceID}, &workspaceID); err != nil {
		return nil, err
	}

	items, err := h.service.List(ctx, httpapi.Caller(ctx), workspaceID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &listOutput{Body: ListResponse{ServiceTokens: items}}, nil
}

func (h handler) create(ctx context.Context, input *createInput) (*createOutput, error) {
	var workspaceID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.WorkspaceID}, &workspaceID); err != nil {
		return nil, err
	}

	created, err := h.service.Create(ctx, httpapi.Caller(ctx), workspaceID, CreateInput{
		Name:          input.Body.Name,
		Role:          input.Body.Role,
		ExpiresInDays: input.Body.ExpiresInDays,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &createOutput{
		CacheControl: "no-store",
		Body:         CreateResponse{ServiceToken: created.Summary, Token: created.Token.Reveal()},
	}, nil
}

func (h handler) revoke(ctx context.Context, input *tokenInput) (*tokenOutput, error) {
	var workspaceID, tokenID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.WorkspaceID, input.TokenID}, &workspaceID, &tokenID); err != nil {
		return nil, err
	}

	result, err := h.service.Revoke(ctx, httpapi.Caller(ctx), workspaceID, tokenID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &tokenOutput{Body: result}, nil
}

func apiError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, workspaces.ErrAccessDenied):
		return httpapi.Error(http.StatusForbidden, "permission_denied", "permission denied")
	case errors.Is(err, ErrInvalidInput):
		return httpapi.Error(http.StatusBadRequest, "invalid_request", "invalid service token input")
	case errors.Is(err, ErrNotFound):
		return httpapi.Error(http.StatusNotFound, "service_token_not_found", "service token not found")
	default:
		slog.ErrorContext(ctx, "service token operation failed", "error", err)

		return httpapi.Error(http.StatusInternalServerError, "internal_error", "service token operation failed")
	}
}
