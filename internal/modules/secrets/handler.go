package secrets

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

const (
	collectionPath = httpapi.Prefix + "/workspaces/{workspaceId}/secrets"
	itemPath       = collectionPath + "/{secretId}"

	// maxValueBodyBytes covers the largest value in base64, like the RPC limit.
	maxValueBodyBytes = 96 * 1024
)

type handler struct {
	service *Service
	events  realtime.SecretPublisher
}

// ScopeParams selects the secrets of a workspace, a project or an environment.
type ScopeParams struct {
	httpapi.WorkspacePath
	ProjectID     string `query:"projectId" format:"uuid" doc:"Secrets of this project"`
	EnvironmentID string `query:"environmentId" format:"uuid" doc:"Secrets of this environment; needs projectId"`
}

// Resolve rejects a scope parameter that is present but empty. It would
// otherwise read as absent and widen the scope.
func (p *ScopeParams) Resolve(ctx huma.Context) []error {
	address := ctx.URL()
	query := address.Query()

	for _, name := range []string{"projectId", "environmentId"} {
		if query.Has(name) && query.Get(name) == "" {
			return []error{httpapi.Error(http.StatusBadRequest, "invalid_request", "invalid identifier")}
		}
	}

	return nil
}

func (p ScopeParams) scope() (Scope, error) {
	var scope Scope

	values := []string{p.WorkspaceID}
	targets := []*uuid.UUID{&scope.WorkspaceID}

	if p.ProjectID != "" {
		values = append(values, p.ProjectID)
		targets = append(targets, &scope.ProjectID)
	}

	if p.EnvironmentID != "" {
		if p.ProjectID == "" {
			return Scope{}, httpapi.Error(http.StatusBadRequest, "invalid_request", "environmentId needs projectId")
		}

		values = append(values, p.EnvironmentID)
		targets = append(targets, &scope.EnvironmentID)
	}

	return scope, httpapi.ParseIDs(values, targets...)
}

// SecretParams names a secret within its scope.
type SecretParams struct {
	ScopeParams
	SecretID string `path:"secretId" format:"uuid"`
}

func (p SecretParams) resolve() (scope Scope, secretID uuid.UUID, err error) {
	scope, err = p.scope()
	if err != nil {
		return Scope{}, uuid.Nil, err
	}

	err = httpapi.ParseIDs([]string{p.SecretID}, &secretID)

	return scope, secretID, err
}

type createBody struct {
	Name        string `json:"name"`
	ValueBase64 string `json:"valueBase64" doc:"The value in standard base64; it cannot be read back"`
}

type createInput struct {
	ScopeParams
	Body createBody
}

type valueBody struct {
	ValueBase64 string `json:"valueBase64" doc:"The new value in standard base64"`
}

type valueInput struct {
	SecretParams
	Body valueBody
}

type deleteInput struct {
	SecretParams
	ConfirmationName string `query:"confirmationName" required:"true" doc:"The name of the secret to delete"`
}

type listOutput struct{ Body ListResponse }

type secretOutput struct{ Body Summary }

type versionsOutput struct{ Body VersionsResponse }

type deleteOutput struct{ Body DeleteResult }

// RegisterRoutes adds the secret operations to the API. No operation returns a
// value.
func RegisterRoutes(api huma.API, service *Service, events realtime.SecretPublisher) {
	h := handler{service: service, events: events}
	operation := func(id, method, path, summary string) huma.Operation {
		op := httpapi.NewOperation("secrets", id, method, path, summary)
		op.Errors = append(op.Errors, http.StatusServiceUnavailable)
		op.RejectUnknownQueryParameters = true

		return op
	}

	huma.Register(api, operation("list-secrets", http.MethodGet, collectionPath, "List secrets"), h.list)
	huma.Register(api, operation("get-secret", http.MethodGet, itemPath, "Get a secret"), h.get)
	huma.Register(api, operation("list-secret-versions", http.MethodGet, itemPath+"/versions",
		"List the versions of a secret"), h.versions)

	create := operation("create-secret", http.MethodPost, collectionPath, "Create a secret")
	create.DefaultStatus = http.StatusCreated
	create.MaxBodyBytes = maxValueBodyBytes
	huma.Register(api, create, h.create)

	update := operation("update-secret-value", http.MethodPut, itemPath+"/value", "Replace the value of a secret")
	update.MaxBodyBytes = maxValueBodyBytes
	huma.Register(api, update, h.updateValue)

	huma.Register(api, operation("disable-secret", http.MethodPost, itemPath+"/disable", "Disable a secret"),
		h.setDisabled(service.Disable))
	huma.Register(api, operation("enable-secret", http.MethodPost, itemPath+"/enable", "Enable a secret"),
		h.setDisabled(service.Enable))
	huma.Register(api, operation("delete-secret", http.MethodDelete, itemPath, "Delete a disabled secret"), h.delete)
}

func (h handler) list(ctx context.Context, input *ScopeParams) (*listOutput, error) {
	scope, err := input.scope()
	if err != nil {
		return nil, err
	}

	items, err := h.service.List(ctx, httpapi.Caller(ctx), scope)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &listOutput{Body: ListResponse{Secrets: items}}, nil
}

func (h handler) get(ctx context.Context, input *SecretParams) (*secretOutput, error) {
	scope, secretID, err := input.resolve()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Get(ctx, httpapi.Caller(ctx), scope, secretID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &secretOutput{Body: result}, nil
}

func (h handler) versions(ctx context.Context, input *SecretParams) (*versionsOutput, error) {
	scope, secretID, err := input.resolve()
	if err != nil {
		return nil, err
	}

	items, err := h.service.ListVersions(ctx, httpapi.Caller(ctx), scope, secretID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &versionsOutput{Body: VersionsResponse{Versions: items}}, nil
}

func (h handler) create(ctx context.Context, input *createInput) (*secretOutput, error) {
	scope, err := input.scope()
	if err != nil {
		return nil, err
	}

	value, err := DecodeValue(input.Body.ValueBase64)
	input.Body.ValueBase64 = ""

	if err != nil {
		return nil, apiError(ctx, err)
	}
	defer clear(value)

	result, err := h.service.Create(ctx, httpapi.Caller(ctx), scope, CreateInput{
		Name:  input.Body.Name,
		Value: value,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	realtime.AnnounceSecretChange(ctx, h.events, scope.WorkspaceID)

	return &secretOutput{Body: result}, nil
}

func (h handler) updateValue(ctx context.Context, input *valueInput) (*secretOutput, error) {
	scope, secretID, err := input.resolve()
	if err != nil {
		return nil, err
	}

	value, err := DecodeValue(input.Body.ValueBase64)
	input.Body.ValueBase64 = ""

	if err != nil {
		return nil, apiError(ctx, err)
	}
	defer clear(value)

	result, err := h.service.UpdateValue(ctx, httpapi.Caller(ctx), scope, secretID, UpdateValueInput{Value: value})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return h.changed(ctx, scope, result), nil
}

// changed answers with the secret and announces it if anything changed.
func (h handler) changed(ctx context.Context, scope Scope, result MutationResult) *secretOutput {
	if result.Changed {
		realtime.AnnounceSecretChange(ctx, h.events, scope.WorkspaceID)
	}

	return &secretOutput{Body: result.Secret}
}

type disableChange func(context.Context, principal.Principal, Scope, uuid.UUID) (MutationResult, error)

func (h handler) setDisabled(change disableChange) func(context.Context, *SecretParams) (*secretOutput, error) {
	return func(ctx context.Context, input *SecretParams) (*secretOutput, error) {
		scope, secretID, err := input.resolve()
		if err != nil {
			return nil, err
		}

		result, err := change(ctx, httpapi.Caller(ctx), scope, secretID)
		if err != nil {
			return nil, apiError(ctx, err)
		}

		return h.changed(ctx, scope, result), nil
	}
}

func (h handler) delete(ctx context.Context, input *deleteInput) (*deleteOutput, error) {
	scope, secretID, err := input.resolve()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Delete(ctx, httpapi.Caller(ctx), scope, secretID, DeleteInput{
		ConfirmationName: input.ConfirmationName,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	realtime.AnnounceSecretChange(ctx, h.events, scope.WorkspaceID)

	return &deleteOutput{Body: result}, nil
}

// apiError maps the errors of the module to stable codes, as the RPC does.
// Error details are not logged: they could carry provider responses.
func apiError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, workspaces.ErrAccessDenied):
		return httpapi.Error(http.StatusForbidden, "permission_denied", "permission denied")
	case errors.Is(err, ErrInvalidInput):
		return httpapi.Error(http.StatusBadRequest, "invalid_request", "invalid secret input")
	case errors.Is(err, ErrNotFound):
		return httpapi.Error(http.StatusNotFound, "secret_not_found", "secret not found")
	case errors.Is(err, ErrConflict):
		return httpapi.Error(http.StatusConflict, "secret_conflict", "secret conflict")
	case errors.Is(err, ErrEncryptionUnavailable):
		slog.WarnContext(ctx, "secret encryption unavailable")

		return httpapi.Error(http.StatusServiceUnavailable, "encryption_unavailable", "secret encryption unavailable")
	default:
		slog.ErrorContext(ctx, "secret operation failed")

		return httpapi.Error(http.StatusInternalServerError, "internal_error", "secret operation failed")
	}
}
