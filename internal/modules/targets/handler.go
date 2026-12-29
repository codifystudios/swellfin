package targets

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
	workspacePath  = httpapi.Prefix + "/workspaces/{workspaceId}"
	collectionPath = workspacePath + "/targets"
	itemPath       = collectionPath + "/{targetId}"
)

type handler struct {
	service *Service
	events  realtime.WorkspacePublisher
}

// TargetPath names a deployment target of a workspace.
type TargetPath struct {
	httpapi.WorkspacePath
	TargetID string `path:"targetId" format:"uuid"`
}

func (p TargetPath) ids() (workspaceID, targetID uuid.UUID, err error) {
	err = httpapi.ParseIDs([]string{p.WorkspaceID, p.TargetID}, &workspaceID, &targetID)

	return workspaceID, targetID, err
}

type listInput struct {
	httpapi.WorkspacePath
	Archived bool `query:"archived" doc:"List the archived targets instead"`
}

type createBody struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description" required:"false"`
	Provider    string `json:"provider" doc:"An ID from the provider list"`
}

type createInput struct {
	httpapi.WorkspacePath
	Body createBody
}

type updateBody struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type updateInput struct {
	TargetPath
	Body updateBody
}

type providersOutput struct{ Body ProvidersResponse }

type listOutput struct{ Body ListResponse }

type targetOutput struct{ Body Summary }

// RegisterRoutes adds the deployment target operations to the API.
func RegisterRoutes(api huma.API, service *Service, events realtime.WorkspacePublisher) {
	h := handler{service: service, events: events}
	operation := func(id, method, path, summary string) huma.Operation {
		return httpapi.NewOperation("targets", id, method, path, summary)
	}

	huma.Register(api, operation("list-target-providers", http.MethodGet,
		workspacePath+"/target-providers", "List the providers a target can use"), h.providers)
	huma.Register(api, operation("list-targets", http.MethodGet, collectionPath, "List targets"), h.list)
	huma.Register(api, operation("get-target", http.MethodGet, itemPath, "Get a target"), h.get)

	create := operation("create-target", http.MethodPost, collectionPath, "Create a target")
	create.DefaultStatus = http.StatusCreated
	huma.Register(api, create, h.create)

	huma.Register(api, operation("update-target", http.MethodPut, itemPath, "Update a target"), h.update)
	huma.Register(api, operation("archive-target", http.MethodPost, itemPath+"/archive", "Archive a target"),
		h.setArchived(service.Archive, realtime.EventTargetArchived))
	huma.Register(api, operation("restore-target", http.MethodPost, itemPath+"/restore", "Restore a target"),
		h.setArchived(service.Restore, realtime.EventTargetRestored))
}

func (h handler) providers(ctx context.Context, input *httpapi.WorkspacePath) (*providersOutput, error) {
	var workspaceID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.WorkspaceID}, &workspaceID); err != nil {
		return nil, err
	}

	items, err := h.service.ListProviders(ctx, httpapi.Caller(ctx), workspaceID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &providersOutput{Body: ProvidersResponse{Providers: items}}, nil
}

func (h handler) list(ctx context.Context, input *listInput) (*listOutput, error) {
	var workspaceID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.WorkspaceID}, &workspaceID); err != nil {
		return nil, err
	}

	list := h.service.List
	if input.Archived {
		list = h.service.ListArchived
	}

	items, err := list(ctx, httpapi.Caller(ctx), workspaceID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &listOutput{Body: ListResponse{Targets: items}}, nil
}

func (h handler) get(ctx context.Context, input *TargetPath) (*targetOutput, error) {
	workspaceID, targetID, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Get(ctx, httpapi.Caller(ctx), workspaceID, targetID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &targetOutput{Body: result}, nil
}

func (h handler) create(ctx context.Context, input *createInput) (*targetOutput, error) {
	var workspaceID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.WorkspaceID}, &workspaceID); err != nil {
		return nil, err
	}

	result, err := h.service.Create(ctx, httpapi.Caller(ctx), workspaceID, CreateInput{
		Name:        input.Body.Name,
		Slug:        input.Body.Slug,
		Description: input.Body.Description,
		Provider:    Provider(input.Body.Provider),
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	realtime.Announce(ctx, h.events, workspaceID, realtime.EventTargetCreated)

	return &targetOutput{Body: result}, nil
}

func (h handler) update(ctx context.Context, input *updateInput) (*targetOutput, error) {
	workspaceID, targetID, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Update(ctx, httpapi.Caller(ctx), workspaceID, targetID, UpdateInput{
		Name:        input.Body.Name,
		Slug:        input.Body.Slug,
		Description: input.Body.Description,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	if result.Changed {
		realtime.Announce(ctx, h.events, workspaceID, realtime.EventTargetUpdated)
	}

	return &targetOutput{Body: result.Target}, nil
}

type lifecycleChange func(context.Context, principal.Principal, uuid.UUID, uuid.UUID) (LifecycleResult, error)

func (h handler) setArchived(
	change lifecycleChange,
	event realtime.WorkspaceEventType,
) func(context.Context, *TargetPath) (*targetOutput, error) {
	return func(ctx context.Context, input *TargetPath) (*targetOutput, error) {
		workspaceID, targetID, err := input.ids()
		if err != nil {
			return nil, err
		}

		result, err := change(ctx, httpapi.Caller(ctx), workspaceID, targetID)
		if err != nil {
			return nil, apiError(ctx, err)
		}

		if result.Changed {
			realtime.Announce(ctx, h.events, workspaceID, event)
		}

		return &targetOutput{Body: result.Target}, nil
	}
}

// apiError maps the errors of the module to stable codes, as the RPC does.
func apiError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, workspaces.ErrAccessDenied):
		return httpapi.Error(http.StatusForbidden, "permission_denied", "permission denied")
	case errors.Is(err, ErrInvalidInput):
		return httpapi.Error(http.StatusBadRequest, "invalid_request", "invalid target input")
	case errors.Is(err, ErrNotFound):
		return httpapi.Error(http.StatusNotFound, "target_not_found", "target not found")
	case errors.Is(err, ErrConflict):
		return httpapi.Error(http.StatusConflict, "target_conflict", "target conflict")
	default:
		slog.ErrorContext(ctx, "target operation failed", "error", err)

		return httpapi.Error(http.StatusInternalServerError, "internal_error", "target operation failed")
	}
}
