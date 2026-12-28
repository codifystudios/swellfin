package projects

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

const (
	collectionPath = httpapi.Prefix + "/workspaces/{workspaceId}/projects"
	itemPath       = collectionPath + "/{projectId}"
)

type handler struct {
	service *Service
	events  realtime.WorkspacePublisher
}

// ProjectPath names a project of a workspace.
type ProjectPath struct {
	httpapi.WorkspacePath
	ProjectID string `path:"projectId" format:"uuid"`
}

func (p ProjectPath) ids() (workspaceID, projectID uuid.UUID, err error) {
	err = httpapi.ParseIDs([]string{p.WorkspaceID, p.ProjectID}, &workspaceID, &projectID)

	return workspaceID, projectID, err
}

type listInput struct {
	httpapi.WorkspacePath
	Archived bool `query:"archived" doc:"List the archived projects instead"`
}

type createInput struct {
	httpapi.WorkspacePath
	Body struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description" required:"false"`
	}
}

type updateInput struct {
	ProjectPath
	Body struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
	}
}

type deleteInput struct {
	ProjectPath
	ConfirmationSlug string `query:"confirmationSlug" required:"true" doc:"The slug of the project to delete"`
}

type listOutput struct{ Body ListResponse }

type projectOutput struct{ Body Summary }

type deleteOutput struct{ Body DeleteResult }

// RegisterRoutes adds the project operations to the API.
func RegisterRoutes(api huma.API, service *Service, events realtime.WorkspacePublisher) {
	h := handler{service: service, events: events}

	huma.Register(api, operation("list-projects", http.MethodGet, collectionPath, "List projects"), h.list)
	huma.Register(api, operation("get-project", http.MethodGet, itemPath, "Get a project"), h.get)

	create := operation("create-project", http.MethodPost, collectionPath, "Create a project")
	create.DefaultStatus = http.StatusCreated
	huma.Register(api, create, h.create)

	huma.Register(api, operation("update-project", http.MethodPut, itemPath, "Update a project"), h.update)
	huma.Register(api, operation("archive-project", http.MethodPost, itemPath+"/archive", "Archive a project"),
		h.setArchived(service.Archive, realtime.EventProjectArchived))
	huma.Register(api, operation("restore-project", http.MethodPost, itemPath+"/restore", "Restore a project"),
		h.setArchived(service.Restore, realtime.EventProjectRestored))
	huma.Register(api, operation("delete-project", http.MethodDelete, itemPath, "Delete an archived project"), h.delete)
}

func operation(id, method, path, summary string) huma.Operation {
	return huma.Operation{
		OperationID:  id,
		Method:       method,
		Path:         path,
		Summary:      summary,
		Tags:         []string{"projects"},
		MaxBodyBytes: httpapi.MaxBodyBytes,
		Errors: []int{
			http.StatusBadRequest,
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
			http.StatusConflict,
			http.StatusInternalServerError,
		},
	}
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

	items, err := list(ctx, httpapi.UserID(ctx), workspaceID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &listOutput{Body: ListResponse{Projects: items}}, nil
}

func (h handler) get(ctx context.Context, input *ProjectPath) (*projectOutput, error) {
	workspaceID, projectID, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Get(ctx, httpapi.UserID(ctx), workspaceID, projectID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &projectOutput{Body: result}, nil
}

func (h handler) create(ctx context.Context, input *createInput) (*projectOutput, error) {
	var workspaceID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.WorkspaceID}, &workspaceID); err != nil {
		return nil, err
	}

	result, err := h.service.Create(ctx, httpapi.UserID(ctx), workspaceID, CreateInput{
		Name:        input.Body.Name,
		Slug:        input.Body.Slug,
		Description: input.Body.Description,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	realtime.Announce(ctx, h.events, workspaceID, realtime.EventProjectCreated)

	return &projectOutput{Body: result}, nil
}

func (h handler) update(ctx context.Context, input *updateInput) (*projectOutput, error) {
	workspaceID, projectID, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Update(ctx, httpapi.UserID(ctx), workspaceID, projectID, UpdateInput{
		Name:        input.Body.Name,
		Slug:        input.Body.Slug,
		Description: input.Body.Description,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	if result.Changed {
		realtime.Announce(ctx, h.events, workspaceID, realtime.EventProjectUpdated)
	}

	return &projectOutput{Body: result.Project}, nil
}

type lifecycleChange func(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (LifecycleResult, error)

func (h handler) setArchived(
	change lifecycleChange,
	event realtime.WorkspaceEventType,
) func(context.Context, *ProjectPath) (*projectOutput, error) {
	return func(ctx context.Context, input *ProjectPath) (*projectOutput, error) {
		workspaceID, projectID, err := input.ids()
		if err != nil {
			return nil, err
		}

		result, err := change(ctx, httpapi.UserID(ctx), workspaceID, projectID)
		if err != nil {
			return nil, apiError(ctx, err)
		}

		if result.Changed {
			realtime.Announce(ctx, h.events, workspaceID, event)
		}

		return &projectOutput{Body: result.Project}, nil
	}
}

func (h handler) delete(ctx context.Context, input *deleteInput) (*deleteOutput, error) {
	workspaceID, projectID, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Delete(ctx, httpapi.UserID(ctx), workspaceID, projectID, DeleteInput{
		ConfirmationSlug: input.ConfirmationSlug,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	realtime.Announce(ctx, h.events, workspaceID, realtime.EventProjectDeleted)

	return &deleteOutput{Body: result}, nil
}

// apiError maps the errors of the module to stable codes, as the RPC does.
func apiError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, workspaces.ErrAccessDenied):
		return httpapi.Error(http.StatusForbidden, "permission_denied", "permission denied")
	case errors.Is(err, ErrInvalidInput):
		return httpapi.Error(http.StatusBadRequest, "invalid_request", "invalid project input")
	case errors.Is(err, ErrNotFound):
		return httpapi.Error(http.StatusNotFound, "project_not_found", "project not found")
	case errors.Is(err, ErrConflict):
		return httpapi.Error(http.StatusConflict, "project_conflict", "project conflict")
	default:
		slog.ErrorContext(ctx, "project operation failed", "error", err)

		return httpapi.Error(http.StatusInternalServerError, "internal_error", "project operation failed")
	}
}
