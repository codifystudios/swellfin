package environments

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
	collectionPath = httpapi.Prefix + "/workspaces/{workspaceId}/projects/{projectId}/environments"
	itemPath       = collectionPath + "/{environmentId}"
)

type handler struct {
	service *Service
	events  realtime.WorkspacePublisher
}

// CollectionPath names the environments of a project.
type CollectionPath struct {
	httpapi.WorkspacePath
	ProjectID string `path:"projectId" format:"uuid"`
}

func (p CollectionPath) ids() (workspaceID, projectID uuid.UUID, err error) {
	err = httpapi.ParseIDs([]string{p.WorkspaceID, p.ProjectID}, &workspaceID, &projectID)

	return workspaceID, projectID, err
}

// EnvironmentPath names an environment of a project.
type EnvironmentPath struct {
	CollectionPath
	EnvironmentID string `path:"environmentId" format:"uuid"`
}

type environmentIDs struct{ workspace, project, environment uuid.UUID }

func (p EnvironmentPath) ids() (ids environmentIDs, err error) {
	err = httpapi.ParseIDs(
		[]string{p.WorkspaceID, p.ProjectID, p.EnvironmentID},
		&ids.workspace, &ids.project, &ids.environment,
	)

	return ids, err
}

type listInput struct {
	CollectionPath
	Archived bool `query:"archived" doc:"List the archived environments instead"`
}

type createBody struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description" required:"false"`
}

type createInput struct {
	CollectionPath
	Body createBody
}

type updateBody struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type updateInput struct {
	EnvironmentPath
	Body updateBody
}

type deleteInput struct {
	EnvironmentPath
	ConfirmationSlug string `query:"confirmationSlug" required:"true" doc:"The slug of the environment to delete"`
}

type bindBody struct {
	TargetID string `json:"targetId" format:"uuid"`
}

type bindInput struct {
	EnvironmentPath
	Body bindBody
}

type listOutput struct{ Body ListResponse }

type environmentOutput struct{ Body Summary }

type deleteOutput struct{ Body DeleteResult }

// RegisterRoutes adds the environment operations to the API.
func RegisterRoutes(api huma.API, service *Service, events realtime.WorkspacePublisher) {
	h := handler{service: service, events: events}
	operation := func(id, method, path, summary string) huma.Operation {
		return httpapi.NewOperation("environments", id, method, path, summary)
	}

	huma.Register(api, operation("list-environments", http.MethodGet, collectionPath, "List environments"), h.list)
	huma.Register(api, operation("get-environment", http.MethodGet, itemPath, "Get an environment"), h.get)

	create := operation("create-environment", http.MethodPost, collectionPath, "Create an environment")
	create.DefaultStatus = http.StatusCreated
	huma.Register(api, create, h.create)

	huma.Register(api, operation("update-environment", http.MethodPut, itemPath, "Update an environment"), h.update)
	huma.Register(api, operation("archive-environment", http.MethodPost, itemPath+"/archive",
		"Archive an environment"), h.setArchived(service.Archive, realtime.EventEnvironmentArchived))
	huma.Register(api, operation("restore-environment", http.MethodPost, itemPath+"/restore",
		"Restore an environment"), h.setArchived(service.Restore, realtime.EventEnvironmentRestored))
	huma.Register(api, operation("delete-environment", http.MethodDelete, itemPath,
		"Delete an archived environment"), h.delete)
	huma.Register(api, operation("bind-environment-target", http.MethodPut, itemPath+"/target",
		"Deploy an environment to a target"), h.bindTarget)
	huma.Register(api, operation("unbind-environment-target", http.MethodDelete, itemPath+"/target",
		"Remove the target of an environment"), h.unbindTarget)
}

func (h handler) list(ctx context.Context, input *listInput) (*listOutput, error) {
	workspaceID, projectID, err := input.ids()
	if err != nil {
		return nil, err
	}

	list := h.service.List
	if input.Archived {
		list = h.service.ListArchived
	}

	items, err := list(ctx, httpapi.Caller(ctx), workspaceID, projectID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &listOutput{Body: ListResponse{Environments: items}}, nil
}

func (h handler) get(ctx context.Context, input *EnvironmentPath) (*environmentOutput, error) {
	ids, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Get(ctx, httpapi.Caller(ctx), ids.workspace, ids.project, ids.environment)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return &environmentOutput{Body: result}, nil
}

func (h handler) create(ctx context.Context, input *createInput) (*environmentOutput, error) {
	workspaceID, projectID, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Create(ctx, httpapi.Caller(ctx), workspaceID, projectID, CreateInput{
		Name:        input.Body.Name,
		Slug:        input.Body.Slug,
		Description: input.Body.Description,
	})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	realtime.Announce(ctx, h.events, workspaceID, realtime.EventEnvironmentCreated)

	return &environmentOutput{Body: result}, nil
}

// changed answers with the environment and announces it if anything changed.
func (h handler) changed(
	ctx context.Context,
	workspaceID uuid.UUID,
	environment Summary,
	changed bool,
	event realtime.WorkspaceEventType,
) (*environmentOutput, error) {
	if changed {
		realtime.Announce(ctx, h.events, workspaceID, event)
	}

	return &environmentOutput{Body: environment}, nil
}

func (h handler) update(ctx context.Context, input *updateInput) (*environmentOutput, error) {
	ids, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Update(ctx, httpapi.Caller(ctx), ids.workspace, ids.project, ids.environment,
		UpdateInput{
			Name:        input.Body.Name,
			Slug:        input.Body.Slug,
			Description: input.Body.Description,
		})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return h.changed(ctx, ids.workspace, result.Environment, result.Changed, realtime.EventEnvironmentUpdated)
}

type lifecycleChange func(context.Context, principal.Principal, uuid.UUID, uuid.UUID, uuid.UUID) (LifecycleResult, error)

func (h handler) setArchived(
	change lifecycleChange,
	event realtime.WorkspaceEventType,
) func(context.Context, *EnvironmentPath) (*environmentOutput, error) {
	return func(ctx context.Context, input *EnvironmentPath) (*environmentOutput, error) {
		ids, err := input.ids()
		if err != nil {
			return nil, err
		}

		result, err := change(ctx, httpapi.Caller(ctx), ids.workspace, ids.project, ids.environment)
		if err != nil {
			return nil, apiError(ctx, err)
		}

		return h.changed(ctx, ids.workspace, result.Environment, result.Changed, event)
	}
}

func (h handler) delete(ctx context.Context, input *deleteInput) (*deleteOutput, error) {
	ids, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.Delete(ctx, httpapi.Caller(ctx), ids.workspace, ids.project, ids.environment,
		DeleteInput{ConfirmationSlug: input.ConfirmationSlug})
	if err != nil {
		return nil, apiError(ctx, err)
	}

	realtime.Announce(ctx, h.events, ids.workspace, realtime.EventEnvironmentDeleted)

	return &deleteOutput{Body: result}, nil
}

func (h handler) bindTarget(ctx context.Context, input *bindInput) (*environmentOutput, error) {
	ids, err := input.ids()
	if err != nil {
		return nil, err
	}

	var targetID uuid.UUID
	if err := httpapi.ParseIDs([]string{input.Body.TargetID}, &targetID); err != nil {
		return nil, err
	}

	result, err := h.service.BindTarget(ctx, httpapi.Caller(ctx),
		ids.workspace, ids.project, ids.environment, targetID)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return h.changed(ctx, ids.workspace, result.Environment, result.Changed,
		realtime.EventEnvironmentTargetBound)
}

func (h handler) unbindTarget(ctx context.Context, input *EnvironmentPath) (*environmentOutput, error) {
	ids, err := input.ids()
	if err != nil {
		return nil, err
	}

	result, err := h.service.UnbindTarget(ctx, httpapi.Caller(ctx), ids.workspace, ids.project, ids.environment)
	if err != nil {
		return nil, apiError(ctx, err)
	}

	return h.changed(ctx, ids.workspace, result.Environment, result.Changed,
		realtime.EventEnvironmentTargetUnbound)
}

// apiError maps the errors of the module to stable codes, as the RPC does.
func apiError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, workspaces.ErrAccessDenied):
		return httpapi.Error(http.StatusForbidden, "permission_denied", "permission denied")
	case errors.Is(err, ErrInvalidInput):
		return httpapi.Error(http.StatusBadRequest, "invalid_request", "invalid environment input")
	case errors.Is(err, ErrNotFound):
		return httpapi.Error(http.StatusNotFound, "environment_not_found", "environment not found")
	case errors.Is(err, ErrConflict):
		return httpapi.Error(http.StatusConflict, "environment_conflict", "environment conflict")
	default:
		slog.ErrorContext(ctx, "environment operation failed", "error", err)

		return httpapi.Error(http.StatusInternalServerError, "internal_error", "environment operation failed")
	}
}
