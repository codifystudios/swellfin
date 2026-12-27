package workspaces

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/codify-studios/swellfin/internal/platform/httpapi"
)

type listOutput struct {
	Body ListResponse
}

// RegisterRoutes adds the workspace operations to the API.
func RegisterRoutes(api huma.API, service *Service) {
	huma.Register(api, huma.Operation{
		OperationID: "list-workspaces",
		Method:      http.MethodGet,
		Path:        httpapi.Prefix + "/workspaces",
		Summary:     "List the workspaces of the caller",
		Tags:        []string{"workspaces"},
		Errors:      []int{http.StatusUnauthorized, http.StatusInternalServerError},
	}, func(ctx context.Context, _ *struct{}) (*listOutput, error) {
		items, err := service.ListForUser(ctx, httpapi.UserID(ctx))
		if err != nil {
			slog.ErrorContext(ctx, "workspace list failed", "error", err)

			return nil, httpapi.Error(
				http.StatusInternalServerError,
				"internal_error",
				"workspace list failed",
			)
		}

		return &listOutput{Body: ListResponse{Workspaces: items}}, nil
	})
}
