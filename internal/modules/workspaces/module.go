package workspaces

import (
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/platform/database"
)

// Module provides the workspaces and their members.
func Module() fx.Option {
	return fx.Module("workspaces", fx.Provide(func(store *database.Store) *Service {
		return NewService(store.Session())
	}))
}
