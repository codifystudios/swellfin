package audit

import (
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/platform/database"
)

// Module provides the audit log.
func Module() fx.Option {
	return fx.Module("audit", fx.Provide(func(store *database.Store) *Service {
		return NewService(store.Session())
	}))
}
