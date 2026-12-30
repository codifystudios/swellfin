package auth

import (
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/platform/database"
)

// Module provides the authentication of users.
func Module() fx.Option {
	return fx.Module("auth", fx.Provide(func(store *database.Store) (*Service, error) {
		return NewService(store.Session())
	}))
}
