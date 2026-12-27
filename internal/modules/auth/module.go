package auth

import "go.uber.org/fx"

// Module provides the authentication of users.
func Module() fx.Option {
	return fx.Module("auth", fx.Provide(NewService))
}
