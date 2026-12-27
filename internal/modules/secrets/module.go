package secrets

import "go.uber.org/fx"

// Module provides the secrets and their versions.
func Module() fx.Option {
	return fx.Module("secrets", fx.Provide(NewService))
}
