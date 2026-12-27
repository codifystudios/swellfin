package targets

import "go.uber.org/fx"

// Module provides the deployment targets.
func Module() fx.Option {
	return fx.Module("targets", fx.Provide(NewService))
}
