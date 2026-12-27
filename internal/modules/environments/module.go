package environments

import "go.uber.org/fx"

// Module provides the environments of a project.
func Module() fx.Option {
	return fx.Module("environments", fx.Provide(NewService))
}
