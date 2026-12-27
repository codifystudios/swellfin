package projects

import "go.uber.org/fx"

// Module provides the projects of a workspace.
func Module() fx.Option {
	return fx.Module("projects", fx.Provide(NewService))
}
