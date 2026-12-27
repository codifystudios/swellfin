package workspaces

import "go.uber.org/fx"

// Module provides the workspaces and their members.
func Module() fx.Option {
	return fx.Module("workspaces", fx.Provide(NewService))
}
