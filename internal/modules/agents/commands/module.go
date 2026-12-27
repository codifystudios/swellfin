package commands

import "go.uber.org/fx"

// Module provides the reconciliation of agent commands. The command service
// comes with the agents module, which owns its guard.
func Module() fx.Option {
	return fx.Module("agent-commands", fx.Provide(NewReconciler))
}
