package servicetokens

import "go.uber.org/fx"

// Module provides the service tokens.
func Module() fx.Option {
	return fx.Module("servicetokens", fx.Provide(NewService))
}
