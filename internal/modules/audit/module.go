package audit

import "go.uber.org/fx"

// Module provides the audit log.
func Module() fx.Option {
	return fx.Module("audit", fx.Provide(NewService))
}
