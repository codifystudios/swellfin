package operations

import (
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
)

// Module provides the operations and the worker that executes them.
func Module() fx.Option {
	return fx.Module("operations", fx.Provide(newModuleService, NewWorker))
}

// newModuleService names the producer, because Fx cannot provide the private
// interface that NewService accepts.
func newModuleService(
	store *database.Store,
	producer *jobs.Producer,
) (*Service, error) {
	return NewService(store, producer)
}
