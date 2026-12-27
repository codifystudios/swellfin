package app

import (
	"context"
	"database/sql"

	"github.com/riverqueue/river"
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/operations"
	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
)

// startupContext limits the database work of the worker's constructors.
type startupContext struct{ context.Context }

// workerServices is what RunWorker starts and stops itself.
type workerServices struct {
	operations *operations.Service
	client     *river.Client[*sql.Tx]
	reconciler *commands.Reconciler
}

// workerOptions only builds services. It registers no Fx hooks: after a
// failed hard stop the database must stay open, which RunWorker decides.
func workerOptions(
	startup startupContext,
	cfg config.WorkerConfig,
	store *database.Store,
	services *workerServices,
) fx.Option {
	return fx.Options(
		fx.NopLogger,
		fx.Supply(startup, cfg, store),
		operations.Module(),
		commands.Module(),
		fx.Provide(newEntClient, newProducer, newWorkerClient),
		fx.Invoke(func(
			service *operations.Service,
			client *river.Client[*sql.Tx],
			reconciler *commands.Reconciler,
		) {
			*services = workerServices{
				operations: service,
				client:     client,
				reconciler: reconciler,
			}
		}),
	)
}

func newProducer(
	startup startupContext,
	store *database.Store,
) (*jobs.Producer, error) {
	return jobs.NewProducer(startup, store.SQLDB())
}

func newWorkerClient(
	startup startupContext,
	cfg config.WorkerConfig,
	store *database.Store,
	worker *operations.Worker,
) (*river.Client[*sql.Tx], error) {
	return jobs.NewWorkerClient(startup, store.SQLDB(), worker, cfg.Concurrency)
}
