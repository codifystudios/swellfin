package app

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
)

func TestWorkerGraph(t *testing.T) {
	var services workerServices

	err := fx.ValidateApp(workerOptions(
		startupContext{t.Context()},
		config.WorkerConfig{},
		nil,
		&services,
	))
	if err != nil {
		t.Fatal(err)
	}
}

// A worker that runs would take jobs of other tests from the shared database,
// so this stops at the health listener, before the worker starts.
func TestRunWorkerAddressInUse(t *testing.T) {
	cfg := serverTestConfig(t)

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", cfg.HTTPAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	err = RunWorker(ctx, config.WorkerConfig{
		DatabaseURL:   cfg.DatabaseURL,
		HealthAddress: cfg.HTTPAddress,
		Concurrency:   jobs.DefaultWorkerConcurrency,
	})
	if err == nil || !strings.Contains(err.Error(), "worker health listener") {
		t.Fatalf("expected health listener error, got %v", err)
	}
}
