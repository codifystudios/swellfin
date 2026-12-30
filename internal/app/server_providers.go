package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/internal/platform/security/apitls"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/internal/platform/session"
	"github.com/codify-studios/swellfin/internal/transport/events"
	httptransport "github.com/codify-studios/swellfin/internal/transport/http"
)

// serverResources are opened and closed by RunServer, not by Fx: a failing
// constructor must not leave them open.
type serverResources struct {
	store      *database.Store
	encryption *encryption.Service
}

const sessionCleanupInterval = 10 * time.Minute

// serveErrors carries the result of the HTTP server's serve loop.
type serveErrors chan error

func serverOptions(
	cfg config.Config,
	resources serverResources,
	served serveErrors,
) fx.Option {
	// Without the dashboard its parts stay empty.
	frontend := fx.Supply(dashboard{})
	if !cfg.Headless {
		frontend = fx.Provide(newDashboard)
	}

	return fx.Options(
		// RunServer returns startup errors; Fx logs would only add noise.
		fx.NopLogger,
		fx.Supply(cfg, resources.store, resources.encryption, served),
		frontend,
		audit.Module(),
		auth.Module(),
		workspaces.Module(),
		servicetokens.Module(),
		projects.Module(),
		environments.Module(),
		targets.Module(),
		secrets.Module(),
		fx.Provide(
			newEntClient,
			newAPI,
			newHTTPServer,
		),
		fx.Invoke(func(*http.Server) {}),
	)
}

func newEntClient(store *database.Store) *ent.Client {
	return store.Client
}

// publisher sends realtime events to open dashboards.
type publisher interface {
	realtime.WorkspacePublisher
	realtime.SecretPublisher
}

// dashboard holds what only the web app needs: login, sessions and
// live events.
type dashboard struct {
	session func(ctx context.Context, token string) (principal.Principal, error)
	events  publisher
	stream  http.Handler
	// endStreams lets the server shut down while dashboards follow events.
	endStreams func()
	login      http.Handler
}

func newDashboard(
	lifecycle fx.Lifecycle,
	cfg config.Config,
	store *database.Store,
	authService *auth.Service,
	auditService *audit.Service,
	workspaceService *workspaces.Service,
) (dashboard, error) {
	sessionStore := session.NewPostgresStore(store.SQLDB())
	sessions := session.New(sessionStore, cfg.SessionCookieSecure)
	slog.Info("session manager initialized", "secure_cookie", cfg.SessionCookieSecure)

	runSessionCleanup(lifecycle, sessionStore)

	hub := realtime.NewHub()

	var listener *realtime.Listener

	lifecycle.Append(fx.Hook{
		OnStart: func(ctx context.Context) (err error) {
			listener, err = realtime.Listen(ctx, cfg.DatabaseURL, hub)

			return err
		},
		OnStop: func(context.Context) error {
			hub.Close()

			if listener != nil {
				listener.Close()
			}

			return nil
		},
	})

	authenticate := sessionAuthenticator(authService, sessions)

	return dashboard{
		session: authenticate,
		events:  realtime.NewNotifier(store.SQLDB()),
		stream: events.NewHandler(
			hub, eventAccess(authenticate, workspaceService), events.DefaultOptions(),
		),
		endStreams: hub.Close,
		login:      httptransport.NewAuthHandler(authService, sessions, auditService),
	}, nil
}

// runSessionCleanup removes expired sessions while the server runs. Several
// servers doing so at once does no harm.
func runSessionCleanup(lifecycle fx.Lifecycle, store *session.PostgresStore) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	lifecycle.Append(fx.Hook{
		OnStart: func(context.Context) error {
			go func() {
				defer close(done)

				store.RunCleanup(ctx, sessionCleanupInterval)
			}()

			return nil
		},
		OnStop: func(stopCtx context.Context) error {
			cancel()

			select {
			case <-done:
				return nil
			case <-stopCtx.Done():
				return stopCtx.Err()
			}
		},
	})
}

func newHTTPServer(
	lifecycle fx.Lifecycle,
	cfg config.Config,
	store *database.Store,
	frontend dashboard,
	api apiHandler,
	served serveErrors,
) (*http.Server, error) {
	server := &http.Server{
		Addr:              cfg.HTTPAddress,
		Handler:           httptransport.NewRouter(store.Ping, frontend.stream, frontend.login, api),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.TLSCertFile != "" {
		tlsConfig, err := apitls.Config(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, err
		}

		server.TLSConfig = tlsConfig
	}

	if frontend.endStreams != nil {
		server.RegisterOnShutdown(frontend.endStreams)
	}

	lifecycle.Append(fx.Hook{
		// Listening here makes an unusable address fail the start.
		OnStart: func(ctx context.Context) error {
			address := server.Addr
			if address == "" {
				address = ":http"
			}

			var listenConfig net.ListenConfig

			listener, err := listenConfig.Listen(ctx, "tcp", address)
			if err != nil {
				return err
			}

			slog.Info(
				"starting swellfin server",
				"address", server.Addr,
			)

			go func() {
				if server.TLSConfig != nil {
					served <- server.ServeTLS(listener, "", "")
					return
				}

				served <- server.Serve(listener)
			}()

			return nil
		},
		OnStop: func(ctx context.Context) error {
			shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			err := server.Shutdown(shutdownCtx)
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}

			return err
		},
	})

	return server, nil
}
