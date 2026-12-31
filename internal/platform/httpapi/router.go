package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// NewRouter serves health checks and mounts the handlers it is given; a nil
// handler is left out.
func NewRouter(
	ready func(context.Context) error,
	events http.Handler,
	authHandler http.Handler,
	apiHandler http.Handler,
) http.Handler {
	router := chi.NewRouter()

	// Global middleware
	router.Use(requestIDMiddleware)
	router.Use(middleware.Recoverer)

	// Health
	router.Get("/healthz", func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		WriteStatus(w, http.StatusOK, "ok")
	})

	// Readiness
	router.Get("/readyz", func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		ctx, cancel := context.WithTimeout(
			r.Context(),
			2*time.Second,
		)
		defer cancel()

		if err := ready(ctx); err != nil {
			WriteStatus(
				w,
				http.StatusServiceUnavailable,
				"not-ready",
			)
			return
		}

		WriteStatus(w, http.StatusOK, "ready")
	})

	// Authentication
	if authHandler != nil {
		router.Mount("/api/auth", authHandler)
	}

	// Live updates of the dashboard
	if events != nil {
		router.Method(http.MethodGet, "/api/v1/workspaces/{workspaceId}/events", events)
	}

	// HTTP API and its OpenAPI document
	if apiHandler != nil {
		router.Handle("/api/v1/*", apiHandler)
		router.Handle("/api/openapi.json", apiHandler)
		router.Handle("/api/openapi.yaml", apiHandler)
	}

	return router
}

// WriteStatus answers with a status that must not be cached.
func WriteStatus(
	w http.ResponseWriter,
	code int,
	status string,
) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)

	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": status,
	})
}
