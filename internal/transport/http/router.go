package httptransport

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func NewRouter(
	ready func(context.Context) error,
	websocket http.Handler,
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
		writeStatus(w, http.StatusOK, "ok")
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
			writeStatus(
				w,
				http.StatusServiceUnavailable,
				"not-ready",
			)
			return
		}

		writeStatus(w, http.StatusOK, "ready")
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

	// Centrifuge
	if websocket != nil {
		router.Method(http.MethodGet, "/ws", websocket)
	}

	return router
}

func writeStatus(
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
