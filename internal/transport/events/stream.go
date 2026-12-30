// Package events serves the live updates of the dashboard as Server-Sent
// Events.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

const (
	// Path is where the stream of a workspace is served.
	Path = "/api/v1/workspaces/{workspaceId}/events"

	cookieName   = "swellfin_session"
	writeTimeout = 10 * time.Second
	checkTimeout = 5 * time.Second
)

// ErrEnded reports that the caller may no longer follow the workspace.
var ErrEnded = errors.New("access ended")

// Access is what the caller may follow.
type Access struct {
	Secrets bool `json:"secrets"`
}

// Authorize returns the access of the session to the workspace, or ErrEnded.
type Authorize func(ctx context.Context, session string, workspaceID uuid.UUID) (Access, error)

// Options sets how often the stream rechecks access and shows it is alive.
type Options struct {
	Recheck   time.Duration
	Heartbeat time.Duration
}

// DefaultOptions are those of the server.
func DefaultOptions() Options {
	return Options{Recheck: 30 * time.Second, Heartbeat: 20 * time.Second}
}

// NewHandler streams the events of a workspace to a signed-in user.
func NewHandler(hub *realtime.Hub, authorize Authorize, options Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		workspaceID, err := uuid.Parse(r.PathValue("workspaceId"))
		if err != nil || workspaceID == uuid.Nil {
			http.Error(w, "invalid identifier", http.StatusBadRequest)

			return
		}

		cookie, err := r.Cookie(cookieName)
		if err != nil || cookie.Value == "" {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)

			return
		}

		check := func() (Access, error) {
			ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
			defer cancel()

			return authorize(ctx, cookie.Value, workspaceID)
		}

		// Subscribed before the check, so that nothing happens in between.
		subscription := hub.Subscribe(workspaceID)
		if subscription == nil {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)

			return
		}
		defer subscription.Close()

		access, err := check()
		if errors.Is(err, ErrEnded) {
			http.Error(w, "permission denied", http.StatusForbidden)

			return
		}

		if err != nil {
			slog.ErrorContext(r.Context(), "event stream authorization failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)

			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		// Proxies such as nginx would hold events back.
		w.Header().Set("X-Accel-Buffering", "no")

		s := stream{w: w, controller: http.NewResponseController(w)}
		s.run(r.Context(), subscription, access, check, options)
	})
}

type stream struct {
	w          http.ResponseWriter
	controller *http.ResponseController
}

func (s stream) run(
	ctx context.Context,
	subscription *realtime.Subscription,
	access Access,
	check func() (Access, error),
	options Options,
) {
	recheck := time.NewTicker(options.Recheck)
	defer recheck.Stop()

	heartbeat := time.NewTicker(options.Heartbeat)
	defer heartbeat.Stop()

	// "ready" makes the client load everything.
	if !s.send("ready", access) {
		return
	}

	for {
		ok := true

		select {
		case <-ctx.Done():
			return

		case <-heartbeat.C:
			ok = s.write(": ping\n\n")

		case <-recheck.C:
			current, err := check()
			if errors.Is(err, ErrEnded) {
				s.send("end", struct{}{})

				return
			}

			// Without an answer the access is unknown: the client has to
			// connect again.
			if err != nil {
				return
			}

			if current != access {
				access = current
				ok = s.send("ready", access)
			}

		case event, open := <-subscription.Events():
			if !open {
				return
			}

			switch {
			case subscription.Missed() || event.Kind == realtime.KindResync:
				ok = s.send("ready", access)
			case event.Kind == realtime.KindWorkspace:
				ok = s.send("workspace", map[string]realtime.WorkspaceEventType{"type": event.Type})
			case event.Kind == realtime.KindSecret && access.Secrets:
				ok = s.send("secret", struct{}{})
			}
		}

		if !ok {
			return
		}
	}
}

func (s stream) send(name string, data any) bool {
	payload, err := json.Marshal(data)
	if err != nil {
		return false
	}

	return s.write(fmt.Sprintf("event: %s\ndata: %s\n\n", name, payload))
}

// write reports whether the client still reads.
func (s stream) write(message string) bool {
	if err := s.controller.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		return false
	}

	if _, err := fmt.Fprint(s.w, message); err != nil {
		return false
	}

	return s.controller.Flush() == nil
}
