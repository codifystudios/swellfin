package events_test

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/internal/platform/realtime/events"
)

// gate is the authorization of one session, changed while a stream is open.
type gate struct {
	mu     sync.Mutex
	access events.Access
	err    error
}

func (g *gate) set(access events.Access, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.access, g.err = access, err
}

func (g *gate) authorize(_ context.Context, session string, _ uuid.UUID) (events.Access, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if session != "valid" {
		return events.Access{}, events.ErrEnded
	}

	return g.access, g.err
}

type fixture struct {
	hub       *realtime.Hub
	gate      *gate
	url       string
	workspace uuid.UUID
}

func newFixture(t *testing.T) fixture {
	t.Helper()

	f := fixture{hub: realtime.NewHub(), gate: &gate{}, workspace: uuid.New()}

	mux := http.NewServeMux()
	mux.Handle("GET "+events.Path, events.NewHandler(f.hub, f.gate.authorize,
		events.Options{Recheck: 20 * time.Millisecond, Heartbeat: time.Hour}))

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	// Streams have to end before the server can close.
	t.Cleanup(f.hub.Close)

	f.url = server.URL + strings.Replace(events.Path, "{workspaceId}", f.workspace.String(), 1)

	return f
}

func (f fixture) open(t *testing.T, session string) (*http.Response, func() string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		t.Fatal(err)
	}

	if session != "" {
		request.AddCookie(&http.Cookie{Name: "swellfin_session", Value: session})
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })

	reader := bufio.NewReader(response.Body)

	// read returns the next event as "name data", or "closed".
	return response, func() string {
		var name string

		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return "closed"
			}

			line = strings.TrimSuffix(line, "\n")
			if value, found := strings.CutPrefix(line, "event: "); found {
				name = value
			}

			if value, found := strings.CutPrefix(line, "data: "); found {
				return name + " " + value
			}
		}
	}
}

func expect(t *testing.T, read func() string, want string) {
	t.Helper()

	if got := read(); got != want {
		t.Fatalf("event = %q, want %q", got, want)
	}
}

func TestStreamRefusesWithoutAccess(t *testing.T) {
	f := newFixture(t)

	for session, want := range map[string]int{"": http.StatusUnauthorized, "stolen": http.StatusForbidden} {
		response, _ := f.open(t, session)
		if response.StatusCode != want {
			t.Errorf("session %q: HTTP %d, want %d", session, response.StatusCode, want)
		}
	}
}

func TestStreamFollowsAccess(t *testing.T) {
	f := newFixture(t)
	f.gate.set(events.Access{}, nil)

	response, read := f.open(t, "valid")
	if got := response.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("content type = %q", got)
	}

	expect(t, read, `ready {"secrets":false}`)

	// A member does not learn of secret changes.
	f.hub.Deliver(realtime.Event{Kind: realtime.KindSecret, WorkspaceID: f.workspace})
	f.hub.Deliver(realtime.Event{
		Kind: realtime.KindWorkspace, WorkspaceID: f.workspace, Type: realtime.EventProjectCreated,
	})
	expect(t, read, `workspace {"type":"project.created"}`)

	f.gate.set(events.Access{Secrets: true}, nil)
	expect(t, read, `ready {"secrets":true}`)

	f.hub.Deliver(realtime.Event{Kind: realtime.KindSecret, WorkspaceID: f.workspace})
	expect(t, read, "secret {}")

	f.hub.Deliver(realtime.Event{Kind: realtime.KindResync})
	expect(t, read, `ready {"secrets":true}`)

	// Logout, expiry or a removed membership.
	f.gate.set(events.Access{}, events.ErrEnded)
	expect(t, read, "end {}")
	expect(t, read, "closed")
}

func TestStreamEndsWithTheServer(t *testing.T) {
	f := newFixture(t)
	f.gate.set(events.Access{}, nil)

	_, read := f.open(t, "valid")
	expect(t, read, `ready {"secrets":false}`)

	f.hub.Close()
	expect(t, read, "closed")
}
