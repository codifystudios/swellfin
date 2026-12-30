// Package apitest sets up a workspace with its roles in the test database and
// calls the HTTP API as one of its users.
package apitest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

// Events keeps what was published.
type Events []realtime.WorkspaceEventType

// SecretChanged records a secret notification, which has a channel of its own.
const SecretChanged realtime.WorkspaceEventType = "secret.changed"

// PublishWorkspaceEvent implements realtime.WorkspacePublisher.
func (e *Events) PublishWorkspaceEvent(_ uuid.UUID, event realtime.WorkspaceEventType) error {
	*e = append(*e, event)

	return nil
}

// PublishSecretChanged implements realtime.SecretPublisher.
func (e *Events) PublishSecretChanged(uuid.UUID) error {
	*e = append(*e, SecretChanged)

	return nil
}

// Env is an API with a workspace, its members and a foreign workspace.
type Env struct {
	// Faults makes audit writes fail.
	Faults  *faultdb.Faults
	Client  *ent.Client
	Events  *Events
	handler http.Handler

	WorkspaceID, ForeignWorkspaceID uuid.UUID
	OwnerID, AdminID, MemberID      uuid.UUID
	ViewerID, OutsiderID            uuid.UUID
}

// Register adds the operations under test.
type Register func(api huma.API, client *ent.Client, events *Events)

// New prepares the database and the API, or skips without a test database.
func New(t *testing.T, register Register) *Env {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Path != "/swellfin_test" {
		t.Fatal("API tests require swellfin_test database")
	}

	store, faults := faultdb.Open(t.Context(), t, databaseURL)
	t.Cleanup(func() { _ = store.Close() })

	env := &Env{Client: store.Client, Events: &Events{}, Faults: faults}
	env.OwnerID = env.createUser(t)
	env.AdminID = env.createUser(t)
	env.MemberID = env.createUser(t)
	env.ViewerID = env.createUser(t)
	env.OutsiderID = env.createUser(t)

	env.WorkspaceID = env.createWorkspace(t, map[uuid.UUID]workspacemembership.Role{
		env.OwnerID:  workspacemembership.RoleOwner,
		env.AdminID:  workspacemembership.RoleAdmin,
		env.MemberID: workspacemembership.RoleMember,
		env.ViewerID: workspacemembership.RoleViewer,
	})
	env.ForeignWorkspaceID = env.createWorkspace(t, map[uuid.UUID]workspacemembership.Role{
		env.OutsiderID: workspacemembership.RoleOwner,
	})

	// The session token of a request is the ID of the user. Service tokens
	// are checked against the database.
	tokens := servicetokens.NewService(store.Client)
	api, handler := httpapi.New(func(ctx context.Context, credential httpapi.Credential) (principal.Principal, error) {
		if credential.Bearer {
			caller, err := tokens.Authenticate(ctx, credential.Token)
			if errors.Is(err, servicetokens.ErrNotFound) {
				return principal.Principal{}, httpapi.ErrUnauthenticated
			}

			return caller, err
		}

		id, err := uuid.Parse(credential.Token)
		if err != nil {
			return principal.Principal{}, httpapi.ErrUnauthenticated
		}

		return principal.User(id), nil
	})
	register(api, store.Client, env.Events)
	env.handler = handler

	return env
}

// Base is the path of the workspace.
func (e *Env) Base() string {
	return httpapi.Prefix + "/workspaces/" + e.WorkspaceID.String()
}

// Call performs a request as the user and checks status and problem code. A
// nil user sends no session.
func (e *Env) Call(t *testing.T, user uuid.UUID, method, path, body string, status int, code string) []byte {
	t.Helper()

	header := http.Header{}
	if user != uuid.Nil {
		header.Set("Cookie", "swellfin_session="+user.String())
	}

	return e.Send(t, header, method, path, body, status, code)
}

// CallToken is Call with a service token.
func (e *Env) CallToken(t *testing.T, token, method, path, body string, status int, code string) []byte {
	t.Helper()

	return e.Send(t, http.Header{"Authorization": {"Bearer " + token}}, method, path, body, status, code)
}

// Send is Call with headers of its own.
func (e *Env) Send(t *testing.T, header http.Header, method, path, body string, status int, code string) []byte {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	request.Header = header
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}

	response := httptest.NewRecorder()
	e.handler.ServeHTTP(response, request)

	if response.Code != status {
		t.Fatalf("%s %s: status %d, want %d: %s", method, path, response.Code, status, response.Body)
	}

	if code != "" {
		problem := Decode[httpapi.Problem](t, response.Body.Bytes())
		if problem.Code != code {
			t.Fatalf("%s %s: code %q, want %q", method, path, problem.Code, code)
		}
	}

	return response.Body.Bytes()
}

// Decode reads a response body.
func Decode[T any](t *testing.T, data []byte) T {
	t.Helper()

	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}

	return value
}

// Audit returns "actor action" of the audit events of the workspace, oldest first.
func (e *Env) Audit(t *testing.T) []string {
	t.Helper()

	records, err := e.Client.AuditEvent.Query().
		Where(auditevent.WorkspaceIDEQ(e.WorkspaceID)).
		Order(auditevent.ByCreatedAt()).
		All(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	result := make([]string, len(records))
	for i, record := range records {
		if record.ActorID != nil {
			result[i] = record.ActorID.String()
		}
		result[i] += " " + record.Action
	}

	return result
}
