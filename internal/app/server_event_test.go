package app

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

// openEvents connects to the stream of a workspace. read returns the next
// event as "name data", or "closed".
func openEvents(t *testing.T, address, cookie string, workspaceID uuid.UUID) (int, func() string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)

	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+address+"/api/v1/workspaces/"+workspaceID.String()+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Cookie", cookie)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })

	reader := bufio.NewReader(response.Body)

	return response.StatusCode, func() string {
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

// requireEventRoles checks who may follow a workspace and its secrets, and
// restores the owner afterwards.
func requireEventRoles(t *testing.T, databaseURL, address, cookie string, workspaceID uuid.UUID) {
	t.Helper()

	store, err := database.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	setRole := func(role model.Role) {
		t.Helper()

		if err := store.Client.WorkspaceMembership.Update().
			Where(workspacemembership.WorkspaceIDEQ(workspaceID)).
			SetRole(role).
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	setRole(model.RoleViewer)
	defer setRole(model.RoleOwner)

	_, read := openEvents(t, address, cookie, workspaceID)
	if got := read(); got != `ready {"secrets":false}` {
		t.Fatalf("viewer: %q", got)
	}

	if status, _ := openEvents(t, address, cookie, uuid.New()); status != http.StatusForbidden {
		t.Fatalf("foreign workspace: HTTP %d", status)
	}
}

// requireLogout checks that a session grants nothing after logging out.
func requireLogout(t *testing.T, address, cookie string, workspaceID uuid.UUID) {
	t.Helper()

	send := func(method, path string) int {
		t.Helper()

		request, err := http.NewRequestWithContext(t.Context(), method, "http://"+address+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Cookie", cookie)

		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()

		return response.StatusCode
	}

	if status := send(http.MethodPost, "/api/auth/logout"); status != http.StatusNoContent {
		t.Fatalf("logout: HTTP %d", status)
	}

	if status := send(http.MethodGet, "/api/v1/workspaces"); status != http.StatusUnauthorized {
		t.Fatalf("API after logout: HTTP %d", status)
	}

	if status, _ := openEvents(t, address, cookie, workspaceID); status != http.StatusForbidden {
		t.Fatalf("event stream after logout: HTTP %d", status)
	}
}
