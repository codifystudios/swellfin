package app

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

func createServerTestToken(t *testing.T, databaseURL string, workspaceID uuid.UUID) string {
	t.Helper()

	store, err := database.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	token, digest := security.GenerateServiceToken()

	// The cleanup of the workspace removes it.
	_, err = store.Client.ServiceToken.Create().
		SetWorkspaceID(workspaceID).
		SetName("headless test").
		SetRole(servicetoken.RoleAdmin).
		SetTokenHash(digest[:]).
		SetCreatedBy(uuid.New()).
		SetExpiresAt(time.Now().Add(time.Hour)).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return token.Reveal()
}

func TestRunServerHeadless(t *testing.T) {
	cfg := serverTestConfig(t)
	_, workspaceID := createServerTestUser(t, cfg.DatabaseURL)
	token := createServerTestToken(t, cfg.DatabaseURL, workspaceID)
	// Nothing may try to reach Valkey.
	cfg.ValkeyURL = ""
	cfg.Headless = true

	ctx, stop := context.WithCancel(t.Context())
	defer stop()

	result := make(chan error, 1)
	go func() { result <- RunServer(ctx, cfg) }()
	waitUntilReady(t, cfg.HTTPAddress, result)

	status := func(method, path, authorization, cookie string) int {
		t.Helper()

		request, err := http.NewRequestWithContext(t.Context(), method, "http://"+cfg.HTTPAddress+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		if cookie != "" {
			request.Header.Set("Cookie", cookie)
		}

		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		_, _ = io.Copy(io.Discard, response.Body)

		return response.StatusCode
	}

	projectsPath := "/api/v1/workspaces/" + workspaceID.String() + "/projects"
	for _, test := range []struct {
		method, path, authorization, cookie string
		want                                int
	}{
		{http.MethodGet, "/readyz", "", "", http.StatusOK},
		{http.MethodGet, projectsPath, "Bearer " + token, "", http.StatusOK},
		{http.MethodGet, projectsPath, "", "swellfin_session=anything", http.StatusUnauthorized},
		{http.MethodGet, "/ws", "", "", http.StatusNotFound},
		{http.MethodPost, "/api/auth/login", "", "", http.StatusNotFound},
	} {
		if got := status(test.method, test.path, test.authorization, test.cookie); got != test.want {
			t.Errorf("%s %s: HTTP %d, want %d", test.method, test.path, got, test.want)
		}
	}

	stop()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("server did not stop")
	}
}
