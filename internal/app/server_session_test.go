package app

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// A login must outlive the server: sessions are in PostgreSQL.
func TestSessionSurvivesRestart(t *testing.T) {
	cfg := serverTestConfig(t)
	email, workspaceID := createServerTestUser(t, cfg.DatabaseURL)

	run := func(use func()) {
		t.Helper()

		ctx, stop := context.WithCancel(t.Context())
		defer stop()

		result := make(chan error, 1)
		go func() { result <- RunServer(ctx, cfg) }()

		waitUntilReady(t, cfg.HTTPAddress, result)
		use()

		http.DefaultClient.CloseIdleConnections()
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

	var cookie string

	run(func() { cookie = loginCookie(t, cfg.HTTPAddress, email) })
	run(func() { requireLogout(t, cfg.HTTPAddress, cookie, workspaceID) })
}
