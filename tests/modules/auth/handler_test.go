package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
)

func TestAuthenticationAudit(t *testing.T) {
	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	t.Run("audits login and logout", func(t *testing.T) {
		f := newAuthFixture(t, store)

		f.setAuditRecorder(
			auditRecorderFunc(func(
				ctx context.Context,
				event audit.Event,
			) error {
				switch event.Action {
				case audit.ActionAuthLogin:
					if len(f.sessionStore.sessions) != 1 {
						t.Error("session was not committed before audit")
					}

				case audit.ActionAuthLogout:
					if len(f.sessionStore.sessions) != 0 {
						t.Error("session was not destroyed before audit")
					}
				}

				return f.auditService.Record(ctx, event)
			}),
		)

		login := f.login(
			t,
			f.account.Email,
			authTestPassword,
		)

		requireAuthStatus(t, login, http.StatusOK)

		cookie := requireSessionCookie(
			t,
			login,
			f.sessions.Cookie.Name,
		)

		f.requireAuditEvent(
			t,
			audit.ActionAuthLogin,
			login,
		)

		f.requireAuditCount(t, 1)

		me := f.request(
			http.MethodGet,
			"/me",
			nil,
			cookie,
		)

		requireAuthStatus(t, me, http.StatusOK)

		var identity currentUser

		if err := json.Unmarshal(
			me.Body.Bytes(),
			&identity,
		); err != nil {
			t.Fatal(err)
		}

		if identity.ID != f.account.ID.String() {
			t.Fatal("unexpected authenticated user")
		}

		f.requireNoAuditEvent(t, me)

		logout := f.request(
			http.MethodPost,
			"/logout",
			nil,
			cookie,
		)

		requireAuthStatus(t, logout, http.StatusNoContent)

		f.requireAuditEvent(
			t,
			audit.ActionAuthLogout,
			logout,
		)

		me = f.request(
			http.MethodGet,
			"/me",
			nil,
			cookie,
		)

		requireAuthStatus(t, me, http.StatusUnauthorized)

		repeatedLogout := f.request(
			http.MethodPost,
			"/logout",
			nil,
			cookie,
		)

		requireAuthStatus(
			t,
			repeatedLogout,
			http.StatusNoContent,
		)

		f.requireNoAuditEvent(t, repeatedLogout)
		f.requireAuditCount(t, 2)
	})

	t.Run("rejects invalid credentials without audit", func(t *testing.T) {
		f := newAuthFixture(t, store)

		response := f.login(
			t,
			f.account.Email,
			"incorrect-password",
		)

		requireAuthStatus(
			t,
			response,
			http.StatusUnauthorized,
		)

		requireNoSessionCookie(
			t,
			response,
			f.sessions.Cookie.Name,
		)

		f.requireNoAuditEvent(t, response)
		f.requireAuditCount(t, 0)

		if len(f.sessionStore.sessions) != 0 {
			t.Fatal("session was created for invalid credentials")
		}
	})

	t.Run("rejects unknown user without audit", func(t *testing.T) {
		f := newAuthFixture(t, store)

		response := f.login(
			t,
			uuid.NewString()+"@example.test",
			authTestPassword,
		)

		requireAuthStatus(
			t,
			response,
			http.StatusUnauthorized,
		)

		requireNoSessionCookie(
			t,
			response,
			f.sessions.Cookie.Name,
		)

		f.requireNoAuditEvent(t, response)
		f.requireAuditCount(t, 0)
	})

	t.Run("rejects login when audit fails", func(t *testing.T) {
		f := newAuthFixture(t, store)

		calls := 0

		f.setAuditRecorder(
			auditRecorderFunc(func(
				_ context.Context,
				event audit.Event,
			) error {
				calls++

				if event.Action != audit.ActionAuthLogin {
					t.Error("unexpected audit action")
				}

				if len(f.sessionStore.sessions) != 1 {
					t.Error("session was not committed before audit")
				}

				return errors.New("audit unavailable")
			}),
		)

		response := f.login(
			t,
			f.account.Email,
			authTestPassword,
		)

		requireAuthStatus(
			t,
			response,
			http.StatusInternalServerError,
		)

		requireNoSessionCookie(
			t,
			response,
			f.sessions.Cookie.Name,
		)

		if calls != 1 {
			t.Fatalf("expected one audit attempt, got %d", calls)
		}

		if len(f.sessionStore.sessions) != 0 {
			t.Fatal("session was not discarded after audit failure")
		}

		f.requireNoAuditEvent(t, response)
		f.requireAuditCount(t, 0)
	})

	t.Run("does not audit failed session commit", func(t *testing.T) {
		f := newAuthFixture(t, store)

		f.sessionStore.commitErr = errors.New(
			"session commit unavailable",
		)

		calls := 0

		f.setAuditRecorder(
			auditRecorderFunc(func(
				ctx context.Context,
				event audit.Event,
			) error {
				calls++

				return f.auditService.Record(ctx, event)
			}),
		)

		response := f.login(
			t,
			f.account.Email,
			authTestPassword,
		)

		requireAuthStatus(
			t,
			response,
			http.StatusInternalServerError,
		)

		requireNoSessionCookie(
			t,
			response,
			f.sessions.Cookie.Name,
		)

		if calls != 0 {
			t.Fatal("failed session commit was audited")
		}

		if len(f.sessionStore.sessions) != 0 {
			t.Fatal("session cleanup failed")
		}

		f.requireNoAuditEvent(t, response)
		f.requireAuditCount(t, 0)
	})

	t.Run("allows logout when audit fails", func(t *testing.T) {
		f := newAuthFixture(t, store)

		logoutAttempts := 0

		f.setAuditRecorder(
			auditRecorderFunc(func(
				ctx context.Context,
				event audit.Event,
			) error {
				if event.Action == audit.ActionAuthLogout {
					logoutAttempts++

					return errors.New("audit unavailable")
				}

				return f.auditService.Record(ctx, event)
			}),
		)

		login := f.login(
			t,
			f.account.Email,
			authTestPassword,
		)

		requireAuthStatus(t, login, http.StatusOK)

		cookie := requireSessionCookie(
			t,
			login,
			f.sessions.Cookie.Name,
		)

		logout := f.request(
			http.MethodPost,
			"/logout",
			nil,
			cookie,
		)

		requireAuthStatus(t, logout, http.StatusNoContent)

		if logoutAttempts != 1 {
			t.Fatal("expected one logout audit attempt")
		}

		if len(f.sessionStore.sessions) != 0 {
			t.Fatal("session remained active after logout")
		}

		me := f.request(
			http.MethodGet,
			"/me",
			nil,
			cookie,
		)

		requireAuthStatus(t, me, http.StatusUnauthorized)

		f.requireNoAuditEvent(t, logout)
		f.requireAuditCount(t, 1)
	})

	t.Run("does not audit failed session destruction", func(t *testing.T) {
		f := newAuthFixture(t, store)

		login := f.login(
			t,
			f.account.Email,
			authTestPassword,
		)

		requireAuthStatus(t, login, http.StatusOK)

		cookie := requireSessionCookie(
			t,
			login,
			f.sessions.Cookie.Name,
		)

		f.sessionStore.deleteErr = errors.New(
			"session destruction unavailable",
		)

		logout := f.request(
			http.MethodPost,
			"/logout",
			nil,
			cookie,
		)

		requireAuthStatus(
			t,
			logout,
			http.StatusInternalServerError,
		)

		f.requireNoAuditEvent(t, logout)
		f.requireAuditCount(t, 1)
	})
}
