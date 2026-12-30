package session_test

import (
	"bytes"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/codify-studios/swellfin/internal/platform/session"
)

func TestPostgresStore(t *testing.T) {
	url := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	if !strings.Contains(url, "/swellfin_test?") {
		t.Fatal("tests require the swellfin_test database")
	}

	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	store := session.NewPostgresStore(db)
	token := uuid.NewString()

	t.Cleanup(func() {
		if err := store.Delete(token); err != nil {
			t.Error(err)
		}
	})

	find := func() ([]byte, bool) {
		t.Helper()

		data, found, err := store.Find(token)
		if err != nil {
			t.Fatal(err)
		}

		return data, found
	}

	commit := func(data []byte, lifetime time.Duration) {
		t.Helper()

		if err := store.Commit(token, data, time.Now().Add(lifetime)); err != nil {
			t.Fatal(err)
		}
	}

	rows := func() (count int) {
		t.Helper()

		// The token itself must be nowhere in the table.
		err := db.QueryRowContext(t.Context(),
			"SELECT count(*) FROM sessions WHERE token_hash = sha256(convert_to($1, 'UTF8'))", token,
		).Scan(&count)
		if err != nil {
			t.Fatal(err)
		}

		return count
	}

	commit([]byte{0, 1, 2, 255}, time.Minute)

	if data, found := find(); !found || !bytes.Equal(data, []byte{0, 1, 2, 255}) || rows() != 1 {
		t.Fatalf("stored session: %v %t", data, found)
	}

	commit([]byte("second"), time.Minute)

	if data, _ := find(); string(data) != "second" || rows() != 1 {
		t.Fatalf("replaced session: %q", data)
	}

	// An expired row is not found and is removed by the cleanup.
	if _, err := db.ExecContext(t.Context(),
		"UPDATE sessions SET expires_at = now() - interval '1 second' WHERE token_hash = sha256(convert_to($1, 'UTF8'))",
		token,
	); err != nil {
		t.Fatal(err)
	}

	if _, found := find(); found {
		t.Fatal("expired session found")
	}

	if err := store.DeleteExpired(t.Context()); err != nil || rows() != 0 {
		t.Fatalf("cleanup: %v", err)
	}

	commit([]byte("third"), time.Minute)
	commit([]byte("third"), -time.Second)

	if rows() != 0 {
		t.Fatal("committing a past expiry kept the session")
	}
}
