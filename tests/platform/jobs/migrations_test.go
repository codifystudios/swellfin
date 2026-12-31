package jobs_test

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
)

func TestRiverMigrations(t *testing.T) {
	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)
	if err != nil || parsedURL.Path != "/swellfin_test" {
		t.Fatal("migration tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		60*time.Second,
	)
	defer cancel()

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	// The migrations use the public schema, so the test gets a database of its own.
	name := "river_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{name}.Sanitize()

	if _, err := store.SQLDB().ExecContext(ctx, "CREATE DATABASE "+identifier); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		// Dropping a database waits for a checkpoint, which is slow under load.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		if _, err := store.SQLDB().ExecContext(cleanupCtx, "DROP DATABASE "+identifier+" WITH (FORCE)"); err != nil {
			t.Errorf("drop database: %v", err)
		}
	})

	ownURL := *parsedURL
	ownURL.Path = "/" + name

	db, err := sql.Open("pgx", ownURL.String())
	if err != nil {
		t.Fatal(err)
	}

	// Closed before the database is dropped.
	t.Cleanup(func() { _ = db.Close() })

	t.Log("rejecting missing migrations")

	if err := jobs.CheckMigrations(ctx, db); err == nil {
		t.Fatal("expected missing migration error")
	}

	t.Log("applying River migrations to an empty schema")

	applied, err := jobs.MigrateUp(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	if applied == 0 {
		t.Fatal("expected pending migrations to be applied")
	}

	t.Log("validating applied migrations")

	if err := jobs.CheckMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}

	t.Log("verifying required River tables")

	for _, table := range []string{
		"river_job",
		"river_migration",
	} {
		var exists bool

		err := db.QueryRowContext(
			ctx,
			`SELECT EXISTS (
				SELECT 1
				FROM information_schema.tables
				WHERE table_schema = 'public'
				AND table_name = $1
			)`,
			table,
		).Scan(&exists)
		if err != nil {
			t.Fatal(err)
		}

		if !exists {
			t.Fatalf("missing River table: %s", table)
		}
	}

	t.Log("verifying migration idempotency")

	applied, err = jobs.MigrateUp(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	if applied != 0 {
		t.Fatalf(
			"expected zero pending migrations, got %d",
			applied,
		)
	}

	if err := jobs.CheckMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}
}
