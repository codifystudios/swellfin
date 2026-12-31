package migrations_test

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	files "github.com/codify-studios/swellfin/db/migrations"
	"github.com/codify-studios/swellfin/internal/platform/migrations"
)

// The table of Atlas CLI v1.4.0, as it creates it.
const atlasColumns = `(version character varying NOT NULL PRIMARY KEY, description character varying NOT NULL,
	type bigint NOT NULL DEFAULT 2, applied bigint NOT NULL DEFAULT 0, total bigint NOT NULL DEFAULT 0,
	executed_at timestamptz NOT NULL, execution_time bigint NOT NULL, error text, error_stmt text,
	hash character varying NOT NULL, partial_hashes jsonb, operator_version character varying NOT NULL)`

// emptyDatabase creates a database of its own, so that the schema is public as
// in an installation.
func emptyDatabase(t *testing.T) *sql.DB {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Path != "/swellfin_test" {
		t.Fatal("migration tests require swellfin_test database")
	}

	admin := open(t, databaseURL)

	// The name is generated here, so it can be part of the statement.
	name := "migration_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	run(t, admin, "CREATE DATABASE "+name)
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop database: %v", err)
		}
	})

	parsed.Path = "/" + name

	return open(t, parsed.String())
}

func open(t *testing.T, databaseURL string) *sql.DB {
	t.Helper()

	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	return db
}

func run(t *testing.T, db *sql.DB, statement string, args ...any) {
	t.Helper()

	if _, err := db.ExecContext(t.Context(), statement, args...); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()

	var result int
	if err := db.QueryRowContext(t.Context(), query).Scan(&result); err != nil {
		t.Fatal(err)
	}

	return result
}

func names(t *testing.T) []string {
	t.Helper()

	result, err := fs.Glob(files.Files, "*.sql")
	if err != nil {
		t.Fatal(err)
	}

	slices.Sort(result)

	return result
}

func record(t *testing.T, db *sql.DB, table, version string, kind, applied, total int) {
	t.Helper()

	run(t, db, "INSERT INTO "+table+` (version, description, type, applied, total, executed_at, execution_time, error,
		error_stmt, hash, operator_version) VALUES ($1, '', $2, $3, $4, now(), 0, '', '', '', 'Atlas CLI v1.4.0')`,
		version, kind, applied, total)
}

// atlasDatabase has the first migrations applied as Atlas leaves them.
func atlasDatabase(t *testing.T, table string, applied int) *sql.DB {
	t.Helper()

	db := emptyDatabase(t)

	if schema, _, separate := strings.Cut(table, "."); separate {
		run(t, db, "CREATE SCHEMA "+schema)
	}

	run(t, db, "CREATE TABLE "+table+" "+atlasColumns)

	for _, name := range names(t)[:applied] {
		statements, err := files.Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}

		run(t, db, string(statements))

		version, _, _ := strings.Cut(name, "_")
		record(t, db, table, version, 2, 1, 1)
	}

	return db
}

func version(t *testing.T, index int) string {
	t.Helper()

	result, _, _ := strings.Cut(names(t)[index], "_")

	return result
}

func up(t *testing.T, db *sql.DB, want int) {
	t.Helper()

	applied, err := migrations.Up(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}

	if applied != want {
		t.Fatalf("applied %d migrations, want %d", applied, want)
	}
}

func pending(t *testing.T, db *sql.DB, want int) {
	t.Helper()

	all, err := migrations.Status(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}

	got := 0

	for _, migration := range all {
		if !migration.Applied {
			got++
		}
	}

	if len(all) != len(names(t)) || got != want {
		t.Fatalf("%d of %d migrations pending, want %d", got, len(all), want)
	}
}

func TestFreshDatabase(t *testing.T) {
	db := emptyDatabase(t)
	total := len(names(t))

	pending(t, db, total)

	if count(t, db, "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'") != 0 {
		t.Fatal("status changed an empty database")
	}

	up(t, db, total)
	up(t, db, 0)
	pending(t, db, 0)
}

func TestTakeOverFromAtlas(t *testing.T) {
	total := len(names(t))

	for name, test := range map[string]struct {
		table   string
		applied int
	}{
		"complete":            {"atlas_schema_revisions", total},
		"behind":              {"atlas_schema_revisions", total - 2},
		"in its own schema":   {"atlas_schema_revisions.atlas_schema_revisions", total - 2},
		"with a cloud record": {"atlas_schema_revisions", total - 1},
	} {
		t.Run(name, func(t *testing.T) {
			db := atlasDatabase(t, test.table, test.applied)
			if name == "with a cloud record" {
				record(t, db, test.table, ".atlas_cloud_identifier", 2, 0, 0)
			}

			history := count(t, db, "SELECT count(*) FROM "+test.table)
			run(t, db, `INSERT INTO workspaces (id, name, slug, created_at, updated_at)
				VALUES (gen_random_uuid(), 'Kept', 'kept', now(), now())`)

			// Looking must not change anything.
			pending(t, db, total-test.applied)

			if count(t, db, "SELECT count(*) FROM pg_tables WHERE tablename = 'goose_db_version'") != 0 {
				t.Fatal("status changed the database")
			}

			up(t, db, total-test.applied)
			up(t, db, 0)
			pending(t, db, 0)

			if count(t, db, "SELECT count(*) FROM workspaces WHERE slug = 'kept'") != 1 {
				t.Error("rows were lost")
			}

			if count(t, db, "SELECT count(*) FROM "+test.table) != history {
				t.Error("the history of Atlas changed")
			}
		})
	}
}

// A baseline stands for every migration before it.
func TestTakeOverFromABaseline(t *testing.T) {
	db := atlasDatabase(t, "atlas_schema_revisions", 3)
	run(t, db, "DELETE FROM atlas_schema_revisions")
	record(t, db, "atlas_schema_revisions", version(t, 2), 1, 0, 0)

	up(t, db, len(names(t))-3)
}

// An empty version table, left by a run that failed, does not hide Atlas.
func TestTakeOverWithAnEmptyVersionTable(t *testing.T) {
	db := atlasDatabase(t, "atlas_schema_revisions", len(names(t)))
	run(t, db, `CREATE TABLE goose_db_version (id integer PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY,
		version_id bigint NOT NULL, is_applied boolean NOT NULL, tstamp timestamp NOT NULL DEFAULT now())`)
	run(t, db, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, true)")

	up(t, db, 0)
	pending(t, db, 0)
}

func TestUnusableHistoryChangesNothing(t *testing.T) {
	const table = "atlas_schema_revisions"

	for name, damage := range map[string]func(*testing.T, *sql.DB){
		"incomplete": func(t *testing.T, db *sql.DB) {
			run(t, db, "UPDATE "+table+" SET total = 2 WHERE version = $1", version(t, 1))
		},
		"failed": func(t *testing.T, db *sql.DB) {
			run(t, db, "UPDATE "+table+" SET error = 'broken' WHERE version = $1", version(t, 1))
		},
		"gap": func(t *testing.T, db *sql.DB) {
			run(t, db, "DELETE FROM "+table+" WHERE version = $1", version(t, 1))
		},
		"newer database": func(t *testing.T, db *sql.DB) {
			record(t, db, table, strconv.Itoa(99999999999999), 2, 1, 1)
		},
		"no history": func(t *testing.T, db *sql.DB) {
			run(t, db, "DROP TABLE "+table)
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := atlasDatabase(t, table, 3)
			damage(t, db)

			tables := "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"
			before := count(t, db, tables)

			if _, err := migrations.Up(t.Context(), db); !errors.Is(err, migrations.ErrHistory) {
				t.Fatalf("up: %v", err)
			}

			if _, err := migrations.Status(t.Context(), db); !errors.Is(err, migrations.ErrHistory) {
				t.Fatalf("status: %v", err)
			}

			if count(t, db, tables) != before {
				t.Fatal("the database changed")
			}
		})
	}
}

func TestConcurrentRuns(t *testing.T) {
	db := atlasDatabase(t, "atlas_schema_revisions", len(names(t))-2)

	type result struct {
		applied int
		err     error
	}

	results := make(chan result, 4)

	for range cap(results) {
		go func() {
			applied, err := migrations.Up(t.Context(), db)
			results <- result{applied, err}
		}()
	}

	total := 0

	for range cap(results) {
		got := <-results
		if got.err != nil {
			t.Error(got.err)
		}

		total += got.applied
	}

	if total != 2 {
		t.Errorf("applied %d migrations, want 2", total)
	}
}
