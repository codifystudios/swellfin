// Package migrations applies the SQL migrations of the application schema with
// goose.
package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"

	"github.com/pressly/goose/v3"
	goosedb "github.com/pressly/goose/v3/database"

	files "github.com/codify-studios/swellfin/db/migrations"
)

// One migration run at a time, including the takeover before it.
const lockKey int64 = 0x7377656c6c66696e

const versionTable = "goose_db_version"

// Migration is one migration and whether the database has it.
type Migration struct {
	Version int64
	Name    string
	Applied bool
}

// querier is what reading the history needs of a connection or transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Up applies the pending migrations and returns how many there were. A database
// that Atlas migrated is taken over first.
func Up(ctx context.Context, db *sql.DB) (applied int, err error) {
	provider, err := newProvider(db)
	if err != nil {
		return 0, err
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()

	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockKey); err != nil {
		return 0, fmt.Errorf("lock migrations: %w", err)
	}
	defer func() {
		// The connection returns to the pool, so the lock has to go.
		_, unlockErr := conn.ExecContext(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", lockKey)
		err = errors.Join(err, unlockErr)
	}()

	if err := takeOver(ctx, conn, versions(provider)); err != nil {
		return 0, err
	}

	results, err := provider.Up(ctx)
	if err != nil {
		return 0, err
	}

	return len(results), nil
}

// Status lists the migrations without changing the database.
func Status(ctx context.Context, db *sql.DB) ([]Migration, error) {
	provider, err := newProvider(db)
	if err != nil {
		return nil, err
	}

	applied, err := gooseHistory(ctx, db)
	if err != nil {
		return nil, err
	}

	if len(applied) == 0 {
		if applied, err = atlasHistory(ctx, db, versions(provider)); err != nil {
			return nil, err
		}
	}

	has := make(map[int64]bool, len(applied))
	for _, version := range applied {
		has[version] = true
	}

	var result []Migration

	for _, source := range provider.ListSources() {
		result = append(result, Migration{
			Version: source.Version,
			Name:    path.Base(source.Path),
			Applied: has[source.Version],
		})
	}

	return result, nil
}

func newProvider(db *sql.DB) (*goose.Provider, error) {
	return goose.NewProvider(goose.DialectPostgres, db, files.Files, goose.WithDisableGlobalRegistry(true))
}

// versions are the embedded migrations, oldest first.
func versions(provider *goose.Provider) []int64 {
	sources := provider.ListSources()

	result := make([]int64, len(sources))
	for i, source := range sources {
		result[i] = source.Version
	}

	return result
}

func exists(ctx context.Context, db querier, table string) (bool, error) {
	var found bool

	err := db.QueryRowContext(ctx, "SELECT to_regclass($1) IS NOT NULL", table).Scan(&found)

	return found, err
}

// gooseHistory returns the versions goose has recorded as applied.
func gooseHistory(ctx context.Context, db querier) (applied []int64, err error) {
	found, err := exists(ctx, db, versionTable)
	if err != nil || !found {
		return nil, err
	}

	rows, err := db.QueryContext(ctx,
		"SELECT version_id FROM goose_db_version WHERE is_applied AND version_id > 0 ORDER BY version_id")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()

	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			return nil, err
		}

		applied = append(applied, version)
	}

	return applied, rows.Err()
}

// takeOver records what Atlas applied as applied by goose, in one transaction.
// The history of Atlas stays as it is.
func takeOver(ctx context.Context, conn *sql.Conn, known []int64) (err error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, rollbackErr)
		}
	}()

	recorded, err := gooseHistory(ctx, tx)
	if err != nil || len(recorded) > 0 {
		return err
	}

	applied, err := atlasHistory(ctx, tx, known)
	if err != nil || len(applied) == 0 {
		return err
	}

	store, err := goosedb.NewStore(goosedb.DialectPostgres, versionTable)
	if err != nil {
		return err
	}

	// A failed or read-only run of goose may have left the empty table.
	found, err := exists(ctx, tx, versionTable)
	if err != nil {
		return err
	}

	if !found {
		if err := store.CreateVersionTable(ctx, tx); err != nil {
			return err
		}

		applied = append([]int64{0}, applied...)
	}

	for _, version := range applied {
		if err := store.Insert(ctx, tx, goosedb.InsertRequest{Version: version}); err != nil {
			return err
		}
	}

	return tx.Commit()
}
