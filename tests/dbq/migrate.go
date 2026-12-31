package dbq

import (
	"context"
	"database/sql"
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/migrations"
)

// Migrate applies the migrations to the schema the pool works in, which is
// empty.
func Migrate(ctx context.Context, t testing.TB, db *sql.DB) {
	t.Helper()

	if _, err := migrations.Up(ctx, db); err != nil {
		t.Fatal(err)
	}
}
