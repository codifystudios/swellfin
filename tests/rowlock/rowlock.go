// Package rowlock holds a row while an operation runs, so that a test sees what
// the operation waits for.
package rowlock

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Contention describes who holds the row and what the operation must wait with.
type Contention struct {
	// Hold locks the row with the ID as its only argument.
	Hold string
	// Waiting is a LIKE pattern of the statement that has to wait for the row.
	Waiting string
	// Change is applied to the held row before it is released, if not empty.
	Change string
}

// Run takes the row, starts the operation, waits until it is blocked in the
// expected statement, releases the row and returns what the operation returned.
func Run(t testing.TB, db *sql.DB, c Contention, id uuid.UUID, operation func() error) error {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()

	// Tests of other packages wait for locks in the same database: only what
	// this transaction blocks counts.
	var pid int
	if err := holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}

	if _, err := holder.ExecContext(ctx, c.Hold, id); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)

	go func() { done <- operation() }()

	for waiting := false; !waiting; {
		select {
		case err := <-done:
			t.Fatalf("finished without waiting in %q: %v", c.Waiting, err)
		case <-time.After(10 * time.Millisecond):
		}

		err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE query LIKE $1 AND $2 = ANY (pg_blocking_pids(pid)))`, c.Waiting, pid).
			Scan(&waiting)
		if err != nil {
			t.Fatalf("nothing waits in %q: %v", c.Waiting, err)
		}
	}

	if c.Change != "" {
		if _, err := holder.ExecContext(ctx, c.Change, id); err != nil {
			t.Fatal(err)
		}
	}

	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}

	return <-done
}
