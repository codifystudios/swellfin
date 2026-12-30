// Package rollback lends a test a transaction that is rolled back when the test
// ends.
package rollback

import (
	"context"
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/database"
)

var errRollBack = errors.New("roll back")

// Session returns a session inside its own transaction on the store.
func Session(ctx context.Context, t testing.TB, store *database.Store) database.Session {
	t.Helper()

	sessions := make(chan database.Session)
	done := make(chan struct{})
	ended := make(chan error, 1)

	go func() {
		ended <- store.InTx(ctx, nil, func(tx database.Tx) error {
			sessions <- tx.Session
			<-done

			return errRollBack
		})
	}()

	select {
	case session := <-sessions:
		t.Cleanup(func() {
			close(done)

			// A canceled context has rolled the transaction back already.
			if err := <-ended; ctx.Err() == nil && err.Error() != errRollBack.Error() {
				t.Errorf("rollback failed: %v", err)
			}
		})

		return session
	case err := <-ended:
		t.Fatalf("begin test transaction: %v", err)

		return database.Session{}
	}
}
