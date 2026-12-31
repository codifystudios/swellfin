package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"gorm.io/gorm"
)

// Session reads and writes through GORM, on the pool or inside one
// transaction. Start every query with ORM.WithContext(ctx).
type Session struct {
	ORM *gorm.DB
}

// Tx is a session inside a transaction, which SQL reaches too.
type Tx struct {
	Session

	SQL *sql.Tx
}

// Session works on the pool, outside any transaction.
func (s *Store) Session() Session {
	return Session{ORM: s.orm}
}

// InTx runs fn in one transaction and commits when it returns nil. A nil opts
// keeps the isolation of the database.
//
// fn must not commit, roll back or open another transaction, and must not use
// the store: its pool does not see what the transaction has written.
func (s *Store) InTx(ctx context.Context, opts *sql.TxOptions, fn func(Tx) error) (err error) {
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}

	committed := false

	defer func() {
		if committed {
			return
		}

		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback transaction: %w", rollbackErr))
		}
	}()

	// A session with its own statement, so that the pool of the shared handle
	// stays as it is.
	orm := s.orm.Session(&gorm.Session{NewDB: true, Context: ctx})
	orm.Statement.ConnPool = tx

	if err = fn(Tx{Session: Session{ORM: orm}, SQL: tx}); err != nil {
		return err
	}

	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}

	committed = true

	return nil
}
