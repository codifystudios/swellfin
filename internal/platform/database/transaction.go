package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/database/ent"
)

// Session reads and writes through Ent or GORM, on the pool or inside one
// transaction. Ent goes away with #65. Start every GORM query with
// ORM.WithContext(ctx).
type Session struct {
	Ent *ent.Client
	ORM *gorm.DB
}

// Tx is a session inside a transaction, which SQL reaches too.
type Tx struct {
	Session

	SQL *sql.Tx
}

// Session works on the pool, outside any transaction.
func (s *Store) Session() Session {
	return Session{Ent: s.Client, ORM: s.orm}
}

// txDriver lets Ent work inside a transaction it did not open.
type txDriver struct {
	dialect.Driver
}

// Tx joins the running transaction: Ent wraps some writes in one of its own.
func (d *txDriver) Tx(ctx context.Context) (dialect.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return dialect.NopTx(d), nil
}

// Close leaves the transaction to InTx.
func (d *txDriver) Close() error {
	return nil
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

	client := ent.NewClient(ent.Driver(&txDriver{
		Driver: entsql.NewDriver(dialect.Postgres, entsql.Conn{ExecQuerier: tx}),
	}))

	if err = fn(Tx{Session: Session{Ent: client, ORM: orm}, SQL: tx}); err != nil {
		return err
	}

	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}

	committed = true

	return nil
}
