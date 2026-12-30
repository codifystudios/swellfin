// Package faultdb opens a database whose audit writes a test can make fail.
// It sits below the ORM, so a test keeps working whichever library writes.
package faultdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/codify-studios/swellfin/internal/platform/database"
)

// AuditRow is an audit event about to be written.
type AuditRow struct {
	Action      string
	WorkspaceID uuid.UUID
	ResourceID  uuid.UUID
}

// Faults holds the rules of one database.
type Faults struct {
	mu    sync.Mutex
	rules []func(AuditRow) error
}

// FailAudit adds a rule. An error it returns is what the write fails with.
func (f *Faults) FailAudit(rule func(AuditRow) error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.rules = append(f.rules, rule)
}

// Open returns a store like database.Open, and the rules for it.
func Open(ctx context.Context, t testing.TB, url string) (*database.Store, *Faults) {
	t.Helper()

	db, faults := OpenDB(t, url)

	store, err := database.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	return store, faults
}

// OpenDB returns a plain pool and the rules for it.
func OpenDB(t testing.TB, url string) (*sql.DB, *Faults) {
	t.Helper()

	config, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal("invalid test database URL")
	}

	faults := &Faults{}

	return sql.OpenDB(connector{Connector: stdlib.GetConnector(*config), faults: faults}), faults
}

type connector struct {
	driver.Connector

	faults *Faults
}

func (c connector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}

	pgxConn, ok := conn.(*stdlib.Conn)
	if !ok {
		return nil, fmt.Errorf("unexpected connection %T", conn)
	}

	return faultConn{Conn: pgxConn, faults: c.faults}, nil
}

// faultConn keeps every method of the pgx connection and checks statements.
type faultConn struct {
	*stdlib.Conn

	faults *Faults
}

func (c faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.faults.check(query, args); err != nil {
		return nil, err
	}

	return c.Conn.QueryContext(ctx, query, args)
}

func (c faultConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.faults.check(query, args); err != nil {
		return nil, err
	}

	return c.Conn.ExecContext(ctx, query, args)
}

var auditInsert = regexp.MustCompile(`^INSERT INTO "audit_events" \(([^)]*)\)`)

func (f *Faults) check(query string, args []driver.NamedValue) error {
	match := auditInsert.FindStringSubmatch(query)
	if match == nil {
		return nil
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.rules) == 0 {
		return nil
	}

	columns := strings.Split(match[1], ",")
	if len(columns) != len(args) {
		// A rule that silently never applies would let a test pass for nothing.
		return fmt.Errorf("faultdb: cannot read the audit insert: %d columns, %d values", len(columns), len(args))
	}

	var row AuditRow

	for i, column := range columns {
		value := fmt.Sprint(args[i].Value)

		switch strings.Trim(strings.TrimSpace(column), `"`) {
		case "action":
			row.Action = value
		case "workspace_id":
			row.WorkspaceID, _ = uuid.Parse(value)
		case "resource_id":
			row.ResourceID, _ = uuid.Parse(value)
		}
	}

	for _, rule := range f.rules {
		if err := rule(row); err != nil {
			return err
		}
	}

	return nil
}
