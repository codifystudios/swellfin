package database_test

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func openTransactionTest(t *testing.T) (context.Context, *database.Store) {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Path != "/swellfin_test" {
		t.Fatal("transaction tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	return ctx, store
}

// writeThreeWays creates one workspace each through dbq, GORM and SQL, and
// checks that each of them sees the rows of the others.
func writeThreeWays(ctx context.Context, t *testing.T, store *database.Store, tx database.Tx, ids [3]uuid.UUID) {
	t.Helper()

	if _, err := dbq.Create(ctx, tx.ORM, &model.Workspace{
		ID:   ids[0],
		Name: "Helper",
		Slug: "tx-" + ids[0].String(),
	}); err != nil {
		t.Fatal(err)
	}

	// WithContext must keep GORM inside the transaction.
	orm := tx.ORM.WithContext(ctx)
	if err := orm.Create(&model.Workspace{ID: ids[1], Name: "GORM", Slug: "tx-" + ids[1].String()}).Error; err != nil {
		t.Fatal(err)
	}

	if _, err := tx.SQL.ExecContext(ctx,
		"INSERT INTO workspaces (id, name, slug, created_at, updated_at) VALUES ($1, 'SQL', $2, now(), now())",
		ids[2], "tx-"+ids[2].String(),
	); err != nil {
		t.Fatal(err)
	}

	var bySQL int

	if err := tx.SQL.QueryRowContext(ctx,
		"SELECT count(*) FROM workspaces WHERE id IN ($1, $2, $3)", ids[0], ids[1], ids[2],
	).Scan(&bySQL); err != nil {
		t.Fatal(err)
	}

	var byORM int64

	if err := tx.ORM.WithContext(ctx).Model(&model.Workspace{}).Where("id IN ?", ids[:]).Count(&byORM).Error; err != nil {
		t.Fatal(err)
	}

	byID := 0

	for _, id := range ids {
		if _, err := dbq.Get[model.Workspace](ctx, tx.ORM, id); err == nil {
			byID++
		}
	}

	if bySQL != 3 || byORM != 3 || byID != 3 {
		t.Fatalf("inside the transaction: SQL %d, GORM %d, by ID %d", bySQL, byORM, byID)
	}

	// The pool is another connection, also for GORM.
	requireWorkspaces(ctx, t, store, ids, 0)
}

func requireWorkspaces(ctx context.Context, t *testing.T, store *database.Store, ids [3]uuid.UUID, want int64) {
	t.Helper()

	var count int64

	err := store.Session().ORM.WithContext(ctx).Model(&model.Workspace{}).Where("id IN ?", ids[:]).Count(&count).Error
	if err != nil || count != want {
		t.Fatalf("on the pool: %d workspaces, want %d (%v)", count, want, err)
	}
}

func TestInTx(t *testing.T) {
	ctx, store := openTransactionTest(t)
	failure := errors.New("transaction failure")

	for name, test := range map[string]struct {
		result error
		stored int64
	}{
		"commits":    {stored: 3},
		"rolls back": {result: failure},
	} {
		t.Run(name, func(t *testing.T) {
			ids := [3]uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
			t.Cleanup(func() {
				for _, id := range ids {
					if err := dbq.DeleteByID[model.Workspace](context.Background(), store.Session().ORM, id); err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
						t.Errorf("cleanup failed: %v", err)
					}
				}
			})

			err := store.InTx(ctx, nil, func(tx database.Tx) error {
				writeThreeWays(ctx, t, store, tx, ids)

				return test.result
			})
			if !errors.Is(err, test.result) {
				t.Fatalf("got %v", err)
			}

			requireWorkspaces(ctx, t, store, ids, test.stored)
		})
	}
}

func TestInTxRollsBackOnPanic(t *testing.T) {
	ctx, store := openTransactionTest(t)
	ids := [3]uuid.UUID{uuid.New(), uuid.New(), uuid.New()}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("panic was swallowed")
			}
		}()

		_ = store.InTx(ctx, nil, func(tx database.Tx) error {
			writeThreeWays(ctx, t, store, tx, ids)
			panic("callback")
		})
	}()

	requireWorkspaces(ctx, t, store, ids, 0)
}

func TestInTxOptionsAndCommitFailure(t *testing.T) {
	ctx, store := openTransactionTest(t)

	err := store.InTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx database.Tx) error {
		var level string

		if err := tx.ORM.WithContext(ctx).Raw("SHOW transaction_isolation").Scan(&level).Error; err != nil {
			return err
		}

		if level != "serializable" {
			t.Errorf("isolation: %s", level)
		}

		// A failed statement aborts the transaction, so the commit fails too.
		_ = tx.ORM.WithContext(ctx).Exec("SELECT 1 / 0").Error

		return nil
	})
	if err == nil {
		t.Fatal("commit of an aborted transaction succeeded")
	}
}
