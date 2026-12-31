package auth_test

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/auth"

	_ "github.com/jackc/pgx/v5/stdlib"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func newSetupTestClient(
	t *testing.T,
) (context.Context, *database.Store, *faultdb.Faults) {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		45*time.Second,
	)
	t.Cleanup(cancel)

	parsedURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal("invalid test database URL")
	}

	if parsedURL.Scheme != "postgres" &&
		parsedURL.Scheme != "postgresql" {
		t.Fatal("expected PostgreSQL test database URL")
	}

	adminDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := adminDB.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	schemaName := "auth_test_" + strings.ReplaceAll(
		uuid.NewString(),
		"-",
		"",
	)

	// The schema name is generated internally using a UUID.
	if _, err := adminDB.ExecContext(
		ctx,
		"CREATE SCHEMA "+schemaName,
	); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cleanupCancel()

		if _, err := adminDB.ExecContext(
			cleanupCtx,
			"DROP SCHEMA "+schemaName+" CASCADE",
		); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
	})

	query := parsedURL.Query()
	query.Set("search_path", schemaName)

	parsedURL.RawQuery = query.Encode()

	store, faults := faultdb.Open(ctx, t, parsedURL.String())

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})

	db := store.SQLDB()

	// Verify isolation before creating or modifying any tables.
	var currentSchema string

	if err := db.QueryRowContext(
		ctx,
		"SELECT current_schema()",
	).Scan(&currentSchema); err != nil {
		t.Fatal(err)
	}

	if currentSchema != schemaName {
		t.Fatal("test database schema isolation failed")
	}

	dbq.Migrate(ctx, t, db)

	return ctx, store, faults
}

func testSetupInput() auth.SetupInput {
	return auth.SetupInput{
		Email:         "owner@example.test",
		DisplayName:   "Test Owner",
		Password:      "integration-test-password",
		WorkspaceName: "Test Workspace",
		WorkspaceSlug: "test-workspace",
	}
}

func requireSetupCounts(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	expected int,
) {
	t.Helper()

	tests := []struct {
		name  string
		count func(context.Context) (int, error)
	}{
		{
			name: "users",
			count: func(ctx context.Context) (int, error) {
				return dbq.Count[model.User](client.WithContext(ctx))
			},
		},
		{
			name: "workspaces",
			count: func(ctx context.Context) (int, error) {
				return dbq.Count[model.Workspace](client.WithContext(ctx))
			},
		},
		{
			name: "memberships",
			count: func(ctx context.Context) (int, error) {
				return dbq.Count[model.WorkspaceMembership](client.WithContext(ctx))
			},
		},
		{
			name: "audit events",
			count: func(ctx context.Context) (int, error) {
				return dbq.Count[model.AuditEvent](client.WithContext(ctx))
			},
		},
	}

	for _, test := range tests {
		count, err := test.count(ctx)
		if err != nil {
			t.Fatal(err)
		}

		if count != expected {
			t.Errorf(
				"expected %d %s, got %d",
				expected,
				test.name,
				count,
			)
		}
	}
}

func TestSetupAudit(t *testing.T) {
	t.Run("initializes workspace and records audit event", func(t *testing.T) {
		ctx, store, _ := newSetupTestClient(t)
		client := store.Session().ORM

		requestID := uuid.New()
		ctx = logging.WithRequestID(ctx, requestID)

		input := testSetupInput()

		if err := auth.Setup(ctx, store, input); err != nil {
			t.Fatal(err)
		}

		requireSetupCounts(t, ctx, client, 1)

		account, err := dbq.Only[model.User](client.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}

		workspace, err := dbq.Only[model.Workspace](client.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}

		membership, err := dbq.Only[model.WorkspaceMembership](client.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}

		if membership.UserID != account.ID ||
			membership.WorkspaceID != workspace.ID ||
			membership.Role != model.RoleOwner {
			t.Fatal("invalid initial workspace membership")
		}

		record, err := dbq.Only[model.AuditEvent](client.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}

		if record.Action != string(audit.ActionSetupCompleted) ||
			record.ActorType != model.ActorTypeSystem ||
			record.ActorID != nil ||
			record.WorkspaceID == nil ||
			*record.WorkspaceID != workspace.ID ||
			record.ResourceType != string(audit.ResourceUser) ||
			record.ResourceID == nil ||
			*record.ResourceID != account.ID ||
			record.Outcome != model.OutcomeSuccess ||
			record.RequestID == nil ||
			*record.RequestID != requestID ||
			record.CreatedAt.IsZero() {
			t.Fatal("unexpected setup audit event")
		}
	})

	t.Run("generates request ID when missing", func(t *testing.T) {
		ctx, store, _ := newSetupTestClient(t)
		client := store.Session().ORM

		if err := auth.Setup(
			ctx,
			store,
			testSetupInput(),
		); err != nil {
			t.Fatal(err)
		}

		record, err := dbq.Only[model.AuditEvent](client.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}

		if record.RequestID == nil ||
			*record.RequestID == uuid.Nil {
			t.Fatal("setup did not generate request ID")
		}
	})

	t.Run("rejects repeated initialization", func(t *testing.T) {
		ctx, store, _ := newSetupTestClient(t)
		client := store.Session().ORM

		input := testSetupInput()

		if err := auth.Setup(ctx, store, input); err != nil {
			t.Fatal(err)
		}

		input.Email = "another-owner@example.test"

		if err := auth.Setup(ctx, store, input); err == nil {
			t.Fatal("repeated initialization was accepted")
		}

		requireSetupCounts(t, ctx, client, 1)
	})

	t.Run("rolls back setup when audit fails", func(t *testing.T) {
		ctx, store, faults := newSetupTestClient(t)
		client := store.Session().ORM

		auditError := errors.New("audit unavailable")

		faults.FailAudit(func(_ faultdb.AuditRow) error {
			return auditError
		})

		err := auth.Setup(
			ctx,
			store,
			testSetupInput(),
		)

		if !errors.Is(err, auditError) {
			t.Fatalf(
				"expected audit failure, got %v",
				err,
			)
		}

		requireSetupCounts(t, ctx, client, 0)
	})

	t.Run("does not audit invalid setup", func(t *testing.T) {
		ctx, store, _ := newSetupTestClient(t)
		client := store.Session().ORM

		input := testSetupInput()
		input.Email = "invalid-email"

		if err := auth.Setup(ctx, store, input); err == nil {
			t.Fatal("invalid setup was accepted")
		}

		requireSetupCounts(t, ctx, client, 0)
	})
}
