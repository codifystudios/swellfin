package workspaces_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/tests/dbq"
)

// A role lookup holds the row that grants the role until the transaction ends.
func TestRoleLocksTheGrantingRow(t *testing.T) {
	store := openTestDatabase(t)
	userID, workspaceID := createMember(t, store.Session().ORM)
	tokenID := uuid.New()
	hash := sha256.Sum256(tokenID[:])

	_, err := dbq.Create(t.Context(), store.Session().ORM, &model.ServiceToken{
		ID:          tokenID,
		WorkspaceID: workspaceID,
		Name:        "Lock Test",
		Role:        model.RoleAdmin,
		TokenHash:   hash[:],
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := dbq.DeleteByID[model.ServiceToken](context.Background(), store.Session().ORM, tokenID); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	for _, caller := range []struct {
		name  string
		who   principal.Principal
		query string
		id    uuid.UUID
	}{
		{"user", principal.User(userID), "SELECT 1 FROM workspace_memberships WHERE user_id = $1", userID},
		{"service", principal.Service(tokenID), "SELECT 1 FROM service_tokens WHERE id = $1", tokenID},
	} {
		for _, test := range []struct {
			name                     string
			lock                     workspaces.Lock
			blocksShare, blocksWrite bool
		}{
			{"none", workspaces.NoLock, false, false},
			{"share", workspaces.ShareLock, false, true},
			{"update", workspaces.UpdateLock, true, true},
		} {
			t.Run(caller.name+" "+test.name, func(t *testing.T) {
				err := store.InTx(t.Context(), nil, func(tx database.Tx) error {
					if _, err := workspaces.Role(t.Context(), tx.Session, caller.who, workspaceID, test.lock); err != nil {
						return err
					}

					// The pool is another transaction, which NOWAIT keeps from waiting.
					requireLocked(t, store, caller.query+" FOR SHARE NOWAIT", caller.id, test.blocksShare)
					requireLocked(t, store, caller.query+" FOR UPDATE NOWAIT", caller.id, test.blocksWrite)

					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func requireLocked(t *testing.T, store *database.Store, query string, id uuid.UUID, locked bool) {
	t.Helper()

	_, err := store.SQLDB().ExecContext(t.Context(), query, id)

	var refused *pgconn.PgError

	switch {
	case !locked && err != nil:
		t.Errorf("%s: %v", query, err)
	case locked && (!errors.As(err, &refused) || refused.Code != "55P03"):
		t.Errorf("%s: expected the row to be locked, got %v", query, err)
	}
}
