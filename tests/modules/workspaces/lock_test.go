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
)

// A role lookup holds the row that grants the role until the transaction ends.
func TestRoleLocksTheGrantingRow(t *testing.T) {
	store := openTestDatabase(t)
	userID, workspaceID := createMember(t, store.Client)
	tokenID := uuid.New()
	hash := sha256.Sum256(tokenID[:])

	_, err := store.Client.ServiceToken.Create().
		SetID(tokenID).
		SetWorkspaceID(workspaceID).
		SetName("Lock Test").
		SetRole(model.RoleAdmin).
		SetTokenHash(hash[:]).
		SetExpiresAt(time.Now().Add(time.Hour)).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := store.Client.ServiceToken.DeleteOneID(tokenID).Exec(context.Background()); err != nil {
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
