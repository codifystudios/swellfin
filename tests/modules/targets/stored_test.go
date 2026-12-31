package targets_test

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

// create adds a target over the API and returns it with its path.
func create(t *testing.T, f *apitest.Env) (targets.Summary, string) {
	t.Helper()

	created := apitest.Decode[targets.Summary](t,
		f.Call(t, f.OwnerID, http.MethodPost, f.Base()+"/targets", newTarget, http.StatusCreated, ""))

	return created, f.Base() + "/targets/" + created.ID
}

// A change answers with the target as it is stored.
func TestTargetChangesReturnTheStoredTarget(t *testing.T) {
	f := newEnv(t)
	created, item := create(t, f)

	change := func(method, path, body string) targets.Summary {
		t.Helper()

		answer := f.Call(t, f.OwnerID, method, path, body, http.StatusOK, "")
		stored := f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusOK, "")

		if string(answer) != string(stored) {
			t.Fatalf("%s %s answered %s, stored is %s", method, path, answer, stored)
		}

		return apitest.Decode[targets.Summary](t, answer)
	}

	described := change(http.MethodPut, item, `{"name":"Host","slug":"host","description":"edge"}`)
	cleared := change(http.MethodPut, item, `{"name":"Host","slug":"host","description":""}`)

	if described.Description != "edge" || cleared.Description != "" {
		t.Fatalf("descriptions %q, then %q", described.Description, cleared.Description)
	}

	if !cleared.UpdatedAt.After(described.UpdatedAt) || !described.UpdatedAt.After(created.UpdatedAt) {
		t.Errorf("updated at %v, %v, %v", created.UpdatedAt, described.UpdatedAt, cleared.UpdatedAt)
	}

	if archived := change(http.MethodPost, item+"/archive", ""); archived.ArchivedAt == nil {
		t.Error("target was not archived")
	}

	if restored := change(http.MethodPost, item+"/restore", ""); restored.ArchivedAt != nil {
		t.Error("target was not restored")
	}
}

// Archiving revokes an open enrollment token, or nothing happens at all.
func TestTargetArchiveIsAtomicWithTokenRevocation(t *testing.T) {
	f := newEnv(t)
	created, item := create(t, f)
	token := enrollmentToken(t, f, uuid.MustParse(created.ID))

	fail := true
	f.Faults.FailAudit(func(row faultdb.AuditRow) error {
		if fail && row.Action == "target.archived" {
			return errors.New("audit persistence failed")
		}

		return nil
	})

	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusInternalServerError, "internal_error")

	stored, err := dbq.Get[model.AgentEnrollmentToken](t.Context(), f.Store.Session().ORM, token.ID)
	if err != nil || stored.RevokedAt != nil {
		t.Fatalf("token after a failed archive: %v, %v", stored.RevokedAt, err)
	}

	fail = false

	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")

	stored, err = dbq.Get[model.AgentEnrollmentToken](t.Context(), f.Store.Session().ORM, token.ID)
	if err != nil || stored.RevokedAt == nil {
		t.Fatalf("token after the archive: %v, %v", stored.RevokedAt, err)
	}
}

// Binding holds the target row, so that it cannot be archived meanwhile.
func TestLockForBindingLocksTheTarget(t *testing.T) {
	f := newEnv(t)
	created, _ := create(t, f)
	targetID := uuid.MustParse(created.ID)

	err := f.Store.InTx(t.Context(), nil, func(tx database.Tx) error {
		if err := targets.LockForBinding(t.Context(), tx.Session, f.WorkspaceID, targetID); err != nil {
			return err
		}

		// The pool is another transaction, which NOWAIT keeps from waiting.
		_, err := f.Store.SQLDB().ExecContext(t.Context(),
			"SELECT 1 FROM deployment_targets WHERE id = $1 FOR UPDATE NOWAIT", targetID)

		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != "55P03" {
			t.Errorf("expected the target to be locked, got %v", err)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func enrollmentToken(t *testing.T, f *apitest.Env, targetID uuid.UUID) *model.AgentEnrollmentToken {
	t.Helper()

	hash := sha256.Sum256(targetID[:])

	token, err := dbq.Create(t.Context(), f.Store.Session().ORM, &model.AgentEnrollmentToken{
		TargetID:  targetID,
		CreatedBy: f.OwnerID,
		TokenHash: hash[:],
		ExpiresAt: time.Now().Add(5 * time.Minute),
		ID:        uuid.New(),
	})
	if err != nil {
		t.Fatal(err)
	}

	return token
}
