package agents_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func TestAgentRevocationAuditRollback(t *testing.T) {
	f := newAgentFixture(t)

	response, connection := createAuthenticatedTestAgent(t, f)

	pendingID := createPendingTestCredential(
		t,
		f,
		response.Identity,
	)

	sessionID := setTestAgentSession(
		t,
		f,
		response.Identity.AgentID,
	)

	injectedErr := errors.New("injected audit failure")
	failAudit := true
	failures := 0

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failAudit && row.Action == string(audit.ActionAgentRevoked) {
			failures++
			return injectedErr
		}

		return nil
	})

	t.Log("injecting failure after credential revocation")

	result, err := f.service.RevokeAgent(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		response.Identity.AgentID,
	)

	if !errors.Is(err, agents.ErrUnavailable) {
		t.Fatalf("unexpected error: %v", err)
	}

	if failures != 1 {
		t.Fatal("expected exactly one injected failure")
	}

	if result.Identity.AgentID != uuid.Nil {
		t.Fatal("failed revocation returned an agent")
	}

	record, err := dbq.Get[model.Agent](f.ctx, f.store.Session().ORM, response.Identity.AgentID)
	if err != nil {
		t.Fatal(err)
	}

	if record.RevokedAt != nil ||
		record.SessionID == nil ||
		*record.SessionID != sessionID {
		t.Fatal("agent revocation was not rolled back")
	}

	active, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, response.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if active.State != model.CredentialStateActive ||
		active.RevokedAt != nil {
		t.Fatal("active credential revocation was not rolled back")
	}

	pending, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, pendingID)
	if err != nil {
		t.Fatal(err)
	}

	if pending.State != model.CredentialStatePending ||
		pending.RevokedAt != nil {
		t.Fatal("pending credential revocation was not rolled back")
	}

	count, err := dbq.Count[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND action IN ?", f.workspaceID, []any{string(audit.ActionAgentRevoked), string(audit.ActionAgentCredentialRevoked)}))
	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Fatal("revocation audit events were not rolled back")
	}

	err = f.guard.WithAuthenticatedAgent(
		f.ctx,
		connection,
		false,
		func(
			_ database.Tx,
			_ access.Authenticated,
		) error {
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("retrying revocation after rollback")

	failAudit = false

	result, err = f.service.RevokeAgent(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		response.Identity.AgentID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if result.RevokedAt == nil {
		t.Fatal("retry did not revoke agent")
	}

	requireAgentAuthenticationRejected(
		t,
		f,
		connection,
		false,
		agents.ErrAgentRevoked,
	)
}
