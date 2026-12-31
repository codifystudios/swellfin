package agents_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func TestEnrollmentTokenConcurrentCreate(t *testing.T) {
	f := newAgentFixture(t)

	const requests = 8

	type response struct {
		result agents.CreateEnrollmentTokenResult
		err    error
	}

	start := make(chan struct{})
	responses := make(chan response, requests)

	t.Log("starting concurrent enrollment token requests")

	for range requests {
		go func() {
			<-start

			result, err := f.service.CreateEnrollmentToken(
				f.ctx,
				f.ownerID,
				f.workspaceID,
				f.targetID,
				0,
			)

			responses <- response{
				result: result,
				err:    err,
			}
		}()
	}

	close(start)

	ids := make(map[uuid.UUID]struct{}, requests)

	for range requests {
		response := <-responses

		if response.err != nil {
			t.Errorf(
				"concurrent token creation failed: %v",
				response.err,
			)

			continue
		}

		id := response.result.Metadata.ID

		if id == uuid.Nil {
			t.Error("missing token ID")
		}

		if _, exists := ids[id]; exists {
			t.Error("duplicate token ID")
		}

		ids[id] = struct{}{}
	}

	if t.Failed() {
		t.FailNow()
	}

	t.Log("verifying exactly one unrevoked token remains")

	records, err := dbq.All[model.AgentEnrollmentToken](f.store.Session().ORM.WithContext(f.ctx).Where("target_id = ?", f.targetID))
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != requests {
		t.Fatalf(
			"expected %d tokens, got %d",
			requests,
			len(records),
		)
	}

	active := 0
	revoked := 0

	for _, record := range records {
		if _, exists := ids[record.ID]; !exists {
			t.Fatal("unexpected persisted token")
		}

		if record.ConsumedAt != nil {
			t.Fatal("token was unexpectedly consumed")
		}

		if record.RevokedAt == nil {
			active++
		} else {
			revoked++
		}
	}

	if active != 1 || revoked != requests-1 {
		t.Fatalf(
			"expected 1 active and %d revoked tokens, got %d and %d",
			requests-1,
			active,
			revoked,
		)
	}

	t.Log("verifying committed audit history")

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenCreated,
		requests,
	)

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenRevoked,
		requests-1,
	)
}

func TestEnrollmentTokenAuditRollback(t *testing.T) {
	f := newAgentFixture(t)

	first, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	injectedErr := errors.New("injected audit persistence failure")

	failAction := audit.ActionAgentEnrollmentTokenCreated
	failures := 0

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failAction != "" && row.Action == string(failAction) {
			failures++
			return injectedErr
		}

		return nil
	})

	t.Log("failing audit persistence during token replacement")

	result, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.adminID,
		f.workspaceID,
		f.targetID,
		0,
	)

	if !errors.Is(err, agents.ErrUnavailable) {
		t.Fatalf("expected service unavailable, got %v", err)
	}

	if failures != 1 {
		t.Fatal("expected injected audit failure")
	}

	if errors.Is(err, injectedErr) {
		t.Fatal("internal audit error was exposed")
	}

	if result.Metadata.ID != uuid.Nil ||
		result.Token.Reveal() != "" {
		t.Fatal("failed transaction returned token data")
	}

	t.Log("verifying previous token remains unrevoked")

	requireOriginalTokenUnchanged(
		t,
		f,
		first.Metadata.ID,
	)

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenCreated,
		1,
	)

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenRevoked,
		0,
	)

	t.Log("failing audit persistence during token revocation")

	failAction = audit.ActionAgentEnrollmentTokenRevoked

	_, err = f.service.RevokeEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		first.Metadata.ID,
	)

	if !errors.Is(err, agents.ErrUnavailable) {
		t.Fatalf("expected service unavailable, got %v", err)
	}

	if failures != 2 {
		t.Fatal("expected second injected audit failure")
	}

	requireOriginalTokenUnchanged(
		t,
		f,
		first.Metadata.ID,
	)

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenRevoked,
		0,
	)

	t.Log("retrying replacement after restoring audit persistence")

	failAction = ""

	replacement, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.adminID,
		f.workspaceID,
		f.targetID,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	if replacement.Metadata.ID == first.Metadata.ID {
		t.Fatal("replacement reused original token")
	}

	previous, err := dbq.Get[model.AgentEnrollmentToken](f.ctx, f.store.Session().ORM, first.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.RevokedAt == nil {
		t.Fatal("original token was not revoked")
	}

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenCreated,
		2,
	)

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenRevoked,
		1,
	)
}

func requireOriginalTokenUnchanged(
	t *testing.T,
	f agentFixture,
	tokenID uuid.UUID,
) {
	t.Helper()

	records, err := dbq.All[model.AgentEnrollmentToken](f.store.Session().ORM.WithContext(f.ctx).Where("target_id = ?", f.targetID))
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf(
			"expected one token after rollback, got %d",
			len(records),
		)
	}

	record := records[0]

	if record.ID != tokenID ||
		record.RevokedAt != nil ||
		record.ConsumedAt != nil {
		t.Fatal("original token changed despite rollback")
	}
}

func requireTokenAuditCount(
	t *testing.T,
	f agentFixture,
	action audit.Action,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND action = ? AND resource_type = ?", f.workspaceID, string(action), string(audit.ResourceAgentEnrollmentToken)))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d audit events for %s, got %d",
			expected,
			action,
			count,
		)
	}
}
