package agents_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func TestAgentRotationPublicKeyIsolation(t *testing.T) {
	f := newAgentFixture(t)

	_, connection := createAuthenticatedTestAgent(t, f)

	session := helloTestAgent(t, f, connection)

	token := createTestEnrollmentToken(
		t,
		f,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
		agents.DefaultEnrollmentTokenTTL,
	)

	_, foreignRequest := newEnrollmentRequest(t)

	_, err := f.service.Enroll(
		f.ctx,
		token.Token.Reveal(),
		foreignRequest,
	)
	if err != nil {
		t.Fatal(err)
	}

	requireRotationRejected(
		t,
		f,
		connection,
		protocol.RotateCredentialRequest{
			Session: testSessionRef(session),
			CSR:     foreignRequest.CSR,
		},
		agents.ErrInvalidCredential,
	)
}

func TestAgentRotationConcurrent(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(t, f)

	session := helloTestAgent(t, f, connection)

	_, first := newEnrollmentRequest(t)
	_, second := newEnrollmentRequest(t)

	requests := []protocol.RotateCredentialRequest{
		{
			Session: testSessionRef(session),
			CSR:     first.CSR,
		},
		{
			Session: testSessionRef(session),
			CSR:     second.CSR,
		},
	}

	const workers = 8

	type rotationResult struct {
		response protocol.RotateCredentialResponse
		err      error
	}

	results := make(chan rotationResult, workers)
	start := make(chan struct{})

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		request := requests[i%len(requests)]

		wg.Add(1)

		go func(request protocol.RotateCredentialRequest) {
			defer wg.Done()

			<-start

			response, err := f.service.RotateCredential(
				f.ctx,
				connection,
				request,
			)

			results <- rotationResult{
				response: response,
				err:      err,
			}
		}(request)
	}

	close(start)

	wg.Wait()
	close(results)

	var credentialID uuid.UUID

	var succeeded int
	var rejected int

	for result := range results {
		switch {
		case result.err == nil:
			succeeded++

			if result.response.Credential.ID == uuid.Nil {
				t.Fatal("rotation returned empty credential ID")
			}

			if credentialID == uuid.Nil {
				credentialID = result.response.Credential.ID
			}

			if result.response.Credential.ID != credentialID {
				t.Fatal("concurrent rotation issued multiple credentials")
			}

		case errors.Is(
			result.err,
			agents.ErrCredentialRotationPending,
		):
			rejected++

		default:
			t.Fatalf("unexpected rotation error: %v", result.err)
		}
	}

	if succeeded != workers/2 || rejected != workers/2 {
		t.Fatalf(
			"unexpected rotation results: %d successful, %d rejected",
			succeeded,
			rejected,
		)
	}

	count, err := dbq.Count[model.AgentCredential](f.store.Session().ORM.WithContext(f.ctx).Where("agent_id = ? AND state = ?", enrollment.Identity.AgentID, model.CredentialStatePending))
	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Fatalf("expected one pending credential, got %d", count)
	}

	auditCount, err := dbq.Count[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND resource_id = ? AND action = ?", f.workspaceID, credentialID, string(audit.ActionAgentCredentialIssued)))
	if err != nil {
		t.Fatal(err)
	}

	if auditCount != 1 {
		t.Fatal("concurrent rotation produced duplicate audit events")
	}
}

func TestAgentRotationAuditRollback(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(t, f)

	session := helloTestAgent(t, f, connection)

	_, nextRequest := newEnrollmentRequest(t)

	request := protocol.RotateCredentialRequest{
		Session: testSessionRef(session),
		CSR:     nextRequest.CSR,
	}

	injectedErr := errors.New("injected rotation audit failure")
	failAudit := true
	failures := 0

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failAudit && row.Action == string(audit.ActionAgentCredentialIssued) {
			failures++
			return injectedErr
		}

		return nil
	})

	t.Log("injecting failure after storing pending credential")

	requireRotationRejected(
		t,
		f,
		connection,
		request,
		agents.ErrUnavailable,
	)

	if failures != 1 {
		t.Fatal("expected exactly one injected audit failure")
	}

	count, err := dbq.Count[model.AgentCredential](f.store.Session().ORM.WithContext(f.ctx).Where("agent_id = ?", enrollment.Identity.AgentID))
	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Fatal("pending credential was not rolled back")
	}

	active, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, enrollment.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if active.State != model.CredentialStateActive ||
		active.RevokedAt != nil {
		t.Fatal("existing credential state changed")
	}

	t.Log("retrying rotation with the same CSR")

	failAudit = false

	response, err := f.service.RotateCredential(
		f.ctx,
		connection,
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	if response.Credential.ID == uuid.Nil {
		t.Fatal("rotation retry returned no credential")
	}
}
