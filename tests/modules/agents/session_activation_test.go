package agents_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func TestAgentSessionCredentialActivation(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, activeConnection := createAuthenticatedTestAgent(t, f)

	first := helloTestAgent(t, f, activeConnection)

	pendingID, pendingConnection := createTestPendingConnection(
		t,
		f,
		enrollment.Identity,
	)

	t.Log("rejecting regular operations with pending credentials")

	requireHeartbeatRejected(
		t,
		f,
		pendingConnection,
		testSessionRef(first),
		agents.ErrInvalidCredential,
	)

	t.Log("activating pending credential through hello")

	second := helloTestAgent(t, f, pendingConnection)

	if second.SessionID == first.SessionID ||
		second.Identity != first.Identity {
		t.Fatal("unexpected activated session identity")
	}

	previous, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, enrollment.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.State != model.CredentialStateRevoked ||
		previous.RevokedAt == nil {
		t.Fatal("previous credential was not revoked")
	}

	current, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, pendingID)
	if err != nil {
		t.Fatal(err)
	}

	if current.State != model.CredentialStateActive ||
		current.ActivatedAt == nil ||
		current.RevokedAt != nil {
		t.Fatal("pending credential was not activated")
	}

	if !previous.RevokedAt.Equal(*current.ActivatedAt) {
		t.Fatal("credential transition was not synchronized")
	}

	t.Log("rejecting previous credential and session")

	requireHeartbeatRejected(
		t,
		f,
		activeConnection,
		testSessionRef(first),
		agents.ErrInvalidCredential,
	)

	requireHeartbeatRejected(
		t,
		f,
		pendingConnection,
		testSessionRef(first),
		agents.ErrInvalidSession,
	)

	t.Log("accepting replacement credential and new session")

	_, err = f.service.Heartbeat(
		f.ctx,
		pendingConnection,
		protocol.HeartbeatRequest{
			Session: testSessionRef(second),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("rejecting reconnect with revoked credential")

	_, err = f.service.Hello(
		f.ctx,
		activeConnection,
		protocol.HelloRequest{
			SupportedVersions: protocol.SupportedVersions(),
			AgentVersion:      "test",
		},
	)

	if !errors.Is(err, agents.ErrInvalidCredential) {
		t.Fatalf("unexpected hello error: %v", err)
	}
}

func TestAgentSessionActivationRollback(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, activeConnection := createAuthenticatedTestAgent(t, f)

	first := helloTestAgent(t, f, activeConnection)

	pendingID, pendingConnection := createTestPendingConnection(
		t,
		f,
		enrollment.Identity,
	)

	injectedErr := errors.New("injected activation audit failure")
	failAudit := true
	failures := 0

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failAudit && row.Action == string(audit.ActionAgentCredentialActivated) {
			failures++
			return injectedErr
		}

		return nil
	})

	t.Log("injecting credential activation audit failure")

	result, err := f.service.Hello(
		f.ctx,
		pendingConnection,
		protocol.HelloRequest{
			SupportedVersions: protocol.SupportedVersions(),
			AgentVersion:      "test",
		},
	)

	if !errors.Is(err, agents.ErrUnavailable) {
		t.Fatalf("unexpected activation error: %v", err)
	}

	if failures != 1 || result.SessionID != uuid.Nil {
		t.Fatal("unexpected failed activation response")
	}

	previous, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, enrollment.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.State != model.CredentialStateActive ||
		previous.RevokedAt != nil {
		t.Fatal("previous credential was not restored")
	}

	pending, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, pendingID)
	if err != nil {
		t.Fatal(err)
	}

	if pending.State != model.CredentialStatePending ||
		pending.ActivatedAt != nil {
		t.Fatal("pending credential activation was not rolled back")
	}

	t.Log("verifying existing session remains usable")

	_, err = f.service.Heartbeat(
		f.ctx,
		activeConnection,
		protocol.HeartbeatRequest{
			Session: testSessionRef(first),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("retrying pending credential activation")

	failAudit = false

	second := helloTestAgent(t, f, pendingConnection)

	if second.SessionID == first.SessionID {
		t.Fatal("successful activation reused previous session")
	}
}
