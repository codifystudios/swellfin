package agents_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestAgentEnrollmentRejections(t *testing.T) {
	f := newAgentFixture(t)

	_, request := newEnrollmentRequest(t)

	token := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)

	t.Log("rejecting malformed and unknown enrollment tokens")

	requireRejectedEnrollment(
		t,
		f,
		"invalid-token",
		request,
		agents.ErrInvalidEnrollmentToken,
	)

	unknownToken, _ := security.GenerateEnrollmentToken()

	requireRejectedEnrollment(
		t,
		f,
		unknownToken.Reveal(),
		request,
		agents.ErrInvalidEnrollmentToken,
	)

	t.Log("rejecting unsupported protocol version")

	invalidVersion := request
	invalidVersion.SupportedVersions = []protocol.Version{65535}

	requireRejectedEnrollment(
		t,
		f,
		token.Token.Reveal(),
		invalidVersion,
		agents.ErrInvalidInput,
	)

	t.Log("rejecting malformed CSR")

	invalidCSR := request
	invalidCSR.CSR = []byte("malformed certificate request")

	requireRejectedEnrollment(
		t,
		f,
		token.Token.Reveal(),
		invalidCSR,
		agents.ErrInvalidCredential,
	)

	t.Log("rejecting revoked enrollment token")

	_, err := f.service.RevokeEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		token.Metadata.ID,
	)
	if err != nil {
		t.Fatal(err)
	}

	requireRejectedEnrollment(
		t,
		f,
		token.Token.Reveal(),
		request,
		agents.ErrInvalidEnrollmentToken,
	)

	t.Log("rejecting expired enrollment token")

	expiring := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		time.Minute,
	)

	f.guard.Now = func() time.Time {
		return expiring.Metadata.ExpiresAt
	}

	requireRejectedEnrollment(
		t,
		f,
		expiring.Token.Reveal(),
		request,
		agents.ErrInvalidEnrollmentToken,
	)

	f.guard.Now = time.Now

	t.Log("rejecting enrollment after issuer role downgrade")

	adminToken := createTestEnrollmentToken(
		t,
		f,
		f.adminID,
		f.workspaceID,
		f.targetID,
		0,
	)

	err = f.store.Session().ORM.WithContext(f.ctx).Model(&model.WorkspaceMembership{}).
		Where("user_id = ? AND workspace_id = ?", f.adminID, f.workspaceID).
		Updates(map[string]any{"role": model.RoleMember}).Error
	if err != nil {
		t.Fatal(err)
	}

	requireRejectedEnrollment(
		t,
		f,
		adminToken.Token.Reveal(),
		request,
		agents.ErrInvalidEnrollmentToken,
	)

	t.Log("rejecting enrollment for an archived target")

	archivedToken := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)

	err = dbq.Set[model.DeploymentTarget](f.ctx, f.store.Session().ORM, f.targetID, map[string]any{
		"archived_at": time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}

	requireRejectedEnrollment(
		t,
		f,
		archivedToken.Token.Reveal(),
		request,
		agents.ErrInvalidEnrollmentToken,
	)

	t.Log("verifying rejected enrollments persisted no agent")

	count, err := dbq.Count[model.Agent](f.store.Session().ORM.WithContext(f.ctx).Where("target_id = ?", f.targetID))
	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Fatal("rejected enrollment persisted an agent")
	}

	count, err = dbq.Count[model.AgentEnrollmentToken](f.store.Session().ORM.WithContext(f.ctx).Where("target_id = ? AND consumed_at IS NOT NULL", f.targetID))
	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Fatal("rejected enrollment consumed a token")
	}

	requireTokenAuditCount(
		t,
		f,
		audit.ActionAgentEnrollmentTokenConsumed,
		0,
	)
}

func TestAgentEnrollmentPublicKeyReuse(t *testing.T) {
	f := newAgentFixture(t)

	_, request := newEnrollmentRequest(t)

	first := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)

	_, err := f.service.Enroll(
		f.ctx,
		first.Token.Reveal(),
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	second := createTestEnrollmentToken(
		t,
		f,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
		0,
	)

	t.Log("rejecting public key reuse across workspaces")

	requireRejectedEnrollment(
		t,
		f,
		second.Token.Reveal(),
		request,
		agents.ErrInvalidCredential,
	)

	t.Log("enrolling independent agent with a fresh key")

	_, freshRequest := newEnrollmentRequest(t)

	response, err := f.service.Enroll(
		f.ctx,
		second.Token.Reveal(),
		freshRequest,
	)
	if err != nil {
		t.Fatal(err)
	}

	if response.Identity.WorkspaceID != f.foreignWorkspaceID ||
		response.Identity.TargetID != f.foreignTargetID {
		t.Fatal("agent identity escaped target scope")
	}
}

func requireRejectedEnrollment(
	t *testing.T,
	f agentFixture,
	rawToken string,
	request protocol.EnrollmentRequest,
	expectedErr error,
) {
	t.Helper()

	response, err := f.service.Enroll(
		f.ctx,
		rawToken,
		request,
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected %v, got %v",
			expectedErr,
			err,
		)
	}

	if response.Identity.AgentID != uuid.Nil ||
		response.Credential.ID != uuid.Nil ||
		len(response.Credential.CertificateChain) != 0 {
		t.Fatal("rejected enrollment returned credentials")
	}
}
