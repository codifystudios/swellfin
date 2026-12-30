package model_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func openStore(t *testing.T) *database.Store {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Path != "/swellfin_test" {
		t.Fatal("model tests require the swellfin_test database")
	}

	store, err := database.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	return store
}

func randomBytes(t *testing.T) []byte {
	t.Helper()

	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	return data
}

// rows holds one row of every model.
type rows struct {
	user       model.User
	workspace  model.Workspace
	membership model.WorkspaceMembership
	token      model.ServiceToken
	project    model.Project
	env        model.Environment
	target     model.DeploymentTarget
	agent      model.Agent
	credential model.AgentCredential
	enrollment model.AgentEnrollmentToken
	command    model.AgentCommand
	secret     model.Secret
	version    model.SecretVersion
	event      model.AuditEvent
	operation  model.Operation
}

// createRows writes every model through GORM.
func createRows(t *testing.T, tx *gorm.DB) rows {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Microsecond)
	unique := uuid.NewString()

	var r rows

	r.user = model.User{ID: uuid.New(), Email: unique + "@example.com", DisplayName: "Model", PasswordHash: "hash", IsActive: true}
	r.workspace = model.Workspace{ID: uuid.New(), Name: "Model", Slug: "model-" + unique}
	r.membership = model.WorkspaceMembership{ID: uuid.New(), UserID: r.user.ID, WorkspaceID: r.workspace.ID, Role: model.RoleOwner}
	r.token = model.ServiceToken{ID: uuid.New(), WorkspaceID: r.workspace.ID, Name: "ci", Role: model.RoleViewer, TokenHash: randomBytes(t), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	r.project = model.Project{ID: uuid.New(), WorkspaceID: r.workspace.ID, Name: "Shop", Slug: "shop"}
	r.target = model.DeploymentTarget{ID: uuid.New(), WorkspaceID: r.workspace.ID, Name: "Host", Slug: "host", Provider: model.ProviderDocker}
	r.env = model.Environment{ID: uuid.New(), ProjectID: r.project.ID, DeploymentTargetID: &r.target.ID, Name: "Prod", Slug: "prod"}
	r.agent = model.Agent{ID: uuid.New(), TargetID: r.target.ID}
	r.credential = model.AgentCredential{ID: uuid.New(), AgentID: r.agent.ID, CertificateDER: []byte{1}, Fingerprint: randomBytes(t), PublicKeyFingerprint: randomBytes(t), IssuerFingerprint: randomBytes(t), State: model.CredentialStatePending, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	r.enrollment = model.AgentEnrollmentToken{ID: uuid.New(), TargetID: r.target.ID, CreatedBy: r.user.ID, TokenHash: randomBytes(t), CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	r.command = model.AgentCommand{ID: uuid.New(), AgentID: r.agent.ID, RequestedBy: r.user.ID, Kind: model.CommandKindNoop, State: model.CommandStateQueued, MaxAttempts: 3, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	r.secret = model.Secret{ID: uuid.New(), WorkspaceID: r.workspace.ID, ProjectID: &r.project.ID, Name: "TOKEN"}
	r.version = model.SecretVersion{ID: uuid.New(), SecretID: r.secret.ID, Version: 1, FormatVersion: 1, Algorithm: "AES-256-GCM", Ciphertext: randomBytes(t), KeyProvider: "local", KeyID: "test", KeyVersion: 1, WrappedKey: randomBytes(t)}
	r.event = model.AuditEvent{ID: uuid.New(), WorkspaceID: &r.workspace.ID, ActorType: model.ActorTypeUser, ActorID: &r.user.ID, Action: "test.created", ResourceType: "test", Outcome: model.OutcomeSuccess}
	r.operation = model.Operation{ID: uuid.New(), WorkspaceID: r.workspace.ID, Kind: "noop", IdempotencyKey: unique, Status: model.OperationStatusQueued, RiverJobID: 1, MaxAttempts: 3, TimeoutSeconds: 60}

	for _, row := range []any{
		&r.user, &r.workspace, &r.membership, &r.token, &r.project, &r.target, &r.env, &r.agent,
		&r.credential, &r.enrollment, &r.command, &r.secret, &r.version, &r.event, &r.operation,
	} {
		if err := tx.Create(row).Error; err != nil {
			t.Fatalf("create %T: %v", row, err)
		}
	}

	return r
}

var errRollback = errors.New("roll back the test rows")

// inRolledBackTx runs fn and leaves the database as it was.
func inRolledBackTx(t *testing.T, store *database.Store, fn func(*gorm.DB)) {
	t.Helper()

	err := store.ORM(t.Context()).Transaction(func(tx *gorm.DB) error {
		fn(tx)

		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatal(err)
	}
}
