package agents_test

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

type agentFixture struct {
	faults             *faultdb.Faults
	ctx                context.Context
	store              *database.Store
	service            *agents.Service
	guard              *access.Guard
	commands           *commands.Service
	authority          *agentpki.Authority
	workspaceID        uuid.UUID
	foreignWorkspaceID uuid.UUID
	targetID           uuid.UUID
	foreignTargetID    uuid.UUID
	archivedTargetID   uuid.UUID
	ownerID            uuid.UUID
	adminID            uuid.UUID
	memberID           uuid.UUID
	viewerID           uuid.UUID
	outsiderID         uuid.UUID
}

func newAgentFixture(t *testing.T) agentFixture {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)
	if err != nil || parsedURL.Path != "/swellfin_test" {
		t.Fatal("agent tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	t.Cleanup(cancel)

	store, faults := faultdb.Open(ctx, t, databaseURL)

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	var databaseName string

	err = store.SQLDB().
		QueryRowContext(ctx, "SELECT current_database()").
		Scan(&databaseName)
	if err != nil {
		t.Fatal(err)
	}

	if databaseName != "swellfin_test" {
		t.Fatal("connected database is not swellfin_test")
	}

	authority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	// The service reads the clock of the guard, so that a test moves both.
	guard := access.NewGuard(store, authority)
	clock := agents.WithClock(func() time.Time { return guard.Now() })

	f := agentFixture{
		faults:             faults,
		ctx:                ctx,
		store:              store,
		service:            agents.NewService(store, authority, clock),
		guard:              guard,
		commands:           commands.NewService(guard),
		authority:          authority,
		workspaceID:        uuid.New(),
		foreignWorkspaceID: uuid.New(),
		targetID:           uuid.New(),
		foreignTargetID:    uuid.New(),
		archivedTargetID:   uuid.New(),
		ownerID:            uuid.New(),
		adminID:            uuid.New(),
		memberID:           uuid.New(),
		viewerID:           uuid.New(),
		outsiderID:         uuid.New(),
	}

	t.Cleanup(func() {
		cleanupAgentFixture(t, f)
	})

	hash, err := security.HashPassword(
		"integration-test-password",
	)
	if err != nil {
		t.Fatal(err)
	}

	err = store.InTx(ctx, nil, func(tx database.Tx) error {
		client := tx.ORM

		for _, id := range []uuid.UUID{
			f.ownerID,
			f.adminID,
			f.memberID,
			f.viewerID,
			f.outsiderID,
		} {
			_, err := dbq.Create(ctx, client, &model.User{
				ID:           id,
				Email:        id.String() + "@example.com",
				DisplayName:  "Agent Integration Test",
				PasswordHash: hash,
				IsActive:     true,
			})
			if err != nil {
				return err
			}
		}

		for _, id := range []uuid.UUID{
			f.workspaceID,
			f.foreignWorkspaceID,
		} {
			_, err := dbq.Create(ctx, client, &model.Workspace{
				ID:   id,
				Name: "Agent Integration Test",
				Slug: "test-" + id.String(),
			})
			if err != nil {
				return err
			}
		}

		memberships := []struct {
			userID      uuid.UUID
			workspaceID uuid.UUID
			role        model.Role
		}{
			{
				f.ownerID,
				f.workspaceID,
				model.RoleOwner,
			},
			{
				f.adminID,
				f.workspaceID,
				model.RoleAdmin,
			},
			{
				f.memberID,
				f.workspaceID,
				model.RoleMember,
			},
			{
				f.viewerID,
				f.workspaceID,
				model.RoleViewer,
			},
			{
				f.outsiderID,
				f.foreignWorkspaceID,
				model.RoleOwner,
			},
			{
				f.ownerID,
				f.foreignWorkspaceID,
				model.RoleAdmin,
			},
		}

		for _, membership := range memberships {
			_, err := dbq.Create(ctx, client, &model.WorkspaceMembership{
				UserID:      membership.userID,
				WorkspaceID: membership.workspaceID,
				Role:        membership.role,
				ID:          uuid.New(),
			})
			if err != nil {
				return err
			}
		}

		targets := []struct {
			id          uuid.UUID
			workspaceID uuid.UUID
			provider    model.Provider
			archived    bool
		}{
			{
				id:          f.targetID,
				workspaceID: f.workspaceID,
				provider:    model.ProviderDocker,
			},
			{
				id:          f.foreignTargetID,
				workspaceID: f.foreignWorkspaceID,
				provider:    model.ProviderPodman,
			},
			{
				id:          f.archivedTargetID,
				workspaceID: f.workspaceID,
				provider:    model.ProviderDocker,
				archived:    true,
			},
		}

		for _, target := range targets {
			row := &model.DeploymentTarget{
				ID:          target.id,
				WorkspaceID: target.workspaceID,
				Name:        "Agent Integration Target",
				Slug:        "test-" + target.id.String(),
				Provider:    target.provider,
			}

			if target.archived {
				row.ArchivedAt = new(time.Now().UTC())
			}

			if err := dbq.Insert(ctx, client, row); err != nil {
				return err
			}
		}

		return nil
	},
	)
	if err != nil {
		t.Fatal(err)
	}

	return f
}

func cleanupAgentFixture(
	t *testing.T,
	f agentFixture,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
	defer cancel()

	client := f.store.Session().ORM

	workspaceIDs := []uuid.UUID{
		f.workspaceID,
		f.foreignWorkspaceID,
	}

	userIDs := []uuid.UUID{
		f.ownerID,
		f.adminID,
		f.memberID,
		f.viewerID,
		f.outsiderID,
	}

	operations := []struct {
		name string
		run  func(context.Context) (int, error)
	}{
		{
			name: "agent commands",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.AgentCommand](client.WithContext(ctx).Where("agent_id IN (SELECT id FROM agents WHERE target_id IN (SELECT id FROM deployment_targets WHERE workspace_id IN ?))", workspaceIDs))
			},
		},
		{
			name: "agent credentials",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.AgentCredential](client.WithContext(ctx).Where("agent_id IN (SELECT id FROM agents WHERE target_id IN (SELECT id FROM deployment_targets WHERE workspace_id IN ?))", workspaceIDs))
			},
		},
		{
			name: "agents",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Agent](client.WithContext(ctx).Where("target_id IN (SELECT id FROM deployment_targets WHERE workspace_id IN ?)", workspaceIDs))
			},
		},
		{
			name: "enrollment tokens",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.AgentEnrollmentToken](client.WithContext(ctx).Where("target_id IN (SELECT id FROM deployment_targets WHERE workspace_id IN ?)", workspaceIDs))
			},
		},
		{
			name: "deployment targets",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.DeploymentTarget](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "audit events",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.AuditEvent](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "memberships",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.WorkspaceMembership](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "workspaces",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Workspace](client.WithContext(ctx).Where("id IN ?", workspaceIDs))
			},
		},
		{
			name: "users",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.User](client.WithContext(ctx).Where("id IN ?", userIDs))
			},
		},
	}

	for _, operation := range operations {
		if _, err := operation.run(ctx); err != nil {
			t.Errorf(
				"cleanup %s failed: %v",
				operation.name,
				err,
			)
		}
	}
}

func TestAgentFixture(t *testing.T) {
	_ = newAgentFixture(t)
}

func setTestAgentSession(
	t *testing.T,
	f agentFixture,
	agentID uuid.UUID,
) uuid.UUID {
	t.Helper()

	sessionID := uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)

	err := dbq.Set[model.Agent](f.ctx, f.store.Session().ORM, agentID, map[string]any{
		"session_id":         sessionID,
		"protocol_version":   int(protocol.CurrentVersion),
		"agent_version":      "test",
		"session_started_at": now,
		"last_seen_at":       now,
		"updated_at":         now,
	})
	if err != nil {
		t.Fatal(err)
	}

	return sessionID
}
