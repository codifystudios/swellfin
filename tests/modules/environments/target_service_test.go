package environments_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestDeploymentTargetService(t *testing.T) {
	ctx, store, client, hash := openEnvironmentTest(t)

	t.Run("authorizes reads and provider catalog", func(t *testing.T) {
		f := newEnvironmentFixture(t, ctx, store, hash)
		service := targetServiceForTest(f)

		z := createTestTarget(t, ctx, service, f.ownerID, f.workspaceID, "z-docker", targets.ProviderDocker)
		a := createTestTarget(t, ctx, service, f.adminID, f.workspaceID, "a-podman", targets.ProviderPodman)
		foreign := createTestTarget(t, ctx, service, f.outsiderID, f.otherWorkspaceID, "foreign", targets.ProviderDocker)

		zID := targetTestID(t, z)
		foreignID := targetTestID(t, foreign)

		for _, reader := range []struct {
			name string
			id   uuid.UUID
		}{
			{"owner", f.ownerID},
			{"admin", f.adminID},
			{"member", f.memberID},
			{"viewer", f.viewerID},
		} {
			t.Run(reader.name, func(t *testing.T) {
				items, err := service.List(ctx, asUser(reader.id), f.workspaceID)
				requireTargetError(t, err, nil)

				if len(items) != 2 || items[0].ID != a.ID || items[1].ID != z.ID {
					t.Fatalf("unexpected target list: %+v", items)
				}

				item, err := service.Get(ctx, asUser(reader.id), f.workspaceID, zID)
				requireTargetError(t, err, nil)

				if item.ID != z.ID || item.Provider != targets.ProviderDocker {
					t.Fatalf("unexpected target: %+v", item)
				}

				catalog, err := service.ListProviders(ctx, asUser(reader.id), f.workspaceID)
				requireTargetError(t, err, nil)

				if len(catalog) != 2 ||
					catalog[0].ID != targets.ProviderDocker ||
					catalog[1].ID != targets.ProviderPodman {
					t.Fatalf("unexpected provider catalog: %+v", catalog)
				}
			})
		}

		_, err := service.List(ctx, asUser(f.outsiderID), f.workspaceID)
		requireTargetError(t, err, workspaces.ErrAccessDenied)

		_, err = service.ListArchived(ctx, asUser(f.outsiderID), f.workspaceID)
		requireTargetError(t, err, workspaces.ErrAccessDenied)

		_, err = service.ListProviders(ctx, asUser(f.outsiderID), f.workspaceID)
		requireTargetError(t, err, workspaces.ErrAccessDenied)

		_, err = service.Get(ctx, asUser(f.outsiderID), f.workspaceID, zID)
		requireTargetError(t, err, workspaces.ErrAccessDenied)

		_, err = service.Get(ctx, asUser(f.ownerID), f.workspaceID, foreignID)
		requireTargetError(t, err, targets.ErrNotFound)

		_, err = service.Get(ctx, asUser(f.ownerID), f.workspaceID, uuid.New())
		requireTargetError(t, err, targets.ErrNotFound)

		_, err = service.Get(ctx, asUser(f.ownerID), f.workspaceID, uuid.Nil)
		requireTargetError(t, err, targets.ErrInvalidInput)

		_, err = service.List(ctx, asUser(uuid.Nil), f.workspaceID)
		requireTargetError(t, err, targets.ErrInvalidInput)

		_, err = service.List(ctx, asUser(f.ownerID), uuid.Nil)
		requireTargetError(t, err, targets.ErrInvalidInput)

		// The owner is a viewer of the second workspace, not a global owner.
		item, err := service.Get(ctx, asUser(f.ownerID), f.otherWorkspaceID, foreignID)
		requireTargetError(t, err, nil)

		if item.ID != foreign.ID {
			t.Fatal("authorized foreign-workspace read returned wrong target")
		}

		_, err = dbq.Delete[model.WorkspaceMembership](client.WithContext(ctx).Where("workspace_id = ? AND user_id = ?", f.workspaceID, f.viewerID))
		requireTargetError(t, err, nil)

		_, err = service.Get(ctx, asUser(f.viewerID), f.workspaceID, zID)
		requireTargetError(t, err, workspaces.ErrAccessDenied)

		requireTargetAuditCount(t, ctx, client, zID, 1)
	})

	t.Run("creates normalized metadata and correlated audit", func(t *testing.T) {
		f := newEnvironmentFixture(t, ctx, store, hash)
		service := targetServiceForTest(f)

		requestID := uuid.New()
		requestCtx := logging.WithRequestID(ctx, requestID)

		input := targets.CreateInput{
			Name:        "  Production target  ",
			Slug:        "  PRODUCTION  ",
			Description: "  Main host  ",
			Provider:    targets.ProviderDocker,
		}

		item, err := service.Create(requestCtx, asUser(f.ownerID), f.workspaceID, input)
		requireTargetError(t, err, nil)

		id := targetTestID(t, item)

		if item.WorkspaceID != f.workspaceID.String() ||
			item.Name != "Production target" ||
			item.Slug != "production" ||
			item.Description != "Main host" ||
			item.Provider != targets.ProviderDocker ||
			item.ArchivedAt != nil ||
			item.CreatedAt.IsZero() ||
			item.UpdatedAt.IsZero() {
			t.Fatalf("unexpected created target: %+v", item)
		}

		requireTargetAuditEvent(t, ctx, client, id, f.workspaceID, f.ownerID, requestID, audit.ActionTargetCreated)

		_, err = service.Create(ctx, asUser(f.adminID), f.workspaceID, input)
		requireTargetError(t, err, targets.ErrConflict)

		// The same slug is legal in a different workspace.
		other, err := service.Create(ctx, asUser(f.outsiderID), f.otherWorkspaceID, input)
		requireTargetError(t, err, nil)

		if other.ID == item.ID || other.Slug != item.Slug {
			t.Fatal("workspace slug uniqueness is incorrect")
		}

		for _, test := range []struct {
			name      string
			userID    uuid.UUID
			workspace uuid.UUID
			want      error
		}{
			{"member", f.memberID, f.workspaceID, workspaces.ErrAccessDenied},
			{"viewer", f.viewerID, f.workspaceID, workspaces.ErrAccessDenied},
			{"outsider", f.outsiderID, f.workspaceID, workspaces.ErrAccessDenied},
			{"foreign workspace viewer", f.ownerID, f.otherWorkspaceID, workspaces.ErrAccessDenied},
			{"missing actor", uuid.Nil, f.workspaceID, targets.ErrInvalidInput},
			{"missing workspace", f.ownerID, uuid.Nil, targets.ErrInvalidInput},
		} {
			t.Run(test.name, func(t *testing.T) {
				_, err := service.Create(ctx, asUser(test.userID), test.workspace, targets.CreateInput{
					Name:     "Denied",
					Slug:     "denied",
					Provider: targets.ProviderPodman,
				})
				requireTargetError(t, err, test.want)
			})
		}

		for _, invalid := range []targets.CreateInput{
			{Name: "", Slug: "valid", Provider: targets.ProviderDocker},
			{Name: "Valid", Slug: "not_valid", Provider: targets.ProviderDocker},
			{Name: "Valid", Slug: "valid", Provider: "kubernetes"},
			{Name: "Valid", Slug: "valid", Description: strings.Repeat("x", 1001), Provider: targets.ProviderPodman},
		} {
			_, err := service.Create(ctx, asUser(f.ownerID), f.workspaceID, invalid)
			requireTargetError(t, err, targets.ErrInvalidInput)
		}

		items, err := service.List(ctx, asUser(f.ownerID), f.workspaceID)
		requireTargetError(t, err, nil)

		if len(items) != 1 || items[0].ID != item.ID {
			t.Fatalf("failed create unexpectedly persisted a target: %+v", items)
		}

		requireTargetAuditCount(t, ctx, client, id, 1)
	})

	t.Run("updates metadata transactionally without changing provider", func(t *testing.T) {
		f := newEnvironmentFixture(t, ctx, store, hash)
		service := targetServiceForTest(f)

		item := createTestTarget(t, ctx, service, f.ownerID, f.workspaceID, "primary", targets.ProviderPodman)
		id := targetTestID(t, item)
		before := getTestTarget(t, ctx, service, f, id)

		same, err := service.Update(ctx, asUser(f.adminID), f.workspaceID, id, targets.UpdateInput{
			Name:        "  primary ",
			Slug:        " PRIMARY ",
			Description: " Integration test target ",
		})
		requireTargetError(t, err, nil)

		if same.Changed {
			t.Fatal("normalized no-op unexpectedly changed target")
		}

		requireTargetState(t, before, same.Target)
		requireTargetAuditCount(t, ctx, client, id, 1)

		requestID := uuid.New()

		result, err := service.Update(
			logging.WithRequestID(ctx, requestID),
			asUser(f.adminID),
			f.workspaceID,
			id,
			targets.UpdateInput{
				Name:        "Production",
				Slug:        "production",
				Description: "Updated",
			},
		)
		requireTargetError(t, err, nil)

		if !result.Changed ||
			result.Target.Name != "Production" ||
			result.Target.Slug != "production" ||
			result.Target.Description != "Updated" ||
			result.Target.Provider != targets.ProviderPodman ||
			result.Target.ID != before.ID ||
			result.Target.WorkspaceID != before.WorkspaceID {
			t.Fatalf("unexpected update result: %+v", result)
		}

		requireTargetAuditEvent(t, ctx, client, id, f.workspaceID, f.adminID, requestID, audit.ActionTargetUpdated)
		after := getTestTarget(t, ctx, service, f, id)

		createTestTarget(t, ctx, service, f.ownerID, f.workspaceID, "reserved", targets.ProviderDocker)

		_, err = service.Update(ctx, asUser(f.ownerID), f.workspaceID, id, targets.UpdateInput{
			Name: "Duplicate",
			Slug: "reserved",
		})
		requireTargetError(t, err, targets.ErrConflict)

		for _, actor := range []uuid.UUID{f.memberID, f.viewerID, f.outsiderID} {
			_, err := service.Update(ctx, asUser(actor), f.workspaceID, id, targets.UpdateInput{
				Name: "Denied",
				Slug: "denied",
			})
			requireTargetError(t, err, workspaces.ErrAccessDenied)
		}

		foreign := createTestTarget(t, ctx, service, f.outsiderID, f.otherWorkspaceID, "foreign", targets.ProviderDocker)

		_, err = service.Update(ctx, asUser(f.ownerID), f.workspaceID, targetTestID(t, foreign), targets.UpdateInput{
			Name: "Denied",
			Slug: "denied",
		})
		requireTargetError(t, err, targets.ErrNotFound)

		_, err = service.Update(ctx, asUser(f.ownerID), f.workspaceID, uuid.New(), targets.UpdateInput{
			Name: "Missing",
			Slug: "missing",
		})
		requireTargetError(t, err, targets.ErrNotFound)

		_, err = service.Update(ctx, asUser(f.ownerID), f.workspaceID, id, targets.UpdateInput{Name: "Invalid"})
		requireTargetError(t, err, targets.ErrInvalidInput)

		requireTargetState(t, after, getTestTarget(t, ctx, service, f, id))
		requireTargetAuditCount(t, ctx, client, id, 2)
	})

	t.Run("archives and restores targets safely", func(t *testing.T) {
		f := newEnvironmentFixture(t, ctx, store, hash)
		service := targetServiceForTest(f)

		item := createTestTarget(t, ctx, service, f.ownerID, f.workspaceID, "archive", targets.ProviderDocker)
		id := targetTestID(t, item)

		for _, actor := range []uuid.UUID{f.memberID, f.viewerID, f.outsiderID} {
			_, err := service.Archive(ctx, asUser(actor), f.workspaceID, id)
			requireTargetError(t, err, workspaces.ErrAccessDenied)

			_, err = service.Restore(ctx, asUser(actor), f.workspaceID, id)
			requireTargetError(t, err, workspaces.ErrAccessDenied)
		}

		foreign := createTestTarget(t, ctx, service, f.outsiderID, f.otherWorkspaceID, "foreign", targets.ProviderDocker)
		foreignID := targetTestID(t, foreign)

		_, err := service.Archive(ctx, asUser(f.ownerID), f.workspaceID, foreignID)
		requireTargetError(t, err, targets.ErrNotFound)

		_, err = service.Restore(ctx, asUser(f.ownerID), f.workspaceID, foreignID)
		requireTargetError(t, err, targets.ErrNotFound)

		requestID := uuid.New()

		archived, err := service.Archive(logging.WithRequestID(ctx, requestID), asUser(f.adminID), f.workspaceID, id)
		requireTargetError(t, err, nil)

		if !archived.Changed || archived.Target.ArchivedAt == nil {
			t.Fatalf("expected archived target, got %+v", archived)
		}

		requireTargetAuditEvent(t, ctx, client, id, f.workspaceID, f.adminID, requestID, audit.ActionTargetArchived)
		archivedState := getTestTarget(t, ctx, service, f, id)

		repeated, err := service.Archive(ctx, asUser(f.ownerID), f.workspaceID, id)
		requireTargetError(t, err, nil)

		if repeated.Changed {
			t.Fatal("repeated archive unexpectedly changed target")
		}

		requireTargetState(t, archivedState, repeated.Target)

		for _, actor := range []uuid.UUID{f.ownerID, f.adminID, f.memberID, f.viewerID} {
			active, err := service.List(ctx, asUser(actor), f.workspaceID)
			requireTargetError(t, err, nil)

			archivedItems, err := service.ListArchived(ctx, asUser(actor), f.workspaceID)
			requireTargetError(t, err, nil)

			if len(active) != 0 || len(archivedItems) != 1 || archivedItems[0].ID != item.ID {
				t.Fatalf("incorrect active/archived filtering: %+v / %+v", active, archivedItems)
			}

			record, err := service.Get(ctx, asUser(actor), f.workspaceID, id)
			requireTargetError(t, err, nil)
			requireTargetState(t, archivedState, record)
		}

		_, err = service.Update(ctx, asUser(f.ownerID), f.workspaceID, id, targets.UpdateInput{
			Name: "Archived",
			Slug: "archived",
		})
		requireTargetError(t, err, targets.ErrConflict)

		_, err = service.Create(ctx, asUser(f.ownerID), f.workspaceID, targets.CreateInput{
			Name:     "Reserved",
			Slug:     "archive",
			Provider: targets.ProviderPodman,
		})
		requireTargetError(t, err, targets.ErrConflict)

		requireTargetAuditCount(t, ctx, client, id, 2)

		restoreRequestID := uuid.New()
		restored, err := service.Restore(logging.WithRequestID(ctx, restoreRequestID), asUser(f.ownerID), f.workspaceID, id)
		requireTargetError(t, err, nil)

		if !restored.Changed || restored.Target.ArchivedAt != nil {
			t.Fatalf("expected restored target, got %+v", restored)
		}

		requireTargetAuditEvent(t, ctx, client, id, f.workspaceID, f.ownerID, restoreRequestID, audit.ActionTargetRestored)

		restoredState := getTestTarget(t, ctx, service, f, id)

		repeated, err = service.Restore(ctx, asUser(f.adminID), f.workspaceID, id)
		requireTargetError(t, err, nil)

		if repeated.Changed {
			t.Fatal("repeated restore unexpectedly changed target")
		}

		requireTargetState(t, restoredState, repeated.Target)
		requireTargetAuditCount(t, ctx, client, id, 3)
	})
}
