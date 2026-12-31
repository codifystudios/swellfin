package audit_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/rollback"
)

func validProjectEvent() audit.Event {
	return audit.Event{
		WorkspaceID:  uuid.New(),
		ActorType:    model.ActorTypeUser,
		ActorID:      uuid.New(),
		Action:       audit.ActionProjectCreated,
		ResourceType: audit.ResourceProject,
		ResourceID:   uuid.New(),
		Outcome:      model.OutcomeSuccess,
		RequestID:    uuid.New(),
	}
}

func TestValidateEvent(t *testing.T) {
	t.Run("accepts valid project event", func(t *testing.T) {
		err := validProjectEvent().Validate()
		if err != nil {
			t.Fatal(err)
		}
	})

	tests := []struct {
		name   string
		mutate func(*audit.Event)
	}{
		{
			name: "unsupported action",
			mutate: func(event *audit.Event) {
				event.Action = audit.Action("unknown")
			},
		},
		{
			name: "missing workspace",
			mutate: func(event *audit.Event) {
				event.WorkspaceID = uuid.Nil
			},
		},
		{
			name: "missing actor",
			mutate: func(event *audit.Event) {
				event.ActorID = uuid.Nil
			},
		},
		{
			name: "missing resource",
			mutate: func(event *audit.Event) {
				event.ResourceID = uuid.Nil
			},
		},
		{
			name: "invalid actor type",
			mutate: func(event *audit.Event) {
				event.ActorType = model.ActorTypeSystem
			},
		},
		{
			name: "invalid resource type",
			mutate: func(event *audit.Event) {
				event.ResourceType = audit.ResourceType("unknown")
			},
		},
		{
			name: "invalid outcome",
			mutate: func(event *audit.Event) {
				event.Outcome = model.OutcomeFailure
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := validProjectEvent()
			test.mutate(&event)

			err := event.Validate()

			if !errors.Is(err, audit.ErrInvalidEvent) {
				t.Fatalf(
					"expected invalid audit event, got %v",
					err,
				)
			}
		})
	}
}

func TestAuditService(t *testing.T) {
	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	t.Cleanup(cancel)

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	session := rollback.Session(ctx, t, store)
	client := session.ORM
	service := audit.NewService(session)

	t.Run("persists audit event", func(t *testing.T) {
		event := validProjectEvent()

		if err := service.Record(ctx, event); err != nil {
			t.Fatal(err)
		}

		record, err := dbq.Only[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ?", event.ResourceID))
		if err != nil {
			t.Fatal(err)
		}

		if record.WorkspaceID == nil ||
			*record.WorkspaceID != event.WorkspaceID ||
			record.ActorID == nil ||
			*record.ActorID != event.ActorID ||
			record.ActorType != event.ActorType ||
			record.Action != string(event.Action) ||
			record.ResourceType != string(event.ResourceType) ||
			record.ResourceID == nil ||
			*record.ResourceID != event.ResourceID ||
			record.Outcome != event.Outcome ||
			record.RequestID == nil ||
			*record.RequestID != event.RequestID ||
			record.CreatedAt.IsZero() {
			t.Errorf("unexpected audit event: %+v", record)
		}
	})

	t.Run("allows missing request ID", func(t *testing.T) {
		event := validProjectEvent()
		event.RequestID = uuid.Nil

		if err := service.Record(ctx, event); err != nil {
			t.Fatal(err)
		}

		record, err := dbq.Only[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ?", event.ResourceID))
		if err != nil {
			t.Fatal(err)
		}

		if record.RequestID != nil {
			t.Error("expected empty request ID")
		}
	})

	t.Run("does not persist invalid events", func(t *testing.T) {
		event := validProjectEvent()
		event.ActorID = uuid.Nil

		err := service.Record(ctx, event)

		if !errors.Is(err, audit.ErrInvalidEvent) {
			t.Fatalf("expected invalid audit event, got %v", err)
		}

		exists, err := dbq.Exist[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ?", event.ResourceID))
		if err != nil {
			t.Fatal(err)
		}

		if exists {
			t.Error("invalid audit event was persisted")
		}
	})
}
