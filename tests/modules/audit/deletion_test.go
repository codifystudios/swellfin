package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestValidateProjectDeletedEvent(t *testing.T) {
	validEvent := audit.Event{
		WorkspaceID:  uuid.New(),
		ActorType:    model.ActorTypeUser,
		ActorID:      uuid.New(),
		Action:       audit.ActionProjectDeleted,
		ResourceType: audit.ResourceProject,
		ResourceID:   uuid.New(),
		Outcome:      model.OutcomeSuccess,
		RequestID:    uuid.New(),
	}

	t.Run("accepts valid deletion event", func(t *testing.T) {
		if err := validEvent.Validate(); err != nil {
			t.Fatalf(
				"expected valid project deletion event, got %v",
				err,
			)
		}
	})

	t.Run("allows missing request ID", func(t *testing.T) {
		event := validEvent
		event.RequestID = uuid.Nil

		if err := event.Validate(); err != nil {
			t.Fatalf(
				"expected valid deletion event without request ID, got %v",
				err,
			)
		}
	})

	tests := []struct {
		name   string
		mutate func(*audit.Event)
	}{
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
				event.ResourceType = audit.ResourceUser
			},
		},
		{
			name: "invalid outcome",
			mutate: func(event *audit.Event) {
				event.Outcome = model.Outcome("invalid")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := validEvent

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
