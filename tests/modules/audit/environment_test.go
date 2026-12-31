package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestValidateEnvironmentEvents(t *testing.T) {
	actions := []audit.Action{
		audit.ActionEnvironmentCreated,
		audit.ActionEnvironmentUpdated,
		audit.ActionEnvironmentArchived,
		audit.ActionEnvironmentRestored,
		audit.ActionEnvironmentDeleted,
	}

	for _, action := range actions {
		t.Run(string(action), func(t *testing.T) {
			validEvent := audit.Event{
				WorkspaceID:  uuid.New(),
				ActorType:    model.ActorTypeUser,
				ActorID:      uuid.New(),
				Action:       action,
				ResourceType: audit.ResourceEnvironment,
				ResourceID:   uuid.New(),
				Outcome:      model.OutcomeSuccess,
				RequestID:    uuid.New(),
			}

			t.Run("accepts_valid_event", func(t *testing.T) {
				if err := validEvent.Validate(); err != nil {
					t.Fatal(err)
				}
			})

			t.Run("allows_missing_request_ID", func(t *testing.T) {
				event := validEvent
				event.RequestID = uuid.Nil

				if err := event.Validate(); err != nil {
					t.Fatal(err)
				}
			})

			tests := []struct {
				name   string
				mutate func(*audit.Event)
			}{
				{
					name: "missing_workspace",
					mutate: func(event *audit.Event) {
						event.WorkspaceID = uuid.Nil
					},
				},
				{
					name: "missing_actor",
					mutate: func(event *audit.Event) {
						event.ActorID = uuid.Nil
					},
				},
				{
					name: "missing_resource",
					mutate: func(event *audit.Event) {
						event.ResourceID = uuid.Nil
					},
				},
				{
					name: "invalid_actor_type",
					mutate: func(event *audit.Event) {
						event.ActorType = model.ActorTypeSystem
					},
				},
				{
					name: "invalid_resource_type",
					mutate: func(event *audit.Event) {
						event.ResourceType = audit.ResourceProject
					},
				},
				{
					name: "invalid_outcome",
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
							"expected ErrInvalidEvent, got %v",
							err,
						)
					}
				})
			}
		})
	}
}
