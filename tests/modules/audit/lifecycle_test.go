package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestValidateProjectLifecycleEvents(t *testing.T) {
	actions := []audit.Action{
		audit.ActionProjectArchived,
		audit.ActionProjectRestored,
	}

	for _, action := range actions {
		t.Run(string(action), func(t *testing.T) {
			t.Run("accepts valid event", func(t *testing.T) {
				event := validProjectEvent()
				event.Action = action

				if err := event.Validate(); err != nil {
					t.Fatal(err)
				}
			})

			t.Run("allows missing request ID", func(t *testing.T) {
				event := validProjectEvent()
				event.Action = action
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
						event.Outcome = model.OutcomeFailure
					},
				},
			}

			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					event := validProjectEvent()
					event.Action = action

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
		})
	}
}
