package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func validAuthenticationEvent(action audit.Action) audit.Event {
	userID := uuid.New()

	return audit.Event{
		ActorType:    model.ActorTypeUser,
		ActorID:      userID,
		Action:       action,
		ResourceType: audit.ResourceUser,
		ResourceID:   userID,
		Outcome:      model.OutcomeSuccess,
		RequestID:    uuid.New(),
	}
}

func validSetupEvent() audit.Event {
	return audit.Event{
		WorkspaceID:  uuid.New(),
		ActorType:    model.ActorTypeSystem,
		Action:       audit.ActionSetupCompleted,
		ResourceType: audit.ResourceUser,
		ResourceID:   uuid.New(),
		Outcome:      model.OutcomeSuccess,
		RequestID:    uuid.New(),
	}
}

func TestValidateAuthenticationEvents(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*audit.Event)
	}{
		{
			name: "missing actor",
			mutate: func(event *audit.Event) {
				event.ActorID = uuid.Nil
			},
		},
		{
			name: "invalid actor type",
			mutate: func(event *audit.Event) {
				event.ActorType = model.ActorTypeSystem
			},
		},
		{
			name: "unexpected workspace",
			mutate: func(event *audit.Event) {
				event.WorkspaceID = uuid.New()
			},
		},
		{
			name: "invalid resource type",
			mutate: func(event *audit.Event) {
				event.ResourceType = audit.ResourceProject
			},
		},
		{
			name: "missing resource",
			mutate: func(event *audit.Event) {
				event.ResourceID = uuid.Nil
			},
		},
		{
			name: "mismatched resource",
			mutate: func(event *audit.Event) {
				event.ResourceID = uuid.New()
			},
		},
		{
			name: "invalid outcome",
			mutate: func(event *audit.Event) {
				event.Outcome = model.OutcomeFailure
			},
		},
		{
			name: "missing request ID",
			mutate: func(event *audit.Event) {
				event.RequestID = uuid.Nil
			},
		},
	}

	for _, action := range []audit.Action{
		audit.ActionAuthLogin,
		audit.ActionAuthLogout,
	} {
		t.Run(string(action), func(t *testing.T) {
			t.Run("accepts valid event", func(t *testing.T) {
				if err := validAuthenticationEvent(action).Validate(); err != nil {
					t.Fatal(err)
				}
			})

			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					event := validAuthenticationEvent(action)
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

func TestValidateSetupEvent(t *testing.T) {
	t.Run("accepts valid event", func(t *testing.T) {
		if err := validSetupEvent().Validate(); err != nil {
			t.Fatal(err)
		}
	})

	tests := []struct {
		name   string
		mutate func(*audit.Event)
	}{
		{
			name: "invalid actor type",
			mutate: func(event *audit.Event) {
				event.ActorType = model.ActorTypeUser
			},
		},
		{
			name: "unexpected actor ID",
			mutate: func(event *audit.Event) {
				event.ActorID = uuid.New()
			},
		},
		{
			name: "missing workspace",
			mutate: func(event *audit.Event) {
				event.WorkspaceID = uuid.Nil
			},
		},
		{
			name: "invalid resource type",
			mutate: func(event *audit.Event) {
				event.ResourceType = audit.ResourceProject
			},
		},
		{
			name: "missing resource",
			mutate: func(event *audit.Event) {
				event.ResourceID = uuid.Nil
			},
		},
		{
			name: "invalid outcome",
			mutate: func(event *audit.Event) {
				event.Outcome = model.OutcomeFailure
			},
		},
		{
			name: "missing request ID",
			mutate: func(event *audit.Event) {
				event.RequestID = uuid.Nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := validSetupEvent()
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
