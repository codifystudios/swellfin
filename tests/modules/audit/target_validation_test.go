package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestValidateTargetAndBindingAuditEvents(t *testing.T) {
	tests := []struct {
		action   audit.Action
		resource audit.ResourceType
	}{
		{audit.ActionTargetCreated, audit.ResourceTarget},
		{audit.ActionTargetUpdated, audit.ResourceTarget},
		{audit.ActionTargetArchived, audit.ResourceTarget},
		{audit.ActionTargetRestored, audit.ResourceTarget},
		{audit.ActionEnvironmentTargetBound, audit.ResourceEnvironment},
		{audit.ActionEnvironmentTargetUnbound, audit.ResourceEnvironment},
	}

	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			valid := audit.Event{
				WorkspaceID:  uuid.New(),
				ActorType:    model.ActorTypeUser,
				ActorID:      uuid.New(),
				Action:       tt.action,
				ResourceType: tt.resource,
				ResourceID:   uuid.New(),
				Outcome:      model.OutcomeSuccess,
				RequestID:    uuid.New(),
			}

			if err := valid.Validate(); err != nil {
				t.Fatalf("valid event rejected: %v", err)
			}

			invalid := []struct {
				name   string
				mutate func(*audit.Event)
			}{
				{"missing workspace", func(e *audit.Event) { e.WorkspaceID = uuid.Nil }},
				{"missing actor", func(e *audit.Event) { e.ActorID = uuid.Nil }},
				{"missing resource", func(e *audit.Event) { e.ResourceID = uuid.Nil }},
				{"wrong resource type", func(e *audit.Event) { e.ResourceType = audit.ResourceUser }},
				{"system actor", func(e *audit.Event) { e.ActorType = model.ActorTypeSystem }},
				{"invalid outcome", func(e *audit.Event) { e.Outcome = "" }},
			}

			for _, test := range invalid {
				t.Run(test.name, func(t *testing.T) {
					event := valid
					test.mutate(&event)

					if err := event.Validate(); !errors.Is(err, audit.ErrInvalidEvent) {
						t.Fatalf("expected ErrInvalidEvent, got %v", err)
					}
				})
			}
		})
	}
}
