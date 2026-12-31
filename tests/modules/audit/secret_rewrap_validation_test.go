package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestValidateSystemSecretRewrapEvent(t *testing.T) {
	valid := audit.Event{
		WorkspaceID:  uuid.New(),
		ActorType:    model.ActorTypeSystem,
		Action:       audit.ActionSecretKeyRewrapped,
		ResourceType: audit.ResourceSecretVersion,
		ResourceID:   uuid.New(),
		Outcome:      model.OutcomeSuccess,
		RequestID:    uuid.New(),
	}

	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*audit.Event)
	}{
		{
			"system actor with user ID",
			func(e *audit.Event) {
				e.ActorID = uuid.New()
			},
		},
		{
			"missing workspace",
			func(e *audit.Event) {
				e.WorkspaceID = uuid.Nil
			},
		},
		{
			"missing request ID",
			func(e *audit.Event) {
				e.RequestID = uuid.Nil
			},
		},
		{
			"missing resource",
			func(e *audit.Event) {
				e.ResourceID = uuid.Nil
			},
		},
		{
			"wrong resource type",
			func(e *audit.Event) {
				e.ResourceType = audit.ResourceSecret
			},
		},
		{
			"invalid outcome",
			func(e *audit.Event) {
				e.Outcome = ""
			},
		},
		{
			"system cannot create ordinary secret",
			func(e *audit.Event) {
				e.Action = audit.ActionSecretCreated
				e.ResourceType = audit.ResourceSecret
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := valid
			tt.mutate(&event)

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
