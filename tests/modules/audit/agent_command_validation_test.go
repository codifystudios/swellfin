package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestAgentCommandAuditValidation(t *testing.T) {
	tests := []struct {
		action    audit.Action
		actorType model.ActorType
	}{
		{
			audit.ActionAgentCommandQueued,
			model.ActorTypeUser,
		},
		{
			audit.ActionAgentCommandSucceeded,
			model.ActorTypeSystem,
		},
		{
			audit.ActionAgentCommandFailed,
			model.ActorTypeSystem,
		},
		{
			audit.ActionAgentCommandExpired,
			model.ActorTypeSystem,
		},
		{
			audit.ActionAgentCommandCanceled,
			model.ActorTypeUser,
		},
	}

	for _, test := range tests {
		t.Run(string(test.action), func(t *testing.T) {
			event := audit.Event{
				WorkspaceID:  uuid.New(),
				ActorType:    test.actorType,
				Action:       test.action,
				ResourceType: audit.ResourceAgentCommand,
				ResourceID:   uuid.New(),
				Outcome:      model.OutcomeSuccess,
				RequestID:    uuid.New(),
			}

			if test.actorType == model.ActorTypeUser {
				event.ActorID = uuid.New()
			}

			if err := event.Validate(); err != nil {
				t.Fatalf("valid command event rejected: %v", err)
			}

			rejections := []struct {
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
					name: "missing resource",
					mutate: func(event *audit.Event) {
						event.ResourceID = uuid.Nil
					},
				},
				{
					name: "missing request ID",
					mutate: func(event *audit.Event) {
						event.RequestID = uuid.Nil
					},
				},
				{
					name: "incorrect resource type",
					mutate: func(event *audit.Event) {
						event.ResourceType = audit.ResourceAgent
					},
				},
				{
					name: "incorrect outcome",
					mutate: func(event *audit.Event) {
						event.Outcome = model.Outcome("failure")
					},
				},
				{
					name: "incorrect actor type",
					mutate: func(event *audit.Event) {
						if event.ActorType == model.ActorTypeUser {
							event.ActorType = model.ActorTypeSystem
							event.ActorID = uuid.Nil
							return
						}

						event.ActorType = model.ActorTypeUser
						event.ActorID = uuid.New()
					},
				},
				{
					name: "inconsistent actor identity",
					mutate: func(event *audit.Event) {
						if event.ActorType == model.ActorTypeUser {
							event.ActorID = uuid.Nil
							return
						}

						event.ActorID = uuid.New()
					},
				},
			}

			for _, rejection := range rejections {
				t.Run(rejection.name, func(t *testing.T) {
					invalid := event

					rejection.mutate(&invalid)

					err := invalid.Validate()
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
