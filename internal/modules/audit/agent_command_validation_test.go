package audit

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
)

func TestAgentCommandAuditValidation(t *testing.T) {
	tests := []struct {
		action    Action
		actorType auditevent.ActorType
	}{
		{
			ActionAgentCommandQueued,
			auditevent.ActorTypeUser,
		},
		{
			ActionAgentCommandSucceeded,
			auditevent.ActorTypeSystem,
		},
		{
			ActionAgentCommandFailed,
			auditevent.ActorTypeSystem,
		},
		{
			ActionAgentCommandExpired,
			auditevent.ActorTypeSystem,
		},
		{
			ActionAgentCommandCanceled,
			auditevent.ActorTypeUser,
		},
	}

	for _, test := range tests {
		t.Run(string(test.action), func(t *testing.T) {
			event := Event{
				WorkspaceID:  uuid.New(),
				ActorType:    test.actorType,
				Action:       test.action,
				ResourceType: ResourceAgentCommand,
				ResourceID:   uuid.New(),
				Outcome:      auditevent.OutcomeSuccess,
				RequestID:    uuid.New(),
			}

			if test.actorType == auditevent.ActorTypeUser {
				event.ActorID = uuid.New()
			}

			if err := validateEvent(event); err != nil {
				t.Fatalf("valid command event rejected: %v", err)
			}

			rejections := []struct {
				name   string
				mutate func(*Event)
			}{
				{
					name: "missing workspace",
					mutate: func(event *Event) {
						event.WorkspaceID = uuid.Nil
					},
				},
				{
					name: "missing resource",
					mutate: func(event *Event) {
						event.ResourceID = uuid.Nil
					},
				},
				{
					name: "missing request ID",
					mutate: func(event *Event) {
						event.RequestID = uuid.Nil
					},
				},
				{
					name: "incorrect resource type",
					mutate: func(event *Event) {
						event.ResourceType = ResourceAgent
					},
				},
				{
					name: "incorrect outcome",
					mutate: func(event *Event) {
						event.Outcome = auditevent.Outcome("failure")
					},
				},
				{
					name: "incorrect actor type",
					mutate: func(event *Event) {
						if event.ActorType == auditevent.ActorTypeUser {
							event.ActorType = auditevent.ActorTypeSystem
							event.ActorID = uuid.Nil
							return
						}

						event.ActorType = auditevent.ActorTypeUser
						event.ActorID = uuid.New()
					},
				},
				{
					name: "inconsistent actor identity",
					mutate: func(event *Event) {
						if event.ActorType == auditevent.ActorTypeUser {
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

					err := validateEvent(invalid)
					if !errors.Is(err, ErrInvalidEvent) {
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
