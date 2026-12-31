package audit_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestValidateAgentEvents(t *testing.T) {
	tests := []struct {
		action      audit.Action
		resource    audit.ResourceType
		allowUser   bool
		allowSystem bool
	}{
		{
			action:    audit.ActionAgentEnrollmentTokenCreated,
			resource:  audit.ResourceAgentEnrollmentToken,
			allowUser: true,
		},
		{
			action:      audit.ActionAgentEnrollmentTokenRevoked,
			resource:    audit.ResourceAgentEnrollmentToken,
			allowUser:   true,
			allowSystem: true,
		},
		{
			action:      audit.ActionAgentEnrollmentTokenConsumed,
			resource:    audit.ResourceAgentEnrollmentToken,
			allowSystem: true,
		},
		{
			action:      audit.ActionAgentEnrolled,
			resource:    audit.ResourceAgent,
			allowSystem: true,
		},
		{
			action:    audit.ActionAgentRevoked,
			resource:  audit.ResourceAgent,
			allowUser: true,
		},
		{
			action:      audit.ActionAgentCredentialIssued,
			resource:    audit.ResourceAgentCredential,
			allowSystem: true,
		},
		{
			action:      audit.ActionAgentCredentialActivated,
			resource:    audit.ResourceAgentCredential,
			allowSystem: true,
		},
		{
			action:      audit.ActionAgentCredentialRevoked,
			resource:    audit.ResourceAgentCredential,
			allowUser:   true,
			allowSystem: true,
		},
	}

	for _, test := range tests {
		t.Run(string(test.action), func(t *testing.T) {
			event := audit.Event{
				WorkspaceID:  uuid.New(),
				Action:       test.action,
				ResourceType: test.resource,
				ResourceID:   uuid.New(),
				Outcome:      model.OutcomeSuccess,
				RequestID:    uuid.New(),
			}

			actors := []struct {
				name      string
				actorType model.ActorType
				actorID   uuid.UUID
				allowed   bool
			}{
				{
					name:      "user",
					actorType: model.ActorTypeUser,
					actorID:   uuid.New(),
					allowed:   test.allowUser,
				},
				{
					name:      "system",
					actorType: model.ActorTypeSystem,
					allowed:   test.allowSystem,
				},
				{
					name:      "user_without_actor_id",
					actorType: model.ActorTypeUser,
				},
				{
					name:      "system_with_actor_id",
					actorType: model.ActorTypeSystem,
					actorID:   uuid.New(),
				},
				{
					name:      "unknown_actor_type",
					actorType: model.ActorType("unknown"),
					actorID:   uuid.New(),
				},
			}

			for _, actor := range actors {
				t.Run(actor.name, func(t *testing.T) {
					candidate := event
					candidate.ActorType = actor.actorType
					candidate.ActorID = actor.actorID

					err := candidate.Validate()

					if actor.allowed {
						if err != nil {
							t.Fatal(err)
						}

						testInvalidAgentEventFields(
							t,
							candidate,
						)

						return
					}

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

func testInvalidAgentEventFields(
	t *testing.T,
	event audit.Event,
) {
	t.Helper()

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
			name: "missing_resource",
			mutate: func(event *audit.Event) {
				event.ResourceID = uuid.Nil
			},
		},
		{
			name: "wrong_resource_type",
			mutate: func(event *audit.Event) {
				event.ResourceType = audit.ResourceProject
			},
		},
		{
			name: "missing_request_id",
			mutate: func(event *audit.Event) {
				event.RequestID = uuid.Nil
			},
		},
		{
			name: "denied_outcome",
			mutate: func(event *audit.Event) {
				event.Outcome = model.OutcomeDenied
			},
		},
		{
			name: "failed_outcome",
			mutate: func(event *audit.Event) {
				event.Outcome = model.OutcomeFailure
			},
		},
		{
			name: "unsupported_action",
			mutate: func(event *audit.Event) {
				event.Action = audit.Action("agent.unknown")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := event

			test.mutate(&candidate)

			err := candidate.Validate()

			if !errors.Is(err, audit.ErrInvalidEvent) {
				t.Fatalf(
					"expected invalid audit event, got %v",
					err,
				)
			}
		})
	}
}
