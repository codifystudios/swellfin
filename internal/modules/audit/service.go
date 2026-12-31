package audit

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

var ErrInvalidEvent = errors.New("invalid audit event")

type Service struct {
	db database.Session
}

func NewService(db database.Session) *Service {
	return &Service{
		db: db,
	}
}

func (s *Service) Record(
	ctx context.Context,
	event Event,
) error {
	if requestID := logging.RequestID(ctx); requestID != uuid.Nil {
		event.RequestID = requestID
	}

	if err := event.Validate(); err != nil {
		return err
	}

	record := model.AuditEvent{
		ID:           uuid.New(),
		WorkspaceID:  optional(event.WorkspaceID),
		ActorType:    event.ActorType,
		ActorID:      optional(event.ActorID),
		Action:       string(event.Action),
		ResourceType: string(event.ResourceType),
		ResourceID:   optional(event.ResourceID),
		Outcome:      event.Outcome,
		RequestID:    optional(event.RequestID),
	}

	if err := s.db.ORM.WithContext(ctx).Create(&record).Error; err != nil {
		return fmt.Errorf(
			"record audit event: %w",
			err,
		)
	}

	return nil
}

// optional stores an unset ID as NULL.
func optional(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}

	return &id
}

// Validate reports whether the event is one that Record accepts.
func (event Event) Validate() error {
	switch event.Action {
	case ActionProjectCreated,
		ActionProjectUpdated,
		ActionProjectArchived,
		ActionProjectRestored,
		ActionProjectDeleted:

		if !validWorkspaceResourceEvent(
			event,
			ResourceProject,
		) {
			return fmt.Errorf(
				"%w: invalid project event",
				ErrInvalidEvent,
			)
		}

	case ActionEnvironmentCreated,
		ActionEnvironmentUpdated,
		ActionEnvironmentArchived,
		ActionEnvironmentRestored,
		ActionEnvironmentDeleted,
		ActionEnvironmentTargetBound,
		ActionEnvironmentTargetUnbound:

		if !validWorkspaceResourceEvent(
			event,
			ResourceEnvironment,
		) {
			return fmt.Errorf(
				"%w: invalid environment event",
				ErrInvalidEvent,
			)
		}

	case ActionServiceTokenCreated,
		ActionServiceTokenRevoked:

		// Only users and the command line manage tokens.
		if !validTokenEvent(event) {
			return fmt.Errorf(
				"%w: invalid service token event",
				ErrInvalidEvent,
			)
		}

	case ActionTargetCreated,
		ActionTargetUpdated,
		ActionTargetArchived,
		ActionTargetRestored:

		if !validWorkspaceResourceEvent(
			event,
			ResourceTarget,
		) {
			return fmt.Errorf(
				"%w: invalid deployment target event",
				ErrInvalidEvent,
			)
		}

	case ActionSecretCreated,
		ActionSecretValueUpdated,
		ActionSecretDisabled,
		ActionSecretEnabled,
		ActionSecretDeleted:

		if !validWorkspaceResourceEvent(
			event,
			ResourceSecret,
		) || event.RequestID == uuid.Nil {
			return fmt.Errorf(
				"%w: invalid secret event",
				ErrInvalidEvent,
			)
		}

	case ActionSecretKeyRewrapped:
		validUser := validWorkspaceResourceEvent(
			event,
			ResourceSecretVersion,
		)

		validSystem := validSystemSecretKeyEvent(event)

		if (!validUser && !validSystem) ||
			event.RequestID == uuid.Nil {
			return fmt.Errorf(
				"%w: invalid secret key event",
				ErrInvalidEvent,
			)
		}

	case ActionAgentEnrollmentTokenCreated,
		ActionAgentEnrollmentTokenRevoked,
		ActionAgentEnrollmentTokenConsumed,
		ActionAgentEnrolled,
		ActionAgentRevoked,
		ActionAgentCredentialIssued,
		ActionAgentCredentialActivated,
		ActionAgentCredentialRevoked,
		ActionAgentCommandQueued,
		ActionAgentCommandSucceeded,
		ActionAgentCommandFailed,
		ActionAgentCommandExpired,
		ActionAgentCommandCanceled:

		if !validAgentEvent(event) {
			return fmt.Errorf(
				"%w: invalid agent event",
				ErrInvalidEvent,
			)
		}

	case ActionAuthLogin, ActionAuthLogout:
		if event.ActorType != model.ActorTypeUser ||
			event.ActorID == uuid.Nil ||
			event.WorkspaceID != uuid.Nil ||
			event.ResourceType != ResourceUser ||
			event.ResourceID != event.ActorID ||
			event.Outcome != model.OutcomeSuccess ||
			event.RequestID == uuid.Nil {
			return fmt.Errorf(
				"%w: invalid authentication event",
				ErrInvalidEvent,
			)
		}

	case ActionSetupCompleted:
		if event.ActorType != model.ActorTypeSystem ||
			event.ActorID != uuid.Nil ||
			event.WorkspaceID == uuid.Nil ||
			event.ResourceType != ResourceUser ||
			event.ResourceID == uuid.Nil ||
			event.Outcome != model.OutcomeSuccess ||
			event.RequestID == uuid.Nil {
			return fmt.Errorf(
				"%w: invalid setup event",
				ErrInvalidEvent,
			)
		}

	default:
		return fmt.Errorf(
			"%w: unsupported action",
			ErrInvalidEvent,
		)
	}

	return nil
}

func validWorkspaceResourceEvent(
	event Event,
	resourceType ResourceType,
) bool {
	callerType := event.ActorType == model.ActorTypeUser ||
		event.ActorType == model.ActorTypeService

	return callerType &&
		event.ActorID != uuid.Nil &&
		event.WorkspaceID != uuid.Nil &&
		event.ResourceType == resourceType &&
		event.ResourceID != uuid.Nil &&
		event.Outcome == model.OutcomeSuccess
}

func validSystemSecretKeyEvent(event Event) bool {
	return event.ActorType == model.ActorTypeSystem &&
		event.ActorID == uuid.Nil &&
		event.WorkspaceID != uuid.Nil &&
		event.ResourceType == ResourceSecretVersion &&
		event.ResourceID != uuid.Nil &&
		event.Outcome == model.OutcomeSuccess
}

func validAgentEvent(event Event) bool {
	if event.WorkspaceID == uuid.Nil ||
		event.ResourceID == uuid.Nil ||
		event.RequestID == uuid.Nil ||
		event.Outcome != model.OutcomeSuccess {
		return false
	}

	isUser := event.ActorType == model.ActorTypeUser &&
		event.ActorID != uuid.Nil

	// Archiving a target revokes its enrollment tokens, which a service may do.
	isService := event.ActorType == model.ActorTypeService &&
		event.ActorID != uuid.Nil

	isSystem := event.ActorType == model.ActorTypeSystem &&
		event.ActorID == uuid.Nil

	switch event.Action {
	case ActionAgentEnrollmentTokenCreated:
		return isUser &&
			event.ResourceType == ResourceAgentEnrollmentToken

	case ActionAgentEnrollmentTokenRevoked:
		return (isUser || isSystem || isService) &&
			event.ResourceType == ResourceAgentEnrollmentToken

	case ActionAgentEnrollmentTokenConsumed:
		return isSystem &&
			event.ResourceType == ResourceAgentEnrollmentToken

	case ActionAgentEnrolled:
		return isSystem &&
			event.ResourceType == ResourceAgent

	case ActionAgentRevoked:
		return isUser &&
			event.ResourceType == ResourceAgent

	case ActionAgentCredentialIssued,
		ActionAgentCredentialActivated:
		return isSystem &&
			event.ResourceType == ResourceAgentCredential

	case ActionAgentCredentialRevoked:
		return (isUser || isSystem) &&
			event.ResourceType == ResourceAgentCredential

	case ActionAgentCommandQueued,
		ActionAgentCommandCanceled:
		return isUser &&
			event.ResourceType == ResourceAgentCommand

	case ActionAgentCommandSucceeded,
		ActionAgentCommandFailed,
		ActionAgentCommandExpired:
		return isSystem &&
			event.ResourceType == ResourceAgentCommand

	default:
		return false
	}
}

// validTokenEvent accepts a user or, for the command line, the system.
func validTokenEvent(event Event) bool {
	user := event.ActorType == model.ActorTypeUser && event.ActorID != uuid.Nil
	operator := event.ActorType == model.ActorTypeSystem && event.ActorID == uuid.Nil

	return (user || operator) &&
		event.WorkspaceID != uuid.Nil &&
		event.ResourceType == ResourceServiceToken &&
		event.ResourceID != uuid.Nil &&
		event.Outcome == model.OutcomeSuccess
}
