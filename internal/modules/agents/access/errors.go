package access

import "errors"

var (
	ErrInvalidInput = errors.New(
		"invalid agent input",
	)

	ErrAccessDenied = errors.New(
		"agent access denied",
	)

	ErrTargetNotFound = errors.New(
		"deployment target not found",
	)

	ErrTargetArchived = errors.New(
		"deployment target is archived",
	)

	ErrAgentNotFound = errors.New(
		"agent not found",
	)

	ErrAgentAlreadyEnrolled = errors.New(
		"target already has an enrolled agent",
	)

	ErrAgentRevoked = errors.New(
		"agent has been revoked",
	)

	ErrInvalidEnrollmentToken = errors.New(
		"invalid enrollment token",
	)

	ErrInvalidCredential = errors.New(
		"invalid agent credential",
	)

	ErrInvalidSession = errors.New(
		"invalid agent session",
	)

	ErrCredentialRotationPending = errors.New(
		"credential rotation already pending",
	)

	ErrCommandNotFound = errors.New(
		"agent command not found",
	)

	ErrCommandConflict = errors.New(
		"agent command conflict",
	)

	ErrCommandQueueFull = errors.New(
		"agent command queue is full",
	)

	ErrUnavailable = errors.New(
		"agent service unavailable",
	)
)
