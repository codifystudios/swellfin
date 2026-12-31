package commands

import (
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

const (
	DefaultCommandTTL = 5 * time.Minute
	MinCommandTTL     = time.Second
	MaxCommandTTL     = 15 * time.Minute

	DefaultCommandMaxAttempts = 3
	MaxCommandAttempts        = 5

	MaxPendingCommandsPerAgent = 64

	CommandPollInterval = 500 * time.Millisecond
)

type CommandState string

const (
	CommandQueued    CommandState = "queued"
	CommandLeased    CommandState = "leased"
	CommandSucceeded CommandState = "succeeded"
	CommandFailed    CommandState = "failed"
	CommandExpired   CommandState = "expired"
	CommandCanceled  CommandState = "canceled"
)

const (
	CommandErrorDeliveryExhausted = "delivery_exhausted"
	CommandErrorAgentRevoked      = "agent_revoked"
)

type EnqueueCommandInput struct {
	Kind        protocol.CommandKind
	TTL         time.Duration
	MaxAttempts int
}

type CommandSummary struct {
	ID             uuid.UUID            `json:"id"`
	Identity       protocol.Identity    `json:"identity"`
	RequestedBy    uuid.UUID            `json:"requestedBy"`
	Kind           protocol.CommandKind `json:"kind"`
	State          CommandState         `json:"state"`
	AttemptCount   int                  `json:"attemptCount"`
	MaxAttempts    int                  `json:"maxAttempts"`
	ErrorCode      string               `json:"errorCode,omitempty"`
	CreatedAt      time.Time            `json:"createdAt"`
	UpdatedAt      time.Time            `json:"updatedAt"`
	ExpiresAt      time.Time            `json:"expiresAt"`
	LeaseExpiresAt *time.Time           `json:"leaseExpiresAt,omitempty"`
	FinishedAt     *time.Time           `json:"finishedAt,omitempty"`
}

func (state CommandState) IsTerminal() bool {
	switch state {
	case CommandSucceeded,
		CommandFailed,
		CommandExpired,
		CommandCanceled:
		return true

	default:
		return false
	}
}
