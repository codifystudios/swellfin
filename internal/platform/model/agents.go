package model

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

// CredentialState is the lifecycle of an agent certificate.
type CredentialState string

// The values of CredentialState.
const (
	CredentialStatePending CredentialState = "pending"
	CredentialStateActive  CredentialState = "active"
	CredentialStateRevoked CredentialState = "revoked"
)

// Values lists every CredentialState; Ent reads it from the type.
func (CredentialState) Values() []string {
	return []string{"pending", "active", "revoked"}
}

// Valid reports whether the value is one of them.
func (v CredentialState) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// CommandState is the lifecycle of an agent command.
type CommandState string

// The values of CommandState.
const (
	CommandStateQueued    CommandState = "queued"
	CommandStateLeased    CommandState = "leased"
	CommandStateSucceeded CommandState = "succeeded"
	CommandStateFailed    CommandState = "failed"
	CommandStateExpired   CommandState = "expired"
	CommandStateCanceled  CommandState = "canceled"
)

// Values lists every CommandState; Ent reads it from the type.
func (CommandState) Values() []string {
	return []string{"queued", "leased", "succeeded", "failed", "expired", "canceled"}
}

// Valid reports whether the value is one of them.
func (v CommandState) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// CommandKind is what an agent is asked to do.
type CommandKind string

// The values of CommandKind.
const (
	CommandKindNoop CommandKind = "noop"
)

// Values lists every CommandKind; Ent reads it from the type.
func (CommandKind) Values() []string {
	return []string{"noop"}
}

// Valid reports whether the value is one of them.
func (v CommandKind) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// Agent is the agent enrolled on a target.
type Agent struct {
	ID               uuid.UUID `gorm:"primaryKey;<-:create"`
	TargetID         uuid.UUID `gorm:"<-:create"`
	SessionID        *uuid.UUID
	ProtocolVersion  *int
	AgentVersion     string
	SessionStartedAt *time.Time
	LastSeenAt       *time.Time
	CreatedAt        time.Time `gorm:"<-:create"`
	UpdatedAt        time.Time
	RevokedAt        *time.Time
}

// TableName names the table.
func (Agent) TableName() string { return "agents" }

// AgentCredential is a client certificate of an agent.
type AgentCredential struct {
	ID                   uuid.UUID `gorm:"primaryKey;<-:create"`
	AgentID              uuid.UUID `gorm:"<-:create"`
	CertificateDER       []byte    `gorm:"<-:create" json:"-"`
	Fingerprint          []byte    `gorm:"<-:create"`
	PublicKeyFingerprint []byte    `gorm:"<-:create"`
	IssuerFingerprint    []byte    `gorm:"<-:create"`
	State                CredentialState
	NotBefore            time.Time `gorm:"<-:create"`
	ExpiresAt            time.Time `gorm:"<-:create"`
	CreatedAt            time.Time `gorm:"<-:create"`
	ActivatedAt          *time.Time
	RevokedAt            *time.Time
}

// TableName names the table.
func (AgentCredential) TableName() string { return "agent_credentials" }

// String keeps the certificate out of logs.
func (c AgentCredential) String() string { return "AgentCredential(" + c.ID.String() + ")" }

// AgentEnrollmentToken is a one-time token that enrolls an agent.
type AgentEnrollmentToken struct {
	ID         uuid.UUID `gorm:"primaryKey;<-:create"`
	TargetID   uuid.UUID `gorm:"<-:create"`
	CreatedBy  uuid.UUID `gorm:"<-:create"`
	TokenHash  []byte    `gorm:"<-:create" json:"-"`
	CreatedAt  time.Time `gorm:"<-:create"`
	ExpiresAt  time.Time `gorm:"<-:create"`
	ConsumedAt *time.Time
	RevokedAt  *time.Time
}

// TableName names the table.
func (AgentEnrollmentToken) TableName() string { return "agent_enrollment_tokens" }

// String keeps the token hash out of logs.
func (t AgentEnrollmentToken) String() string { return "AgentEnrollmentToken(" + t.ID.String() + ")" }

// AgentCommand is work queued for an agent.
type AgentCommand struct {
	ID                uuid.UUID   `gorm:"primaryKey;<-:create"`
	AgentID           uuid.UUID   `gorm:"<-:create"`
	RequestedBy       uuid.UUID   `gorm:"<-:create"`
	Kind              CommandKind `gorm:"<-:create"`
	State             CommandState
	AttemptCount      int
	MaxAttempts       int `gorm:"<-:create"`
	DeliveryID        *uuid.UUID
	DeliverySessionID *uuid.UUID
	LeaseExpiresAt    *time.Time
	ErrorCode         string
	CreatedAt         time.Time `gorm:"<-:create"`
	UpdatedAt         time.Time
	ExpiresAt         time.Time `gorm:"<-:create"`
	FinishedAt        *time.Time
}

// TableName names the table.
func (AgentCommand) TableName() string { return "agent_commands" }
