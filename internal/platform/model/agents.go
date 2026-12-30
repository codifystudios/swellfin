package model

import "slices"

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
