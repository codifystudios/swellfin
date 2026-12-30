package model

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

// ActorType is who caused an audit event.
type ActorType string

// The values of ActorType.
const (
	ActorTypeUser    ActorType = "user"
	ActorTypeSystem  ActorType = "system"
	ActorTypeService ActorType = "service"
)

// Values lists every ActorType; Ent reads it from the type.
func (ActorType) Values() []string {
	return []string{"user", "system", "service"}
}

// Valid reports whether the value is one of them.
func (v ActorType) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// Outcome is how an audited action ended.
type Outcome string

// The values of Outcome.
const (
	OutcomeSuccess Outcome = "success"
	OutcomeDenied  Outcome = "denied"
	OutcomeFailure Outcome = "failure"
)

// Values lists every Outcome; Ent reads it from the type.
func (Outcome) Values() []string {
	return []string{"success", "denied", "failure"}
}

// Valid reports whether the value is one of them.
func (v Outcome) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// AuditEvent records who did what. It is never changed.
type AuditEvent struct {
	ID           uuid.UUID  `gorm:"primaryKey;<-:create"`
	WorkspaceID  *uuid.UUID `gorm:"<-:create"`
	ActorType    ActorType  `gorm:"<-:create"`
	ActorID      *uuid.UUID `gorm:"<-:create"`
	Action       string     `gorm:"<-:create"`
	ResourceType string     `gorm:"<-:create"`
	ResourceID   *uuid.UUID `gorm:"<-:create"`
	Outcome      Outcome    `gorm:"<-:create"`
	RequestID    *uuid.UUID `gorm:"<-:create"`
	CreatedAt    time.Time  `gorm:"<-:create"`
}

// TableName names the table.
func (AuditEvent) TableName() string { return "audit_events" }
