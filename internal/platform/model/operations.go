package model

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

// OperationStatus is the lifecycle of a durable operation.
type OperationStatus string

// The values of OperationStatus.
const (
	OperationStatusQueued          OperationStatus = "queued"
	OperationStatusRunning         OperationStatus = "running"
	OperationStatusRetrying        OperationStatus = "retrying"
	OperationStatusCancelRequested OperationStatus = "cancel_requested"
	OperationStatusSucceeded       OperationStatus = "succeeded"
	OperationStatusFailed          OperationStatus = "failed"
	OperationStatusCanceled        OperationStatus = "canceled"
)

// Values lists every OperationStatus; Ent reads it from the type.
func (OperationStatus) Values() []string {
	return []string{"queued", "running", "retrying", "cancel_requested", "succeeded", "failed", "canceled"}
}

// Valid reports whether the value is one of them.
func (v OperationStatus) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// Operation is a durable background operation.
type Operation struct {
	ID                uuid.UUID  `gorm:"primaryKey;<-:create"`
	WorkspaceID       uuid.UUID  `gorm:"<-:create"`
	RequestedBy       *uuid.UUID `gorm:"<-:create"`
	Kind              string     `gorm:"<-:create"`
	IdempotencyKey    string     `gorm:"<-:create" json:"-"`
	Status            OperationStatus
	RiverJobID        int64
	AttemptCount      int
	MaxAttempts       int `gorm:"<-:create"`
	TimeoutSeconds    int `gorm:"<-:create"`
	RunToken          *uuid.UUID
	ErrorCode         string
	CreatedAt         time.Time `gorm:"<-:create"`
	UpdatedAt         time.Time
	StartedAt         *time.Time
	FinishedAt        *time.Time
	CancelRequestedAt *time.Time
}

// TableName names the table.
func (Operation) TableName() string { return "operations" }

// String keeps the idempotency key out of logs.
func (o Operation) String() string { return "Operation(" + o.ID.String() + ")" }
