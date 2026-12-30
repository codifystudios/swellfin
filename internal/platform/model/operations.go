package model

import "slices"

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
