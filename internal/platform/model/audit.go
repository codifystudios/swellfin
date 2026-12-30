package model

import "slices"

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
