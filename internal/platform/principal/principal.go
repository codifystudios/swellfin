// Package principal describes who is calling: a user or a service.
package principal

import (
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
)

// Kind tells users and services apart.
type Kind uint8

// The zero Kind is invalid, so that an unset principal gets no access.
const (
	KindUser Kind = iota + 1
	KindService
)

// Principal is an authenticated caller.
type Principal struct {
	Kind Kind
	ID   uuid.UUID
}

// User is a person with an account.
func User(id uuid.UUID) Principal { return Principal{Kind: KindUser, ID: id} }

// Valid reports whether the principal names a caller.
func (p Principal) Valid() bool {
	return (p.Kind == KindUser || p.Kind == KindService) && p.ID != uuid.Nil
}

// ActorType is how audit events name this kind of caller.
func (p Principal) ActorType() auditevent.ActorType {
	if p.Kind == KindUser {
		return auditevent.ActorTypeUser
	}

	return ""
}
