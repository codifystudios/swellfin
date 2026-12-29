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

// Principal is an authenticated caller. The ID of a service is that of its token.
type Principal struct {
	Kind Kind
	ID   uuid.UUID
}

// User is a person with an account.
func User(id uuid.UUID) Principal { return Principal{Kind: KindUser, ID: id} }

// Service is the holder of a service token.
func Service(tokenID uuid.UUID) Principal { return Principal{Kind: KindService, ID: tokenID} }

// Valid reports whether the principal names a caller.
func (p Principal) Valid() bool {
	return (p.Kind == KindUser || p.Kind == KindService) && p.ID != uuid.Nil
}

// ActorType is how audit events name this kind of caller. It is empty, and so
// rejected by the audit log, for an invalid principal.
func (p Principal) ActorType() auditevent.ActorType {
	switch p.Kind {
	case KindUser:
		return auditevent.ActorTypeUser
	case KindService:
		return auditevent.ActorTypeService
	default:
		return ""
	}
}

// String names the kind for logs.
func (k Kind) String() string {
	switch k {
	case KindUser:
		return "user"
	case KindService:
		return "service"
	default:
		return "none"
	}
}
