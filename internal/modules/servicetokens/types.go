package servicetokens

import (
	"errors"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/security"
)

var (
	ErrInvalidInput = errors.New("invalid service token input")
	ErrNotFound     = errors.New("service token not found")
)

const (
	defaultLifetimeDays = 90
	maxLifetimeDays     = 365
	maxNameRunes        = 120
)

// CreateInput describes a new token. A nil ExpiresInDays means the default.
type CreateInput struct {
	Name          string
	Role          string
	ExpiresInDays *int
}

// Summary is what can be read about a token. It never holds the token.
type Summary struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
	// CreatedBy is nil for a token made on the command line.
	CreatedBy *string    `json:"createdBy"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	RevokedAt *time.Time `json:"revokedAt"`
}

// Created carries the token for its one-time delivery.
type Created struct {
	Summary Summary
	Token   security.Token
}
