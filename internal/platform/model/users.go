// Package model holds the stored data: the GORM models and their value types.
// Models declare no associations, so that a write never touches another table.
package model

import (
	"time"

	"github.com/google/uuid"
)

// User is a person with an account.
type User struct {
	ID           uuid.UUID `gorm:"primaryKey;<-:create"`
	Email        string
	DisplayName  string
	PasswordHash string `json:"-"`
	IsActive     bool
	CreatedAt    time.Time `gorm:"<-:create"`
	UpdatedAt    time.Time
}

// TableName names the table.
func (User) TableName() string { return "users" }

// String keeps the password hash and the address out of logs.
func (u User) String() string { return "User(" + u.ID.String() + ")" }
