package model

import (
	"time"

	"github.com/google/uuid"
)

// Secret is a named value of a workspace, project or environment.
type Secret struct {
	ID            uuid.UUID  `gorm:"primaryKey;<-:create"`
	WorkspaceID   uuid.UUID  `gorm:"<-:create"`
	ProjectID     *uuid.UUID `gorm:"<-:create"`
	EnvironmentID *uuid.UUID `gorm:"<-:create"`
	Name          string     `gorm:"<-:create"`
	CreatedAt     time.Time  `gorm:"<-:create"`
	UpdatedAt     time.Time
	DisabledAt    *time.Time
}

// TableName names the table.
func (Secret) TableName() string { return "secrets" }

// SecretVersion is one encrypted value of a secret. Only the key wrapping can
// change.
type SecretVersion struct {
	ID            uuid.UUID `gorm:"primaryKey;<-:create"`
	SecretID      uuid.UUID `gorm:"<-:create"`
	Version       int64     `gorm:"<-:create"`
	FormatVersion int       `gorm:"<-:create"`
	Algorithm     string    `gorm:"<-:create"`
	Ciphertext    []byte    `gorm:"<-:create" json:"-"`
	KeyProvider   string
	KeyID         string
	KeyVersion    int64
	WrappedKey    []byte    `json:"-"`
	CreatedAt     time.Time `gorm:"<-:create"`
	RewrappedAt   *time.Time
}

// TableName names the table.
func (SecretVersion) TableName() string { return "secret_versions" }

// String keeps the encrypted material out of logs.
func (v SecretVersion) String() string { return "SecretVersion(" + v.ID.String() + ")" }
