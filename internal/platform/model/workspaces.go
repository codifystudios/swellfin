package model

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

// Role is what a member or service token may do in a workspace.
type Role string

// The values of Role.
const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
	RoleViewer Role = "viewer"
)

// Values lists every Role; Ent reads it from the type.
func (Role) Values() []string {
	return []string{"owner", "admin", "member", "viewer"}
}

// Valid reports whether the value is one of them.
func (v Role) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// Workspace owns everything else.
type Workspace struct {
	ID        uuid.UUID `gorm:"primaryKey;<-:create"`
	Name      string
	Slug      string
	CreatedAt time.Time `gorm:"<-:create"`
	UpdatedAt time.Time
}

// TableName names the table.
func (Workspace) TableName() string { return "workspaces" }

// WorkspaceMembership gives a user a role in a workspace.
type WorkspaceMembership struct {
	ID          uuid.UUID `gorm:"primaryKey;<-:create"`
	UserID      uuid.UUID `gorm:"<-:create"`
	WorkspaceID uuid.UUID `gorm:"<-:create"`
	Role        Role
	CreatedAt   time.Time `gorm:"<-:create"`
	UpdatedAt   time.Time
}

// TableName names the table.
func (WorkspaceMembership) TableName() string { return "workspace_memberships" }

// ServiceToken lets a service act in one workspace.
type ServiceToken struct {
	ID          uuid.UUID `gorm:"primaryKey;<-:create"`
	WorkspaceID uuid.UUID `gorm:"<-:create"`
	Name        string    `gorm:"<-:create"`
	Role        Role      `gorm:"<-:create"`
	TokenHash   []byte    `gorm:"<-:create" json:"-"`
	// CreatedBy is nil for a token made by the operator.
	CreatedBy *uuid.UUID `gorm:"<-:create"`
	CreatedAt time.Time  `gorm:"<-:create"`
	ExpiresAt time.Time  `gorm:"<-:create"`
	RevokedAt *time.Time
}

// TableName names the table.
func (ServiceToken) TableName() string { return "service_tokens" }

// String keeps the token hash out of logs.
func (t ServiceToken) String() string { return "ServiceToken(" + t.ID.String() + ")" }
