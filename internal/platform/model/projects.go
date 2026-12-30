package model

import (
	"time"

	"github.com/google/uuid"
)

// Project groups environments.
type Project struct {
	ID          uuid.UUID `gorm:"primaryKey;<-:create"`
	WorkspaceID uuid.UUID `gorm:"<-:create"`
	Name        string
	Slug        string
	Description string
	CreatedAt   time.Time `gorm:"<-:create"`
	UpdatedAt   time.Time
	ArchivedAt  *time.Time
}

// TableName names the table.
func (Project) TableName() string { return "projects" }

// Environment is a stage of a project.
type Environment struct {
	ID                 uuid.UUID `gorm:"primaryKey;<-:create"`
	ProjectID          uuid.UUID `gorm:"<-:create"`
	DeploymentTargetID *uuid.UUID
	Name               string
	Slug               string
	Description        string
	CreatedAt          time.Time `gorm:"<-:create"`
	UpdatedAt          time.Time
	ArchivedAt         *time.Time
}

// TableName names the table.
func (Environment) TableName() string { return "environments" }
