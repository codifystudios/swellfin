package model

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

// Provider is the runtime of a deployment target.
type Provider string

// The values of Provider.
const (
	ProviderDocker Provider = "docker"
	ProviderPodman Provider = "podman"
)

// Values lists every Provider; Ent reads it from the type.
func (Provider) Values() []string {
	return []string{"docker", "podman"}
}

// Valid reports whether the value is one of them.
func (v Provider) Valid() bool {
	return slices.Contains(v.Values(), string(v))
}

// DeploymentTarget is a host that workloads can be deployed to.
type DeploymentTarget struct {
	ID          uuid.UUID `gorm:"primaryKey;<-:create"`
	WorkspaceID uuid.UUID `gorm:"<-:create"`
	Name        string
	Slug        string
	Description string
	Provider    Provider  `gorm:"<-:create"`
	CreatedAt   time.Time `gorm:"<-:create"`
	UpdatedAt   time.Time
	ArchivedAt  *time.Time
}

// TableName names the table.
func (DeploymentTarget) TableName() string { return "deployment_targets" }
