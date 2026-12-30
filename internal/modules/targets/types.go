package targets

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

// Provider is the runtime of a target.
type Provider = model.Provider

// The selectable providers.
const (
	ProviderDocker = model.ProviderDocker
	ProviderPodman = model.ProviderPodman
)

// ProviderDefinition describes a selectable target kind. It does not
// imply that a particular host has connected or is ready for deployments.
type ProviderDefinition struct {
	ID          Provider `json:"id" enum:"docker,podman"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
}

type ProvidersResponse struct {
	Providers []ProviderDefinition `json:"providers"`
}

type Summary struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspaceId"`
	Name        string     `json:"name"`
	Slug        string     `json:"slug"`
	Description string     `json:"description"`
	Provider    Provider   `json:"provider" enum:"docker,podman"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
	ArchivedAt  *time.Time `json:"archivedAt"`
}

type CreateInput struct {
	Name        string   `json:"name"`
	Slug        string   `json:"slug"`
	Description string   `json:"description"`
	Provider    Provider `json:"provider"`
}

// The provider is immutable. Changing it requires creating a new target.
type UpdateInput struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type UpdateResult struct {
	Target  Summary
	Changed bool
}

type LifecycleResult struct {
	Target  Summary
	Changed bool
}

type ListResponse struct {
	Targets []Summary `json:"targets"`
}

func providerCatalog() []ProviderDefinition {
	return []ProviderDefinition{
		{
			ID:          ProviderDocker,
			Name:        "Docker Engine",
			Description: "Docker host, including supported Compose workloads.",
		},
		{
			ID:          ProviderPodman,
			Name:        "Podman",
			Description: "Podman host, including supported Compose workloads.",
		},
	}
}

func isSupportedProvider(provider Provider) bool {
	for _, definition := range providerCatalog() {
		if definition.ID == provider {
			return true
		}
	}

	return false
}

func (s *Service) ListProviders(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
) ([]ProviderDefinition, error) {
	if err := s.authorizeRead(ctx, caller, workspaceID); err != nil {
		return nil, err
	}

	return providerCatalog(), nil
}
