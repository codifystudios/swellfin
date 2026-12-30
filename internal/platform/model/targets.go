package model

import "slices"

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
