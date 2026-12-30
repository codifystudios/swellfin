// Package model holds the types of the stored data.
package model

import "slices"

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
