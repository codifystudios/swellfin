package schema

import (
	"time"

	entschema "entgo.io/ent/schema"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

// nameLength bounds the names people choose. Lengths count characters.
const nameLength = "char_length(name) BETWEEN 1 AND 120"

type Workspace struct {
	ent.Schema
}

func (Workspace) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New).
			Immutable(),

		field.String("name").
			NotEmpty().
			MaxLen(120),

		field.String("slug").
			NotEmpty().
			MaxLen(63).
			Unique(),

		field.Time("created_at").
			Default(time.Now).
			Immutable(),

		field.Time("updated_at").
			Default(time.Now).
			UpdateDefault(time.Now),
	}
}

func (Workspace) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("memberships", WorkspaceMembership.Type),

		edge.To("projects", Project.Type),

		edge.To("deployment_targets", DeploymentTarget.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),

		edge.To("secrets", Secret.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),
		edge.To("service_tokens", ServiceToken.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),
		edge.To("operations", Operation.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),
	}
}

// Annotations adds the rules the database enforces.
func (Workspace) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Checks: map[string]string{
				"workspace_name_length": nameLength,
				"workspace_slug_length": "char_length(slug) BETWEEN 1 AND 63",
			},
		},
	}
}
