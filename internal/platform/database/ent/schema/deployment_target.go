package schema

import (
	"time"

	entschema "entgo.io/ent/schema"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

type DeploymentTarget struct {
	ent.Schema
}

func (DeploymentTarget) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New).
			Immutable(),

		field.UUID("workspace_id", uuid.UUID{}).
			Immutable(),

		field.String("name").
			NotEmpty().
			MaxLen(120),

		field.String("slug").
			NotEmpty().
			MaxLen(63),

		field.String("description").
			MaxLen(1000).
			Default(""),

		field.Enum("provider").
			GoType(model.Provider("")).
			Immutable(),

		field.Time("created_at").
			Default(time.Now).
			Immutable(),

		field.Time("updated_at").
			Default(time.Now).
			UpdateDefault(time.Now),

		field.Time("archived_at").
			Optional().
			Nillable(),
	}
}

func (DeploymentTarget) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("workspace", Workspace.Type).
			Ref("deployment_targets").
			Field("workspace_id").
			Unique().
			Required().
			Immutable(),

		edge.To("environments", Environment.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),

		edge.To("agents", Agent.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),

		edge.To("agent_enrollment_tokens", AgentEnrollmentToken.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),
	}
}

func (DeploymentTarget) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("workspace_id", "slug").
			Unique(),
	}
}

// Annotations adds the rules the database enforces.
func (DeploymentTarget) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Checks: map[string]string{
				"deployment_target_name_length":        nameLength,
				"deployment_target_slug_length":        "char_length(slug) BETWEEN 1 AND 63",
				"deployment_target_description_length": "char_length(description) <= 1000",
				"deployment_target_provider_valid":     "provider IN ('docker', 'podman')",
			},
		},
	}
}
