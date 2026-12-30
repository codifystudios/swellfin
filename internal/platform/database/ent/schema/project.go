package schema

import (
	"time"

	entschema "entgo.io/ent/schema"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

type Project struct {
	ent.Schema
}

func (Project) Fields() []ent.Field {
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

func (Project) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("workspace", Workspace.Type).
			Ref("projects").
			Field("workspace_id").
			Unique().
			Required().
			Immutable(),

		edge.To("environments", Environment.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),

		edge.To("secrets", Secret.Type).
			Annotations(
				entsql.OnDelete(entsql.Restrict),
			),
	}
}

func (Project) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("workspace_id", "slug").
			Unique(),
	}
}

// Annotations adds the rules the database enforces.
func (Project) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Checks: map[string]string{
				"project_name_length":        nameLength,
				"project_slug_length":        "char_length(slug) BETWEEN 1 AND 63",
				"project_description_length": "char_length(description) <= 1000",
			},
		},
	}
}
