package schema

import (
	"time"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	entschema "entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

type WorkspaceMembership struct {
	ent.Schema
}

func (WorkspaceMembership) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New).
			Immutable(),

		field.UUID("user_id", uuid.UUID{}).
			Immutable(),

		field.UUID("workspace_id", uuid.UUID{}).
			Immutable(),

		field.Enum("role").
			GoType(model.Role("")).
			Default("member"),

		field.Time("created_at").
			Default(time.Now).
			Immutable(),

		field.Time("updated_at").
			Default(time.Now).
			UpdateDefault(time.Now),
	}
}

func (WorkspaceMembership) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).
			Ref("memberships").
			Field("user_id").
			Unique().
			Required().
			Immutable(),

		edge.From("workspace", Workspace.Type).
			Ref("memberships").
			Field("workspace_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (WorkspaceMembership) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("workspace_id", "user_id").
			Unique(),

		index.Fields("user_id"),
	}
}

// ServiceToken lets a service act in one workspace with one role.
type ServiceToken struct {
	ent.Schema
}

func (ServiceToken) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New).
			Immutable(),

		field.UUID("workspace_id", uuid.UUID{}).
			Immutable(),

		field.String("name").
			NotEmpty().
			MaxLen(120).
			Immutable(),

		field.Enum("role").
			GoType(model.Role("")).
			Immutable(),

		field.Bytes("token_hash").
			Sensitive().
			Immutable(),

		field.UUID("created_by", uuid.UUID{}).
			Optional().
			Nillable().
			Immutable(),

		field.Time("created_at").
			Default(time.Now).
			Immutable(),

		field.Time("expires_at").
			Immutable(),

		field.Time("revoked_at").
			Optional().
			Nillable(),
	}
}

func (ServiceToken) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("workspace", Workspace.Type).
			Ref("service_tokens").
			Field("workspace_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (ServiceToken) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("token_hash").
			Unique(),

		index.Fields("workspace_id", "created_at"),
	}
}

func (ServiceToken) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		&entsql.Annotation{
			Checks: map[string]string{
				"service_token_name_length": nameLength,
				"service_token_role_valid":  "role IN ('owner', 'admin', 'member', 'viewer')",
				"service_token_hash_length": `
					octet_length(token_hash) = 32
				`,

				// Hours, because days depend on the session time zone.
				"service_token_expiration": `
					expires_at > created_at AND
					expires_at <= created_at + INTERVAL '8760 hours'
				`,

				"service_token_revoked_at": `
					revoked_at IS NULL OR
					revoked_at >= created_at
				`,
			},
		},
	}
}

// Annotations adds the rules the database enforces.
func (WorkspaceMembership) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Checks: map[string]string{
				"workspace_membership_role_valid": "role IN ('owner', 'admin', 'member', 'viewer')",
			},
		},
	}
}
