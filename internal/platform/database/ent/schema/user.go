package schema

import (
	"time"

	"entgo.io/ent/dialect/entsql"
	entschema "entgo.io/ent/schema"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

type User struct {
	ent.Schema
}

func (User) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New).
			Immutable(),

		field.String("email").
			NotEmpty().
			MaxLen(254).
			Unique(),

		field.String("display_name").
			NotEmpty().
			MaxLen(120),

		field.String("password_hash").
			NotEmpty().
			Sensitive(),

		field.Bool("is_active").
			Default(true),

		field.Time("created_at").
			Default(time.Now).
			Immutable(),

		field.Time("updated_at").
			Default(time.Now).
			UpdateDefault(time.Now),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("memberships", WorkspaceMembership.Type),
	}
}

// Annotations adds the rules the database enforces.
func (User) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Checks: map[string]string{
				"user_email_length":          "char_length(email) BETWEEN 1 AND 254",
				"user_display_name_length":   "char_length(display_name) BETWEEN 1 AND 120",
				"user_password_hash_present": "password_hash <> ''",
			},
		},
	}
}
