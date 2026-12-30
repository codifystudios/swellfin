package schema

import (
	"time"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

type AuditEvent struct {
	ent.Schema
}

func (AuditEvent) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New).
			Immutable(),

		field.UUID("workspace_id", uuid.UUID{}).
			Optional().
			Nillable().
			Immutable(),

		field.Enum("actor_type").
			GoType(model.ActorType("")).
			Immutable(),

		field.UUID("actor_id", uuid.UUID{}).
			Optional().
			Nillable().
			Immutable(),

		field.String("action").
			NotEmpty().
			MaxLen(120).
			Immutable(),

		field.String("resource_type").
			NotEmpty().
			MaxLen(64).
			Immutable(),

		field.UUID("resource_id", uuid.UUID{}).
			Optional().
			Nillable().
			Immutable(),

		field.Enum("outcome").
			GoType(model.Outcome("")).
			Immutable(),

		field.UUID("request_id", uuid.UUID{}).
			Optional().
			Nillable().
			Immutable(),

		field.Time("created_at").
			Default(time.Now).
			Immutable(),
	}
}

func (AuditEvent) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields(
			"workspace_id",
			"created_at",
			"id",
		),
	}
}
