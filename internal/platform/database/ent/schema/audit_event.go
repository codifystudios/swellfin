package schema

import (
	"time"

	"entgo.io/ent/dialect/entsql"
	entschema "entgo.io/ent/schema"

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

// Annotations adds the rules the database enforces.
func (AuditEvent) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Checks: map[string]string{
				"audit_event_actor_type_valid":     "actor_type IN ('user', 'system', 'service')",
				"audit_event_outcome_valid":        "outcome IN ('success', 'denied', 'failure')",
				"audit_event_action_length":        "char_length(action) BETWEEN 1 AND 120",
				"audit_event_resource_type_length": "char_length(resource_type) BETWEEN 1 AND 64",
			},
		},
	}
}
