package schema

import (
	"time"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	entSchema "entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"

	"github.com/google/uuid"
)

type AgentCommand struct {
	ent.Schema
}

func (AgentCommand) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New).
			Immutable(),

		field.UUID("agent_id", uuid.UUID{}).
			Immutable(),

		field.UUID("requested_by", uuid.UUID{}).
			Immutable(),

		field.Enum("kind").
			GoType(model.CommandKind("")).
			Immutable(),

		field.Enum("state").
			GoType(model.CommandState("")).
			Default("queued"),

		field.Int("attempt_count").
			Min(0).
			Max(5).
			Default(0),

		field.Int("max_attempts").
			Min(1).
			Max(5).
			Default(3).
			Immutable(),

		field.UUID("delivery_id", uuid.UUID{}).
			Optional().
			Nillable(),

		field.UUID("delivery_session_id", uuid.UUID{}).
			Optional().
			Nillable(),

		field.Time("lease_expires_at").
			Optional().
			Nillable(),

		field.String("error_code").
			MaxLen(64).
			Default(""),

		field.Time("created_at").
			Default(time.Now).
			Immutable(),

		field.Time("updated_at").
			Default(time.Now).
			UpdateDefault(time.Now),

		field.Time("expires_at").
			Immutable(),

		field.Time("finished_at").
			Optional().
			Nillable(),
	}
}

func (AgentCommand) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("agent", Agent.Type).
			Ref("commands").
			Field("agent_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (AgentCommand) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields(
			"agent_id",
			"state",
			"created_at",
			"id",
		),

		index.Fields("agent_id", "created_at"),

		index.Fields("agent_id").
			Unique().
			Annotations(
				entsql.IndexWhere("state = 'leased'"),
			),

		index.Fields("delivery_id").
			Unique(),

		index.Fields("state", "expires_at"),

		index.Fields("state", "lease_expires_at"),
	}
}

func (AgentCommand) Annotations() []entSchema.Annotation {
	return []entSchema.Annotation{
		entsql.Annotation{
			Table: "agent_commands",

			Checks: map[string]string{
				"agent_command_error_code_length": "char_length(error_code) <= 64",
				"agent_command_kind_valid": `
                    kind IN ('noop')
                `,

				"agent_command_state_valid": `
                    state IN (
                        'queued',
                        'leased',
                        'succeeded',
                        'failed',
                        'expired',
                        'canceled'
                    )
                `,

				"agent_command_attempt_bounds": `
                    max_attempts BETWEEN 1 AND 5
                    AND attempt_count BETWEEN 0 AND max_attempts
                `,

				"agent_command_expiration": `
                    expires_at > created_at
                    AND expires_at <= created_at + INTERVAL '15 minutes'
                `,

				"agent_command_delivery_consistency": `
                    (
                        attempt_count = 0
                        AND delivery_id IS NULL
                        AND delivery_session_id IS NULL
                        AND lease_expires_at IS NULL
                    )
                    OR
                    (
                        attempt_count > 0
                        AND delivery_id IS NOT NULL
                        AND delivery_session_id IS NOT NULL
                        AND lease_expires_at IS NOT NULL
                    )
                `,

				"agent_command_delivery_state": `
                    (
                        state = 'queued'
                        AND attempt_count = 0
                    )
                    OR
                    (
                        state IN ('leased', 'succeeded', 'failed')
                        AND attempt_count > 0
                    )
                    OR
                    state IN ('expired', 'canceled')
                `,

				"agent_command_lease_bounds": `
                    lease_expires_at IS NULL
                    OR
                    (
                        lease_expires_at > created_at
                        AND lease_expires_at <= expires_at
                    )
                `,

				"agent_command_finished_at": `
                    (
                        state IN (
                            'succeeded',
                            'failed',
                            'expired',
                            'canceled'
                        )
                        AND finished_at IS NOT NULL
                        AND finished_at >= created_at
                    )
                    OR
                    (
                        state IN ('queued', 'leased')
                        AND finished_at IS NULL
                    )
                `,

				"agent_command_error_consistency": `
                    (
                        state IN ('queued', 'leased', 'succeeded')
                        AND error_code = ''
                    )
                    OR
                    (
                        state = 'failed'
                        AND error_code IN (
                            'execution_failed',
                            'unsupported_command',
                            'command_expired',
                            'delivery_exhausted'
                        )
                    )
                    OR
                    (
                        state = 'expired'
                        AND error_code = 'command_expired'
                    )
                    OR
                    (
                        state = 'canceled'
                        AND error_code = 'agent_revoked'
                    )
                `,
			},
		},
	}
}
