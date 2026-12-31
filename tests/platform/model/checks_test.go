package model_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

// The database rejects values that no layer above it checks.
func TestDatabaseChecks(t *testing.T) {
	store := openStore(t)
	long := func(n int) string { return strings.Repeat("x", n) }

	inRolledBackTx(t, store, func(tx *gorm.DB) {
		r := createRows(t, tx)

		for _, test := range []struct {
			constraint, table, column string
			id                        uuid.UUID
			value                     string
		}{
			{"user_email_length", "users", "email", r.user.ID, ""},
			{"user_display_name_length", "users", "display_name", r.user.ID, long(121)},
			{"user_password_hash_present", "users", "password_hash", r.user.ID, ""},
			{"workspace_name_length", "workspaces", "name", r.workspace.ID, ""},
			{"workspace_slug_length", "workspaces", "slug", r.workspace.ID, long(64)},
			{"workspace_membership_role_valid", "workspace_memberships", "role", r.membership.ID, "root"},
			{"service_token_name_length", "service_tokens", "name", r.token.ID, long(121)},
			{"service_token_role_valid", "service_tokens", "role", r.token.ID, "root"},
			{"project_name_length", "projects", "name", r.project.ID, ""},
			{"project_slug_length", "projects", "slug", r.project.ID, long(64)},
			{"project_description_length", "projects", "description", r.project.ID, long(1001)},
			{"environment_name_length", "environments", "name", r.env.ID, long(121)},
			{"environment_slug_length", "environments", "slug", r.env.ID, ""},
			{"environment_description_length", "environments", "description", r.env.ID, long(1001)},
			{"deployment_target_name_length", "deployment_targets", "name", r.target.ID, ""},
			{"deployment_target_slug_length", "deployment_targets", "slug", r.target.ID, long(64)},
			{"deployment_target_description_length", "deployment_targets", "description", r.target.ID, long(1001)},
			{"deployment_target_provider_valid", "deployment_targets", "provider", r.target.ID, "other"},
			{"audit_event_actor_type_valid", "audit_events", "actor_type", r.event.ID, "other"},
			{"audit_event_outcome_valid", "audit_events", "outcome", r.event.ID, "other"},
			{"audit_event_action_length", "audit_events", "action", r.event.ID, ""},
			{"audit_event_resource_type_length", "audit_events", "resource_type", r.event.ID, long(65)},
			{"operation_kind_length", "operations", "kind", r.operation.ID, long(81)},
			{"operation_idempotency_key_length", "operations", "idempotency_key", r.operation.ID, ""},
			{"operation_error_code_length", "operations", "error_code", r.operation.ID, long(81)},
			{"agent_version_length", "agents", "agent_version", r.agent.ID, long(65)},
			{"agent_command_error_code_length", "agent_commands", "error_code", r.command.ID, long(65)},
			{"secret_version_algorithm_length", "secret_versions", "algorithm", r.version.ID, ""},
			{"secret_version_key_provider_length", "secret_versions", "key_provider", r.version.ID, long(65)},
			{"secret_version_key_id_length", "secret_versions", "key_id", r.version.ID, long(513)},
		} {
			// A nested transaction is a savepoint: the failure does not end tx.
			err := tx.Transaction(func(nested *gorm.DB) error {
				return nested.Table(test.table).Where("id = ?", test.id).
					UpdateColumn(test.column, test.value).Error
			})

			var violation *pgconn.PgError
			if !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != test.constraint {
				t.Errorf("%s: got %v", test.constraint, err)
			}

			if database.IsUniqueViolation(err) || !database.IsConstraintError(err) {
				t.Errorf("%s: misread as a unique violation", test.constraint)
			}
		}

		// Lengths count characters, as the service token names do.
		if err := tx.Table("projects").Where("id = ?", r.project.ID).
			UpdateColumn("name", strings.Repeat("ä", 120)).Error; err != nil {
			t.Errorf("120 characters: %v", err)
		}

		duplicate := model.Project{ID: uuid.New(), WorkspaceID: r.workspace.ID, Name: "Other", Slug: "shop"}

		err := tx.Transaction(func(nested *gorm.DB) error { return nested.Create(&duplicate).Error })
		if !database.IsUniqueViolation(err) {
			t.Errorf("duplicate slug: %v", err)
		}
	})
}

// A field that is set once stays as it was, whatever an update names.
func TestModelsKeepImmutableFields(t *testing.T) {
	store := openStore(t)

	inRolledBackTx(t, store, func(tx *gorm.DB) {
		r := createRows(t, tx)

		if err := tx.Model(&r.target).Updates(map[string]any{
			"provider": model.ProviderPodman, "name": "Renamed",
		}).Error; err != nil {
			t.Fatal(err)
		}

		var stored model.DeploymentTarget
		if err := tx.First(&stored, "id = ?", r.target.ID).Error; err != nil {
			t.Fatal(err)
		}

		if stored.Provider != model.ProviderDocker || stored.Name != "Renamed" || stored.UpdatedAt.IsZero() {
			t.Fatalf("stored target: %+v", stored)
		}
	})
}
