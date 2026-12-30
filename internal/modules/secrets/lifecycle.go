package secrets

import (
	"context"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func (s *Service) Disable(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID uuid.UUID,
) (MutationResult, error) {
	return s.setDisabled(
		ctx,
		caller,
		scope,
		secretID,
		true,
	)
}

func (s *Service) Enable(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID uuid.UUID,
) (MutationResult, error) {
	return s.setDisabled(
		ctx,
		caller,
		scope,
		secretID,
		false,
	)
}

func (s *Service) setDisabled(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID uuid.UUID,
	disabled bool,
) (MutationResult, error) {
	if secretID == uuid.Nil {
		return MutationResult{}, ErrInvalidInput
	}

	ctx = ensureRequestID(ctx)

	action := audit.ActionSecretEnabled

	if disabled {
		action = audit.ActionSecretDisabled
	}

	var result MutationResult

	err := s.withScope(
		ctx,
		caller,
		scope,
		writeAccess,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findSecret(
				ctx,
				orm,
				scope,
				secretID,
				true,
			)
			if err != nil {
				return err
			}

			version, err := currentVersion(
				ctx,
				orm,
				record.ID,
			)
			if err != nil {
				return err
			}

			currentlyDisabled := record.DisabledAt != nil

			if currentlyDisabled == disabled {
				result = MutationResult{
					Secret: toSummary(
						scope,
						record,
						version,
					),
					Changed: false,
				}

				return nil
			}

			now := time.Now().UTC()

			var disabledAt *time.Time
			if disabled {
				disabledAt = &now
			}

			record, err = updateSecret(ctx, orm, record.ID, map[string]any{
				"updated_at":  now,
				"disabled_at": disabledAt,
			})
			if err != nil {
				return err
			}

			if err := recordAudit(
				ctx,
				tx.Session,
				caller,
				scope,
				record.ID,
				action,
			); err != nil {
				return err
			}

			result = MutationResult{
				Secret: toSummary(
					scope,
					record,
					version,
				),
				Changed: true,
			}

			return nil
		},
	)
	if err != nil {
		return MutationResult{}, err
	}

	if result.Changed {
		logMutation(
			ctx,
			caller,
			scope,
			result.Secret.ID,
			action,
		)
	}

	return result, nil
}

type DeleteInput struct {
	ConfirmationName string `json:"confirmationName"`
}

type DeleteResult struct {
	WorkspaceID string `json:"workspaceId"`
	SecretID    string `json:"secretId"`
}

func (s *Service) Delete(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID uuid.UUID,
	input DeleteInput,
) (DeleteResult, error) {
	if secretID == uuid.Nil ||
		input.ConfirmationName == "" {
		return DeleteResult{}, ErrInvalidInput
	}

	ctx = ensureRequestID(ctx)

	var result DeleteResult

	err := s.withScope(
		ctx,
		caller,
		scope,
		ownerWriteAccess,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findSecret(
				ctx,
				orm,
				scope,
				secretID,
				true,
			)
			if err != nil {
				return err
			}

			if record.DisabledAt == nil {
				return ErrConflict
			}

			if input.ConfirmationName != record.Name {
				return ErrInvalidInput
			}

			// Remove encrypted versions explicitly. Never
			// decrypt secret values during deletion.
			err = orm.Where("secret_id = ?", record.ID).Delete(&model.SecretVersion{}).Error
			if database.IsConstraintError(err) {
				return ErrConflict
			}
			if err != nil {
				return err
			}

			deletion := orm.
				Where(
					"id = ? AND workspace_id = ? AND name = ? AND disabled_at IS NOT NULL",
					record.ID, scope.WorkspaceID, record.Name,
				).
				Delete(&model.Secret{})
			if database.IsConstraintError(deletion.Error) {
				return ErrConflict
			}
			if deletion.Error != nil {
				return deletion.Error
			}
			if deletion.RowsAffected != 1 {
				return ErrConflict
			}

			// Historical audit events are retained.
			// The deletion and its audit event must commit
			// together.
			if err := recordAudit(
				ctx,
				tx.Session,
				caller,
				scope,
				record.ID,
				audit.ActionSecretDeleted,
			); err != nil {
				return err
			}

			result = DeleteResult{
				WorkspaceID: scope.WorkspaceID.String(),
				SecretID:    record.ID.String(),
			}

			return nil
		},
	)
	if err != nil {
		return DeleteResult{}, err
	}

	logMutation(
		ctx,
		caller,
		scope,
		result.SecretID,
		audit.ActionSecretDeleted,
	)

	return result, nil
}
