package secrets

import (
	"context"
	"time"

	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

const maxVersionNumber int64 = 1<<63 - 1

func (s *Service) UpdateValue(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID uuid.UUID,
	input UpdateValueInput,
) (MutationResult, error) {
	if secretID == uuid.Nil {
		return MutationResult{}, ErrInvalidInput
	}

	ctx = ensureRequestID(ctx)

	var result MutationResult

	err := s.withScope(
		ctx,
		caller,
		scope,
		writeAccess,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			if err := validateUpdateValueInput(
				input,
			); err != nil {
				return err
			}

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

			if version == maxVersionNumber {
				return ErrConflict
			}

			nextVersion := version + 1

			if err := s.insertVersion(
				ctx,
				orm,
				record,
				nextVersion,
				input.Value,
			); err != nil {
				return err
			}

			record, err = updateSecret(ctx, orm, record.ID, map[string]any{"updated_at": time.Now().UTC()})
			if err != nil {
				return err
			}

			if err := recordAudit(
				ctx,
				tx.Session,
				caller,
				scope,
				record.ID,
				audit.ActionSecretValueUpdated,
			); err != nil {
				return err
			}

			result = MutationResult{
				Secret: toSummary(
					scope,
					record,
					nextVersion,
				),
				Changed: true,
			}

			return nil
		},
	)
	if err != nil {
		return MutationResult{}, err
	}

	logMutation(
		ctx,
		caller,
		scope,
		result.Secret.ID,
		audit.ActionSecretValueUpdated,
	)

	return result, nil
}

func (s *Service) ListVersions(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID uuid.UUID,
) ([]VersionSummary, error) {
	if secretID == uuid.Nil {
		return nil, ErrInvalidInput
	}

	result := make([]VersionSummary, 0)

	err := s.withScope(
		ctx,
		caller,
		scope,
		readAccess,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findSecret(
				ctx,
				orm,
				scope,
				secretID,
				false,
			)
			if err != nil {
				return err
			}

			var versions []model.SecretVersion

			// Only what is listed: no encrypted material is loaded.
			err = orm.Select("id", "version", "created_at").
				Where("secret_id = ?", record.ID).
				Order("version DESC").
				Find(&versions).Error
			if err != nil {
				return err
			}

			for _, version := range versions {
				result = append(
					result,
					VersionSummary{
						ID:        version.ID.String(),
						Version:   version.Version,
						CreatedAt: version.CreatedAt,
					},
				)
			}

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return result, nil
}

func (s *Service) insertVersion(
	ctx context.Context,
	db *gorm.DB,
	record model.Secret,
	version int64,
	value []byte,
) error {
	if s.encryption == nil {
		return ErrEncryptionUnavailable
	}

	if version <= 0 {
		return ErrInvalidInput
	}

	if err := validateValue(value); err != nil {
		return err
	}

	versionID := uuid.New()

	binding := encryptionBinding(
		record,
		versionID,
	)

	envelope, err := s.encryption.Seal(
		ctx,
		binding,
		value,
	)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return ErrEncryptionUnavailable
	}

	return db.WithContext(ctx).Create(&model.SecretVersion{
		ID:            versionID,
		SecretID:      record.ID,
		Version:       version,
		FormatVersion: envelope.FormatVersion,
		Algorithm:     envelope.Algorithm,
		Ciphertext:    envelope.Ciphertext,
		KeyProvider:   envelope.WrappedKey.Ref.Provider,
		KeyID:         envelope.WrappedKey.Ref.KeyID,
		KeyVersion:    int64(envelope.WrappedKey.Version),
		WrappedKey:    envelope.WrappedKey.Ciphertext,
	}).Error
}

func encryptionBinding(
	record model.Secret,
	versionID uuid.UUID,
) encryption.Binding {
	binding := encryption.Binding{
		WorkspaceID: record.WorkspaceID,
		SecretID:    record.ID,
		VersionID:   versionID,
	}

	if record.ProjectID != nil {
		binding.ProjectID = *record.ProjectID
	}

	if record.EnvironmentID != nil {
		binding.EnvironmentID = *record.EnvironmentID
	}

	return binding
}

func currentVersion(
	ctx context.Context,
	db *gorm.DB,
	secretID uuid.UUID,
) (int64, error) {
	versions, err := latestVersions(
		ctx,
		db,
		[]uuid.UUID{secretID},
	)
	if err != nil {
		return 0, err
	}

	version, exists := versions[secretID]

	if !exists || version <= 0 {
		return 0, ErrInternal
	}

	return version, nil
}

func (s *Service) Create(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	input CreateInput,
) (Summary, error) {
	ctx = ensureRequestID(ctx)

	var result Summary

	err := s.withScope(
		ctx,
		caller,
		scope,
		writeAccess,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			if err := validateCreateInput(input); err != nil {
				return err
			}

			// The IDs are part of what the value is bound to when it is
			// encrypted, so they are set before.
			record := model.Secret{
				ID:          uuid.New(),
				WorkspaceID: scope.WorkspaceID,
				Name:        input.Name,
			}

			switch scope.Type() {
			case ScopeProject:
				projectID := scope.ProjectID
				record.ProjectID = &projectID

			case ScopeEnvironment:
				environmentID := scope.EnvironmentID
				record.EnvironmentID = &environmentID
			}

			err := orm.Create(&record).Error
			if database.IsConstraintError(err) {
				return ErrConflict
			}

			if err != nil {
				return err
			}

			const initialVersion int64 = 1

			if err := s.insertVersion(
				ctx,
				orm,
				record,
				initialVersion,
				input.Value,
			); err != nil {
				return err
			}

			if err := recordAudit(
				ctx,
				tx.Session,
				caller,
				scope,
				record.ID,
				audit.ActionSecretCreated,
			); err != nil {
				return err
			}

			result = toSummary(
				scope,
				record,
				initialVersion,
			)

			return nil
		},
	)
	if err != nil {
		return Summary{}, err
	}

	logMutation(
		ctx,
		caller,
		scope,
		result.ID,
		audit.ActionSecretCreated,
	)

	return result, nil
}
