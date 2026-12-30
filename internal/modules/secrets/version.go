package secrets

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/secretversion"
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
			txClient := tx.Ent

			if err := validateUpdateValueInput(
				input,
			); err != nil {
				return err
			}

			record, err := findSecret(
				ctx,
				txClient,
				scope,
				secretID,
				true,
			)
			if err != nil {
				return err
			}

			version, err := currentVersion(
				ctx,
				txClient,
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
				txClient,
				record,
				nextVersion,
				input.Value,
			); err != nil {
				return err
			}

			record, err = txClient.Secret.
				UpdateOneID(record.ID).
				SetUpdatedAt(time.Now().UTC()).
				Save(ctx)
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
			txClient := tx.Ent

			record, err := findSecret(
				ctx,
				txClient,
				scope,
				secretID,
				false,
			)
			if err != nil {
				return err
			}

			versions, err := txClient.SecretVersion.
				Query().
				Where(
					secretversion.SecretIDEQ(record.ID),
				).
				Order(
					ent.Desc(secretversion.FieldVersion),
				).
				Select(
					secretversion.FieldID,
					secretversion.FieldVersion,
					secretversion.FieldCreatedAt,
				).
				All(ctx)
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
	client *ent.Client,
	record *ent.Secret,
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

	_, err = client.SecretVersion.
		Create().
		SetID(versionID).
		SetSecretID(record.ID).
		SetVersion(version).
		SetFormatVersion(envelope.FormatVersion).
		SetAlgorithm(envelope.Algorithm).
		SetCiphertext(envelope.Ciphertext).
		SetKeyProvider(envelope.WrappedKey.Ref.Provider).
		SetKeyID(envelope.WrappedKey.Ref.KeyID).
		SetKeyVersion(int64(envelope.WrappedKey.Version)).
		SetWrappedKey(envelope.WrappedKey.Ciphertext).
		Save(ctx)

	return err
}

func encryptionBinding(
	record *ent.Secret,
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
	client *ent.Client,
	secretID uuid.UUID,
) (int64, error) {
	versions, err := latestVersions(
		ctx,
		client,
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
			txClient := tx.Ent

			if err := validateCreateInput(input); err != nil {
				return err
			}

			builder := txClient.Secret.
				Create().
				SetWorkspaceID(scope.WorkspaceID).
				SetName(input.Name)

			switch scope.Type() {
			case ScopeProject:
				builder.SetProjectID(scope.ProjectID)

			case ScopeEnvironment:
				builder.SetEnvironmentID(
					scope.EnvironmentID,
				)
			}

			record, err := builder.Save(ctx)

			if database.IsConstraintError(err) {
				return ErrConflict
			}

			if err != nil {
				return err
			}

			const initialVersion int64 = 1

			if err := s.insertVersion(
				ctx,
				txClient,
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
