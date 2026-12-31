package secrets

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

// MaintenanceService is restricted to administrative infrastructure
// operations. Never expose it directly through the API.
type MaintenanceService struct {
	store      *database.Store
	encryption *encryption.Service
}

type RewrapResult struct {
	WorkspaceID        uuid.UUID
	SecretID           uuid.UUID
	VersionID          uuid.UUID
	PreviousKeyVersion uint32
	KeyVersion         uint32
	Changed            bool
}

func NewMaintenanceService(
	store *database.Store,
	encryptionService *encryption.Service,
) *MaintenanceService {
	return &MaintenanceService{
		store:      store,
		encryption: encryptionService,
	}
}

// RewrapVersion rewraps the data key of a version with the active wrapping key.
func (s *MaintenanceService) RewrapVersion(
	ctx context.Context,
	workspaceID uuid.UUID,
	versionID uuid.UUID,
) (RewrapResult, error) {
	return s.RewrapSelected(
		ctx,
		workspaceID,
		versionID,
		nil,
	)
}

// RewrapSelected updates only the wrapped data encryption key.
//
// When a selection is provided, it is checked again after acquiring
// the resource locks. Stale batch candidates are not modified.
func (s *MaintenanceService) RewrapSelected(
	ctx context.Context,
	workspaceID uuid.UUID,
	versionID uuid.UUID,
	selection *KeySelection,
) (RewrapResult, error) {
	if workspaceID == uuid.Nil ||
		versionID == uuid.Nil {
		return RewrapResult{}, ErrInvalidInput
	}

	if s == nil || s.store == nil {
		return RewrapResult{}, ErrInternal
	}

	if s.encryption == nil {
		return RewrapResult{}, ErrEncryptionUnavailable
	}

	ctx = ensureRequestID(ctx)

	var result RewrapResult

	err := s.store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		var versionRef model.SecretVersion

		err := inWorkspace(orm.Select("secret_id").Where("id = ?", versionID), workspaceID).Take(&versionRef).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		record, err := lockMaintenanceSecret(
			ctx,
			orm,
			workspaceID,
			versionRef.SecretID,
		)
		if err != nil {
			return err
		}

		var version model.SecretVersion

		err = orm.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("id = ? AND secret_id = ?", versionID, record.ID).
			Take(&version).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		original, err := envelopeFromVersion(version)
		if err != nil {
			return err
		}

		result = RewrapResult{
			WorkspaceID:        record.WorkspaceID,
			SecretID:           record.ID,
			VersionID:          version.ID,
			PreviousKeyVersion: original.WrappedKey.Version,
			KeyVersion:         original.WrappedKey.Version,
			Changed:            false,
		}

		if selection != nil &&
			!selection.matches(
				record.WorkspaceID,
				version,
			) {
			return nil
		}

		updated, err := s.encryption.Rewrap(
			ctx,
			encryptionBinding(record, version.ID),
			original,
		)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			return ErrEncryptionUnavailable
		}

		if original.FormatVersion != updated.FormatVersion ||
			original.Algorithm != updated.Algorithm ||
			!bytes.Equal(
				original.Ciphertext,
				updated.Ciphertext,
			) {
			return ErrInternal
		}

		sameKey := original.WrappedKey.Ref ==
			updated.WrappedKey.Ref

		if sameKey {
			if updated.WrappedKey.Version <
				original.WrappedKey.Version {
				return ErrConflict
			}

			if updated.WrappedKey.Version ==
				original.WrappedKey.Version {
				return nil
			}
		}

		// An empty model: the loaded version still backs the original envelope.
		update := orm.Model(&model.SecretVersion{}).Where("id = ?", version.ID).Updates(map[string]any{
			"key_provider": updated.WrappedKey.Ref.Provider,
			"key_id":       updated.WrappedKey.Ref.KeyID,
			"key_version":  int64(updated.WrappedKey.Version),
			"wrapped_key":  updated.WrappedKey.Ciphertext,
			"rewrapped_at": time.Now().UTC(),
		})
		if update.Error != nil {
			return update.Error
		}

		if update.RowsAffected != 1 {
			return ErrInternal
		}

		err = audit.NewService(tx.Session).Record(
			ctx,
			audit.Event{
				WorkspaceID:  record.WorkspaceID,
				ActorType:    model.ActorTypeSystem,
				Action:       audit.ActionSecretKeyRewrapped,
				ResourceType: audit.ResourceSecretVersion,
				ResourceID:   version.ID,
				Outcome:      model.OutcomeSuccess,
			},
		)
		if err != nil {
			return err
		}

		result.KeyVersion = updated.WrappedKey.Version
		result.Changed = true

		return nil
	},
	)
	if err != nil {
		return RewrapResult{}, SanitizeError(err)
	}

	if result.Changed {
		slog.InfoContext(
			ctx,
			"secret key rewrap committed",
			"action", string(audit.ActionSecretKeyRewrapped),
			"workspace_id", result.WorkspaceID.String(),
			"secret_id", result.SecretID.String(),
			"secret_version_id", result.VersionID.String(),
			"actor_type", string(model.ActorTypeSystem),
			"previous_key_version", result.PreviousKeyVersion,
			"key_version", result.KeyVersion,
		)
	}

	return result, nil
}

func lockMaintenanceSecret(
	ctx context.Context,
	db *gorm.DB,
	workspaceID uuid.UUID,
	secretID uuid.UUID,
) (model.Secret, error) {
	var record model.Secret

	err := db.Where("id = ? AND workspace_id = ?", secretID, workspaceID).Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return model.Secret{}, ErrNotFound
	}

	if err != nil {
		return model.Secret{}, err
	}

	if record.ProjectID != nil &&
		record.EnvironmentID != nil {
		return model.Secret{}, ErrInternal
	}

	scope := Scope{
		WorkspaceID: workspaceID,
	}

	if record.ProjectID != nil {
		scope.ProjectID = *record.ProjectID
	}

	if record.EnvironmentID != nil {
		var environment model.Environment

		err := db.Where("id = ?", *record.EnvironmentID).
			Where("EXISTS (SELECT 1 FROM projects p WHERE p.id = environments.project_id AND p.workspace_id = ?)", workspaceID).
			Take(&environment).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return model.Secret{}, ErrNotFound
		}

		if err != nil {
			return model.Secret{}, err
		}

		scope.ProjectID = environment.ProjectID
		scope.EnvironmentID = environment.ID
	}

	if err := scope.Validate(); err != nil {
		return model.Secret{}, err
	}

	// Maintenance also processes archived parents.
	// Resource ownership and lock ordering remain enforced.
	if err := lockScopeParents(
		ctx,
		db,
		scope,
		true,
		false,
	); err != nil {
		return model.Secret{}, err
	}

	return findSecret(
		ctx,
		db,
		scope,
		secretID,
		true,
	)
}

func envelopeFromVersion(
	record model.SecretVersion,
) (encryption.Envelope, error) {
	if record.KeyVersion <= 0 ||
		record.KeyVersion > int64(^uint32(0)) {
		return encryption.Envelope{}, ErrInternal
	}

	return encryption.Envelope{
		FormatVersion: record.FormatVersion,
		Algorithm:     record.Algorithm,
		Ciphertext:    record.Ciphertext,
		WrappedKey: encryption.WrappedKey{
			Ref: encryption.KeyRef{
				Provider: record.KeyProvider,
				KeyID:    record.KeyID,
			},
			Version:    uint32(record.KeyVersion),
			Ciphertext: record.WrappedKey,
		},
	}, nil
}
