package secrets

import (
	"context"
	"sort"

	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"github.com/google/uuid"
)

const (
	DefaultRewrapBatchSize = 100
	MaxRewrapBatchSize     = 1000
)

// KeySelection identifies exactly one historical wrapping key version.
// A nil WorkspaceID explicitly selects every workspace.
type KeySelection struct {
	WorkspaceID uuid.UUID
	Provider    string
	KeyID       string
	KeyVersion  uint32
}

type KeyUsage struct {
	Provider   string `json:"key_provider" gorm:"column:key_provider"`
	KeyID      string `json:"key_id"`
	KeyVersion int64  `json:"key_version"`
	References int64  `json:"count" gorm:"column:count"`
}

type RewrapBatchResult struct {
	Selected       int
	Changed        int
	Unchanged      int
	Remaining      int
	RemainingKnown bool
}

func (selection KeySelection) Validate() error {
	if selection.Provider == "" ||
		len(selection.Provider) > 64 ||
		selection.KeyID == "" ||
		len(selection.KeyID) > 512 ||
		selection.KeyVersion == 0 {
		return ErrInvalidInput
	}

	return nil
}

func (selection KeySelection) matches(
	workspaceID uuid.UUID,
	version model.SecretVersion,
) bool {
	if selection.WorkspaceID != uuid.Nil &&
		selection.WorkspaceID != workspaceID {
		return false
	}

	return version.KeyProvider == selection.Provider &&
		version.KeyID == selection.KeyID &&
		version.KeyVersion == int64(selection.KeyVersion)
}

// KeyUsage returns references grouped by wrapping key identity
// and version. Secret values and wrapped keys are not selected.
func (s *MaintenanceService) KeyUsage(
	ctx context.Context,
	workspaceID uuid.UUID,
) ([]KeyUsage, error) {
	if err := s.validateWorkspace(
		ctx,
		workspaceID,
	); err != nil {
		return nil, err
	}

	query := s.store.Session().ORM.WithContext(ctx).Model(&model.SecretVersion{})

	if workspaceID != uuid.Nil {
		query = inWorkspace(query, workspaceID)
	}

	result := make([]KeyUsage, 0)

	err := query.
		Select("key_provider, key_id, key_version, COUNT(*) AS count").
		Group("key_provider, key_id, key_version").
		Scan(&result).Error
	if err != nil {
		return nil, SanitizeError(err)
	}

	sort.Slice(result, func(i, j int) bool {
		a := result[i]
		b := result[j]

		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}

		if a.KeyID != b.KeyID {
			return a.KeyID < b.KeyID
		}

		return a.KeyVersion < b.KeyVersion
	})

	return result, nil
}

func (s *MaintenanceService) CountKeyReferences(
	ctx context.Context,
	selection KeySelection,
) (int, error) {
	if err := selection.Validate(); err != nil {
		return 0, err
	}

	if err := s.validateWorkspace(
		ctx,
		selection.WorkspaceID,
	); err != nil {
		return 0, err
	}

	var count int64

	err := selectedVersions(s.store.Session().ORM.WithContext(ctx), selection).Count(&count).Error
	if err != nil {
		return 0, SanitizeError(err)
	}

	return int(count), nil
}

// RewrapBatch commits each selected version independently.
//
// Successfully committed versions remain migrated if a later
// version fails. The same selection can then be retried.
func (s *MaintenanceService) RewrapBatch(
	ctx context.Context,
	selection KeySelection,
	limit int,
) (RewrapBatchResult, error) {
	var result RewrapBatchResult

	if err := selection.Validate(); err != nil {
		return result, err
	}

	if limit <= 0 || limit > MaxRewrapBatchSize {
		return result, ErrInvalidInput
	}

	if err := s.validateWorkspace(
		ctx,
		selection.WorkspaceID,
	); err != nil {
		return result, err
	}

	if s.encryption == nil {
		return result, ErrEncryptionUnavailable
	}

	ctx = ensureRequestID(ctx)

	var candidates []struct {
		VersionID   uuid.UUID
		WorkspaceID uuid.UUID
	}

	err := selectedVersions(s.store.Session().ORM.WithContext(ctx), selection).
		Select("secret_versions.id AS version_id, secrets.workspace_id").
		Joins("JOIN secrets ON secrets.id = secret_versions.secret_id").
		Order("secret_versions.id").
		Limit(limit).
		Scan(&candidates).Error
	if err != nil {
		return result, SanitizeError(err)
	}

	result.Selected = len(candidates)

	var operationErr error

	for _, candidate := range candidates {
		item, err := s.RewrapSelected(
			ctx,
			candidate.WorkspaceID,
			candidate.VersionID,
			&selection,
		)
		if err != nil {
			operationErr = err
			break
		}

		if item.Changed {
			result.Changed++
		} else {
			result.Unchanged++
		}
	}

	remaining, countErr := s.CountKeyReferences(
		ctx,
		selection,
	)

	if countErr == nil {
		result.Remaining = remaining
		result.RemainingKnown = true
	}

	if operationErr != nil {
		return result, operationErr
	}

	if countErr != nil {
		return result, countErr
	}

	return result, nil
}

func selectedVersions(db *gorm.DB, selection KeySelection) *gorm.DB {
	query := db.Model(&model.SecretVersion{}).Where(
		"key_provider = ? AND key_id = ? AND key_version = ?",
		selection.Provider, selection.KeyID, int64(selection.KeyVersion),
	)

	if selection.WorkspaceID != uuid.Nil {
		query = inWorkspace(query, selection.WorkspaceID)
	}

	return query
}

// inWorkspace narrows a query of versions to the secrets of one workspace.
func inWorkspace(query *gorm.DB, workspaceID uuid.UUID) *gorm.DB {
	return query.Where("secret_versions.secret_id IN (SELECT s.id FROM secrets s WHERE s.workspace_id = ?)", workspaceID)
}

func (s *MaintenanceService) validateWorkspace(
	ctx context.Context,
	workspaceID uuid.UUID,
) error {
	if s == nil || s.store == nil {
		return ErrInternal
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if workspaceID == uuid.Nil {
		return nil
	}

	var found int64

	err := s.store.Session().ORM.WithContext(ctx).
		Model(&model.Workspace{}).
		Where("id = ?", workspaceID).
		Count(&found).Error
	if err != nil {
		return SanitizeError(err)
	}

	if found == 0 {
		return ErrNotFound
	}

	return nil
}
