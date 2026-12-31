package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

type ScopeType string

const (
	ScopeWorkspace   ScopeType = "workspace"
	ScopeProject     ScopeType = "project"
	ScopeEnvironment ScopeType = "environment"
)

// Scope identifies the exact authorization boundary.
type Scope struct {
	WorkspaceID   uuid.UUID
	ProjectID     uuid.UUID
	EnvironmentID uuid.UUID
}

func (s Scope) Type() ScopeType {
	switch {
	case s.EnvironmentID != uuid.Nil:
		return ScopeEnvironment

	case s.ProjectID != uuid.Nil:
		return ScopeProject

	default:
		return ScopeWorkspace
	}
}

type CreateInput struct {
	Name  string
	Value []byte `json:"-"`
}

type UpdateValueInput struct {
	Value []byte `json:"-"`
}

// Summary contains metadata only. It must never contain a
// plaintext value, ciphertext or wrapped encryption key.
type Summary struct {
	ID            string     `json:"id"`
	WorkspaceID   string     `json:"workspaceId"`
	ProjectID     *string    `json:"projectId"`
	EnvironmentID *string    `json:"environmentId"`
	Scope         ScopeType  `json:"scope" enum:"workspace,project,environment"`
	Name          string     `json:"name"`
	LatestVersion int64      `json:"latestVersion"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
	DisabledAt    *time.Time `json:"disabledAt"`
}

type VersionSummary struct {
	ID        string    `json:"id"`
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"createdAt"`
}

type MutationResult struct {
	Secret  Summary
	Changed bool
}

type ListResponse struct {
	Secrets []Summary `json:"secrets"`
}

type VersionsResponse struct {
	Versions []VersionSummary `json:"versions"`
}

var (
	ErrInvalidInput = errors.New("invalid secret input")
	ErrNotFound     = errors.New("secret not found")
	ErrConflict     = errors.New("secret conflict")

	ErrEncryptionUnavailable = errors.New(
		"secret encryption unavailable",
	)

	ErrInternal = errors.New(
		"secret operation failed",
	)
)

// sanitizeError deliberately removes underlying error details.
// Secret operations must not expose database parameters,
// encrypted payloads or key-provider response bodies.
// SanitizeError maps an error to one that is safe to show to a caller.
func SanitizeError(err error) error {
	switch {
	case err == nil:
		return nil

	case errors.Is(err, context.Canceled):
		return context.Canceled

	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded

	case errors.Is(err, workspaces.ErrAccessDenied):
		return workspaces.ErrAccessDenied

	case errors.Is(err, ErrInvalidInput):
		return ErrInvalidInput

	case errors.Is(err, ErrNotFound):
		return ErrNotFound

	case errors.Is(err, ErrConflict):
		return ErrConflict

	case errors.Is(err, ErrEncryptionUnavailable):
		return ErrEncryptionUnavailable

	default:
		return ErrInternal
	}
}

const MaxSecretNameBytes = 128

var secretNamePattern = regexp.MustCompile(
	`^[A-Z_][A-Z0-9_]{0,127}$`,
)

// Validate checks that the scope names a workspace and, for an environment, its project.
func (scope Scope) Validate() error {
	if scope.WorkspaceID == uuid.Nil {
		return ErrInvalidInput
	}

	if scope.EnvironmentID != uuid.Nil &&
		scope.ProjectID == uuid.Nil {
		return ErrInvalidInput
	}

	return nil
}

// ValidateName checks a secret name.
func ValidateName(name string) error {
	if len(name) == 0 ||
		len(name) > MaxSecretNameBytes ||
		!secretNamePattern.MatchString(name) {
		return ErrInvalidInput
	}

	return nil
}

// ValidateValue checks a secret value; an empty one is allowed, a missing one is not.
func ValidateValue(value []byte) error {
	if value == nil ||
		len(value) > encryption.MaxSecretBytes {
		return ErrInvalidInput
	}

	return nil
}

// Validate checks the name and value of a new secret.
func (input CreateInput) Validate() error {
	if err := ValidateName(input.Name); err != nil {
		return err
	}

	return ValidateValue(input.Value)
}

// Validate checks the new value of a secret.
func (input UpdateValueInput) Validate() error {
	return ValidateValue(input.Value)
}

type accessMode uint8

const (
	readAccess accessMode = iota
	writeAccess
	ownerWriteAccess
)

func (s *Service) withScope(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	mode accessMode,
	fn func(database.Tx) error,
) error {
	if !caller.Valid() {
		return ErrInvalidInput
	}

	if err := scope.Validate(); err != nil {
		return err
	}

	switch mode {
	case readAccess, writeAccess, ownerWriteAccess:
	default:
		return ErrInvalidInput
	}

	if s == nil || s.store == nil {
		return ErrInternal
	}

	err := s.store.InTx(ctx, nil, func(tx database.Tx) error {
		if err := authorizeScope(
			ctx,
			tx.Session,
			caller,
			scope,
			mode,
		); err != nil {
			return err
		}

		return fn(tx)
	},
	)

	return SanitizeError(err)
}

func authorizeScope(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	scope Scope,
	mode accessMode,
) error {
	if err := authorizeMembership(
		ctx,
		db,
		caller,
		scope.WorkspaceID,
		mode,
	); err != nil {
		return err
	}

	writing := mode == writeAccess ||
		mode == ownerWriteAccess

	return lockScopeParents(
		ctx,
		db.ORM.WithContext(ctx),
		scope,
		writing,
		writing,
	)
}

// lockScopeParents validates and locks the authoritative scope hierarchy.
//
// The lock order is always project, then environment.
// Operational writes require active parents. Administrative
// encryption maintenance may also process archived scopes.
func lockScopeParents(
	ctx context.Context,
	db *gorm.DB,
	scope Scope,
	writeLock bool,
	requireActive bool,
) error {
	if err := scope.Validate(); err != nil {
		return err
	}

	if scope.Type() == ScopeWorkspace {
		return nil
	}

	strength := clause.LockingStrengthShare
	if writeLock {
		strength = clause.LockingStrengthUpdate
	}

	// A new session, so that one statement does not carry into the next.
	locked := db.WithContext(ctx).Clauses(clause.Locking{Strength: strength}).Session(&gorm.Session{})

	var project model.Project

	err := locked.Where("id = ? AND workspace_id = ?", scope.ProjectID, scope.WorkspaceID).Take(&project).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}

	if err != nil {
		return err
	}

	archived := project.ArchivedAt != nil

	if scope.Type() == ScopeEnvironment {
		var environment model.Environment

		err := locked.Where("id = ? AND project_id = ?", scope.EnvironmentID, project.ID).Take(&environment).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		archived = archived || environment.ArchivedAt != nil
	}

	if requireActive && archived {
		return ErrConflict
	}

	return nil
}

func authorizeMembership(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	workspaceID uuid.UUID,
	mode accessMode,
) error {
	role, err := workspaces.Role(ctx, db, caller, workspaceID, workspaces.ShareLock)
	if err != nil {
		return err
	}

	switch role {
	case model.RoleOwner:
		return nil

	case model.RoleAdmin:
		if mode == ownerWriteAccess {
			return workspaces.ErrAccessDenied
		}

		return nil

	default:
		return workspaces.ErrAccessDenied
	}
}

// DecodeValue reads a secret value from its base64 form, as both APIs accept
// it. The caller clears the result after use.
func DecodeValue(encoded string) ([]byte, error) {
	if len(encoded) > base64.StdEncoding.EncodedLen(encryption.MaxSecretBytes) ||
		strings.ContainsAny(encoded, "\r\n") {
		return nil, ErrInvalidInput
	}

	value, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(value) > encryption.MaxSecretBytes {
		clear(value)

		return nil, ErrInvalidInput
	}

	if value == nil {
		value = []byte{}
	}

	return value, nil
}
