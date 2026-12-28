package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/environment"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/project"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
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
	Scope         ScopeType  `json:"scope"`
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
func sanitizeError(err error) error {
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

func validateScope(scope Scope) error {
	if scope.WorkspaceID == uuid.Nil {
		return ErrInvalidInput
	}

	if scope.EnvironmentID != uuid.Nil &&
		scope.ProjectID == uuid.Nil {
		return ErrInvalidInput
	}

	return nil
}

func validateName(name string) error {
	if len(name) == 0 ||
		len(name) > MaxSecretNameBytes ||
		!secretNamePattern.MatchString(name) {
		return ErrInvalidInput
	}

	return nil
}

func validateValue(value []byte) error {
	if value == nil ||
		len(value) > encryption.MaxSecretBytes {
		return ErrInvalidInput
	}

	return nil
}

func validateCreateInput(input CreateInput) error {
	if err := validateName(input.Name); err != nil {
		return err
	}

	return validateValue(input.Value)
}

func validateUpdateValueInput(input UpdateValueInput) error {
	return validateValue(input.Value)
}

type accessMode uint8

const (
	readAccess accessMode = iota
	writeAccess
	ownerWriteAccess
)

func (s *Service) withScope(
	ctx context.Context,
	userID uuid.UUID,
	scope Scope,
	mode accessMode,
	fn func(*ent.Client) error,
) error {
	if userID == uuid.Nil {
		return ErrInvalidInput
	}

	if err := validateScope(scope); err != nil {
		return err
	}

	switch mode {
	case readAccess, writeAccess, ownerWriteAccess:
	default:
		return ErrInvalidInput
	}

	if s == nil || s.client == nil {
		return ErrInternal
	}

	err := database.WithTx(
		ctx,
		s.client,
		func(txClient *ent.Client) error {
			if err := authorizeScope(
				ctx,
				txClient,
				userID,
				scope,
				mode,
			); err != nil {
				return err
			}

			return fn(txClient)
		},
	)

	return sanitizeError(err)
}

func authorizeScope(
	ctx context.Context,
	client *ent.Client,
	userID uuid.UUID,
	scope Scope,
	mode accessMode,
) error {
	if err := authorizeMembership(
		ctx,
		client,
		userID,
		scope.WorkspaceID,
		mode,
	); err != nil {
		return err
	}

	writing := mode == writeAccess ||
		mode == ownerWriteAccess

	return lockScopeParents(
		ctx,
		client,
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
	client *ent.Client,
	scope Scope,
	writeLock bool,
	requireActive bool,
) error {
	if err := validateScope(scope); err != nil {
		return err
	}

	if scope.Type() == ScopeWorkspace {
		return nil
	}

	projectQuery := client.Project.
		Query().
		Where(
			project.IDEQ(scope.ProjectID),
			project.WorkspaceIDEQ(scope.WorkspaceID),
		)

	if writeLock {
		projectQuery = projectQuery.ForUpdate()
	} else {
		projectQuery = projectQuery.ForShare()
	}

	projectRecord, err := projectQuery.Only(ctx)

	if ent.IsNotFound(err) {
		return ErrNotFound
	}

	if err != nil {
		return err
	}

	archived := projectRecord.ArchivedAt != nil

	if scope.Type() == ScopeEnvironment {
		environmentQuery := client.Environment.
			Query().
			Where(
				environment.IDEQ(scope.EnvironmentID),
				environment.ProjectIDEQ(projectRecord.ID),
			)

		if writeLock {
			environmentQuery = environmentQuery.ForUpdate()
		} else {
			environmentQuery = environmentQuery.ForShare()
		}

		environmentRecord, err := environmentQuery.Only(ctx)

		if ent.IsNotFound(err) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		archived = archived ||
			environmentRecord.ArchivedAt != nil
	}

	if requireActive && archived {
		return ErrConflict
	}

	return nil
}

func authorizeMembership(
	ctx context.Context,
	client *ent.Client,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	mode accessMode,
) error {
	membership, err := client.WorkspaceMembership.
		Query().
		Where(
			workspacemembership.UserIDEQ(userID),
			workspacemembership.WorkspaceIDEQ(workspaceID),
		).
		ForShare().
		Only(ctx)

	if ent.IsNotFound(err) {
		return workspaces.ErrAccessDenied
	}

	if err != nil {
		return err
	}

	switch membership.Role {
	case workspacemembership.RoleOwner:
		return nil

	case workspacemembership.RoleAdmin:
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
