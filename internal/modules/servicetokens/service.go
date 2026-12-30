package servicetokens

import (
	"context"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

// Service manages the service tokens of workspaces.
type Service struct {
	store *database.Store
}

// NewService returns the service token operations.
func NewService(store *database.Store) *Service {
	return &Service{store: store}
}

// List returns the tokens of the workspace, newest first, revoked ones too.
func (s *Service) List(ctx context.Context, caller principal.Principal, workspaceID uuid.UUID) ([]Summary, error) {
	var result []Summary

	err := s.asOwner(ctx, caller, workspaceID, func(tx database.Tx) (err error) {
		client := tx.Ent

		result, err = list(ctx, client, workspaceID)

		return err
	})

	return result, err
}

// Create issues a token. The result is the only time it can be read.
func (s *Service) Create(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	input CreateInput,
) (Created, error) {
	var result Created

	err := s.asOwner(ctx, caller, workspaceID, func(tx database.Tx) (err error) {
		result, err = issue(ctx, tx.Session, caller, workspaceID, input)

		return err
	})
	if err != nil {
		return Created{}, err
	}

	logMutation(ctx, audit.ActionServiceTokenCreated, caller, workspaceID, result.Summary.ID)

	return result, nil
}

// Revoke ends a token at once. Revoking it again changes nothing.
func (s *Service) Revoke(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	tokenID uuid.UUID,
) (Summary, error) {
	var (
		result  Summary
		changed bool
	)

	err := s.asOwner(ctx, caller, workspaceID, func(tx database.Tx) (err error) {
		result, changed, err = revoke(ctx, tx.Session, caller, workspaceID, tokenID)

		return err
	})
	if err != nil {
		return Summary{}, err
	}

	if changed {
		logMutation(ctx, audit.ActionServiceTokenRevoked, caller, workspaceID, result.ID)
	}

	return result, nil
}

// asOwner runs fn in a transaction if the caller is a user who owns the
// workspace. A service can therefore never issue or revoke tokens over the
// API, not even with an owner token.
func (s *Service) asOwner(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	fn func(database.Tx) error,
) error {
	if caller.Kind != principal.KindUser {
		return workspaces.ErrAccessDenied
	}

	return s.store.InTx(ctx, nil, func(tx database.Tx) error {
		role, err := workspaces.Role(ctx, tx.Session, caller, workspaceID, workspaces.ShareLock)
		if err != nil {
			return err
		}

		if role != model.RoleOwner {
			return workspaces.ErrAccessDenied
		}

		return fn(tx)
	})
}
