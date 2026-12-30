package servicetokens

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspace"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

// The operator functions are for the command line, which needs shell and
// database access anyway. No request may reach them.

var (
	ErrInitialized      = errors.New("swellfin has already been initialized")
	ErrUnknownWorkspace = errors.New("unknown workspace")
)

// SetupHeadless creates the first workspace and a token for it, without a
// user. It refuses an instance that has a user or a workspace.
func (s *Service) SetupHeadless(ctx context.Context, name, slug string, input CreateInput) (Created, error) {
	name, slug = strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(slug))
	if err := auth.ValidateWorkspace(name, slug); err != nil {
		return Created{}, err
	}

	// Serializable, so that two setups cannot both find the instance empty.
	tx, err := s.client.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Created{}, fmt.Errorf("begin setup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	users, err := tx.User.Query().Exist(ctx)
	if err != nil {
		return Created{}, err
	}

	exists, err := tx.Workspace.Query().Exist(ctx)
	if err != nil {
		return Created{}, err
	}

	if users || exists {
		return Created{}, ErrInitialized
	}

	record, err := tx.Workspace.Create().SetName(name).SetSlug(slug).Save(ctx)
	if err != nil {
		return Created{}, fmt.Errorf("create workspace: %w", err)
	}

	result, err := issue(ctx, tx.Client(), principal.Principal{}, record.ID, input)
	if err != nil {
		return Created{}, err
	}

	if err := tx.Commit(); err != nil {
		return Created{}, fmt.Errorf("commit setup: %w", err)
	}

	logMutation(ctx, audit.ActionServiceTokenCreated, principal.Principal{}, record.ID, result.Summary.ID)

	return result, nil
}

// OperatorCreate issues a token, owner tokens included.
func (s *Service) OperatorCreate(ctx context.Context, slug string, input CreateInput) (Created, error) {
	var (
		result      Created
		workspaceID uuid.UUID
	)

	err := s.inWorkspace(ctx, slug, func(client *ent.Client, id uuid.UUID) (err error) {
		workspaceID = id
		result, err = issue(ctx, client, principal.Principal{}, id, input)

		return err
	})
	if err != nil {
		return Created{}, err
	}

	logMutation(ctx, audit.ActionServiceTokenCreated, principal.Principal{}, workspaceID, result.Summary.ID)

	return result, nil
}

// OperatorList returns the tokens of the workspace with the slug.
func (s *Service) OperatorList(ctx context.Context, slug string) ([]Summary, error) {
	var result []Summary

	err := s.inWorkspace(ctx, slug, func(client *ent.Client, id uuid.UUID) (err error) {
		result, err = list(ctx, client, id)

		return err
	})

	return result, err
}

// OperatorRevoke ends a token of the workspace with the slug.
func (s *Service) OperatorRevoke(ctx context.Context, slug string, tokenID uuid.UUID) (Summary, error) {
	var (
		result      Summary
		changed     bool
		workspaceID uuid.UUID
	)

	err := s.inWorkspace(ctx, slug, func(client *ent.Client, id uuid.UUID) (err error) {
		workspaceID = id
		result, changed, err = revoke(ctx, client, principal.Principal{}, id, tokenID)

		return err
	})
	if err != nil {
		return Summary{}, err
	}

	if changed {
		logMutation(ctx, audit.ActionServiceTokenRevoked, principal.Principal{}, workspaceID, result.ID)
	}

	return result, nil
}

func (s *Service) inWorkspace(ctx context.Context, slug string, fn func(*ent.Client, uuid.UUID) error) error {
	return database.WithTx(ctx, s.client, func(client *ent.Client) error {
		id, err := client.Workspace.Query().Where(workspace.SlugEQ(slug)).OnlyID(ctx)
		if ent.IsNotFound(err) {
			return ErrUnknownWorkspace
		}

		if err != nil {
			return fmt.Errorf("query workspace: %w", err)
		}

		return fn(client, id)
	})
}
