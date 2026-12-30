package servicetokens

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/model"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/platform/database"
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
	var (
		workspaceID uuid.UUID
		result      Created
	)

	err := s.store.InTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		var users, existing int64
		if err := orm.Model(&model.User{}).Count(&users).Error; err != nil {
			return err
		}

		if err := orm.Model(&model.Workspace{}).Count(&existing).Error; err != nil {
			return err
		}

		if users > 0 || existing > 0 {
			return ErrInitialized
		}

		record := model.Workspace{ID: uuid.New(), Name: name, Slug: slug}
		if err := orm.Create(&record).Error; err != nil {
			return fmt.Errorf("create workspace: %w", err)
		}

		workspaceID = record.ID
		issued, err := issue(ctx, tx.Session, principal.Principal{}, record.ID, input)
		result = issued

		return err
	})
	if err != nil {
		return Created{}, err
	}

	logMutation(ctx, audit.ActionServiceTokenCreated, principal.Principal{}, workspaceID, result.Summary.ID)

	return result, nil
}

// OperatorCreate issues a token, owner tokens included.
func (s *Service) OperatorCreate(ctx context.Context, slug string, input CreateInput) (Created, error) {
	var (
		result      Created
		workspaceID uuid.UUID
	)

	err := s.inWorkspace(ctx, slug, func(tx database.Tx, id uuid.UUID) (err error) {
		workspaceID = id
		result, err = issue(ctx, tx.Session, principal.Principal{}, id, input)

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

	err := s.inWorkspace(ctx, slug, func(tx database.Tx, id uuid.UUID) (err error) {
		result, err = list(ctx, tx.Session, id)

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

	err := s.inWorkspace(ctx, slug, func(tx database.Tx, id uuid.UUID) (err error) {
		workspaceID = id
		result, changed, err = revoke(ctx, tx.Session, principal.Principal{}, id, tokenID)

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

func (s *Service) inWorkspace(ctx context.Context, slug string, fn func(database.Tx, uuid.UUID) error) error {
	return s.store.InTx(ctx, nil, func(tx database.Tx) error {
		var record model.Workspace

		err := tx.ORM.WithContext(ctx).Where("slug = ?", slug).Take(&record).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUnknownWorkspace
		}

		if err != nil {
			return fmt.Errorf("query workspace: %w", err)
		}

		return fn(tx, record.ID)
	})
}
