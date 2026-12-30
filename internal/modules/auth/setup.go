package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

type SetupInput struct {
	Email         string
	DisplayName   string
	Password      string
	WorkspaceName string
	WorkspaceSlug string
}

var slugPattern = regexp.MustCompile(
	`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`,
)

func Setup(
	ctx context.Context,
	store *database.Store,
	input SetupInput,
) error {
	if logging.RequestID(ctx) == uuid.Nil {
		ctx = logging.WithRequestID(
			ctx,
			uuid.New(),
		)
	}

	email := strings.ToLower(strings.TrimSpace(input.Email))
	name := strings.TrimSpace(input.DisplayName)
	workspaceName := strings.TrimSpace(input.WorkspaceName)
	slug := strings.ToLower(strings.TrimSpace(input.WorkspaceSlug))

	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || len(email) > 254 {
		return errors.New("invalid email address")
	}

	if name == "" || len(name) > 120 {
		return errors.New("invalid display name")
	}

	if err := ValidateWorkspace(workspaceName, slug); err != nil {
		return err
	}

	hash, err := security.HashPassword(input.Password)
	if err != nil {
		return err
	}

	account := model.User{
		ID:           uuid.New(),
		Email:        email,
		DisplayName:  name,
		PasswordHash: hash,
		IsActive:     true,
	}
	workspace := model.Workspace{ID: uuid.New(), Name: workspaceName, Slug: slug}

	// Serializable, so that two setups cannot both find the instance empty.
	err = store.InTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		var users int64
		if err := orm.Model(&model.User{}).Count(&users).Error; err != nil {
			return err
		}

		if users > 0 {
			return errors.New("swellfin has already been initialized")
		}

		if err := orm.Create(&account).Error; err != nil {
			return err
		}

		if err := orm.Create(&workspace).Error; err != nil {
			return err
		}

		if err := orm.Create(&model.WorkspaceMembership{
			ID:          uuid.New(),
			UserID:      account.ID,
			WorkspaceID: workspace.ID,
			Role:        model.RoleOwner,
		}).Error; err != nil {
			return err
		}

		auditService := audit.NewService(tx.Session)

		err := auditService.Record(ctx, audit.Event{
			WorkspaceID:  workspace.ID,
			ActorType:    model.ActorTypeSystem,
			Action:       audit.ActionSetupCompleted,
			ResourceType: audit.ResourceUser,
			ResourceID:   account.ID,
			Outcome:      model.OutcomeSuccess,
		})
		if err != nil {
			return fmt.Errorf(
				"audit initial setup: %w",
				err,
			)
		}

		return nil
	})
	if err != nil {
		return err
	}

	slog.InfoContext(
		ctx,
		"initial setup completed",
		"workspace_id", workspace.ID.String(),
		"owner_id", account.ID.String(),
	)

	return nil
}

// ValidateWorkspace checks the name and slug of a new workspace.
func ValidateWorkspace(name, slug string) error {
	if name == "" || len(name) > 120 {
		return errors.New("invalid workspace name")
	}

	if !slugPattern.MatchString(slug) {
		return errors.New("invalid workspace slug")
	}

	return nil
}
