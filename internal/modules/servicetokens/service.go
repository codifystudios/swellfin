package servicetokens

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

// Service manages the service tokens of workspaces.
type Service struct {
	client *ent.Client
}

// NewService returns the service token operations.
func NewService(client *ent.Client) *Service {
	return &Service{client: client}
}

// List returns the tokens of the workspace, newest first, revoked ones too.
func (s *Service) List(ctx context.Context, caller principal.Principal, workspaceID uuid.UUID) ([]Summary, error) {
	result := make([]Summary, 0)

	err := s.asOwner(ctx, caller, workspaceID, func(client *ent.Client) error {
		records, err := client.ServiceToken.Query().
			Where(servicetoken.WorkspaceIDEQ(workspaceID)).
			Order(ent.Desc(servicetoken.FieldCreatedAt)).
			All(ctx)
		if err != nil {
			return fmt.Errorf("query service tokens: %w", err)
		}

		for _, record := range records {
			result = append(result, toSummary(record))
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

// Create issues a token. The result is the only time it can be read.
func (s *Service) Create(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	input CreateInput,
) (Created, error) {
	var result Created

	err := s.asOwner(ctx, caller, workspaceID, func(client *ent.Client) error {
		name := strings.TrimSpace(input.Name)
		role := servicetoken.Role(input.Role)

		days := defaultLifetimeDays
		if input.ExpiresInDays != nil {
			days = *input.ExpiresInDays
		}

		if name == "" || utf8.RuneCountInString(name) > maxNameRunes ||
			servicetoken.RoleValidator(role) != nil ||
			days < 1 || days > maxLifetimeDays {
			return ErrInvalidInput
		}

		token, digest := security.GenerateServiceToken()
		now := time.Now()

		record, err := client.ServiceToken.Create().
			SetWorkspaceID(workspaceID).
			SetName(name).
			SetRole(role).
			SetTokenHash(digest[:]).
			SetCreatedBy(caller.ID).
			SetCreatedAt(now).
			SetExpiresAt(now.Add(time.Duration(days) * 24 * time.Hour)).
			Save(ctx)
		if err != nil {
			return fmt.Errorf("create service token: %w", err)
		}

		result = Created{Summary: toSummary(record), Token: token}

		return recordAudit(ctx, client, caller, workspaceID, record.ID, audit.ActionServiceTokenCreated)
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

	err := s.asOwner(ctx, caller, workspaceID, func(client *ent.Client) error {
		record, err := client.ServiceToken.Query().
			Where(servicetoken.IDEQ(tokenID), servicetoken.WorkspaceIDEQ(workspaceID)).
			ForUpdate().
			Only(ctx)
		if ent.IsNotFound(err) {
			return ErrNotFound
		}

		if err != nil {
			return fmt.Errorf("query service token: %w", err)
		}

		if record.RevokedAt != nil {
			result = toSummary(record)

			return nil
		}

		now := time.Now()
		if now.Before(record.CreatedAt) {
			now = record.CreatedAt
		}

		record, err = record.Update().SetRevokedAt(now).Save(ctx)
		if err != nil {
			return fmt.Errorf("revoke service token: %w", err)
		}

		result, changed = toSummary(record), true

		return recordAudit(ctx, client, caller, workspaceID, record.ID, audit.ActionServiceTokenRevoked)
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
// workspace. A service can therefore never issue or revoke tokens.
func (s *Service) asOwner(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	fn func(*ent.Client) error,
) error {
	if caller.Kind != principal.KindUser {
		return workspaces.ErrAccessDenied
	}

	return database.WithTx(ctx, s.client, func(client *ent.Client) error {
		role, err := workspaces.Role(ctx, client, caller, workspaceID, workspaces.ShareLock)
		if err != nil {
			return err
		}

		if role != workspacemembership.RoleOwner {
			return workspaces.ErrAccessDenied
		}

		return fn(client)
	})
}

func toSummary(record *ent.ServiceToken) Summary {
	return Summary{
		ID:        record.ID.String(),
		Name:      record.Name,
		Role:      string(record.Role),
		CreatedBy: record.CreatedBy.String(),
		CreatedAt: record.CreatedAt,
		ExpiresAt: record.ExpiresAt,
		RevokedAt: record.RevokedAt,
	}
}

func recordAudit(
	ctx context.Context,
	client *ent.Client,
	caller principal.Principal,
	workspaceID uuid.UUID,
	tokenID uuid.UUID,
	action audit.Action,
) error {
	err := audit.NewService(client).Record(ctx, audit.Event{
		WorkspaceID:  workspaceID,
		ActorType:    caller.ActorType(),
		ActorID:      caller.ID,
		Action:       action,
		ResourceType: audit.ResourceServiceToken,
		ResourceID:   tokenID,
		Outcome:      auditevent.OutcomeSuccess,
		RequestID:    logging.RequestID(ctx),
	})
	if err != nil {
		return fmt.Errorf("record service token audit: %w", err)
	}

	return nil
}

func logMutation(
	ctx context.Context,
	action audit.Action,
	caller principal.Principal,
	workspaceID uuid.UUID,
	tokenID string,
) {
	slog.InfoContext(
		ctx,
		"service token changed",
		"action", string(action),
		"workspace_id", workspaceID.String(),
		"service_token_id", tokenID,
		"actor_id", caller.ID.String(),
	)
}
