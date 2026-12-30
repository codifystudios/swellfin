package servicetokens

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

// The functions here trust their caller: who may call them is decided in
// service.go for the API and by shell access for the command line. The zero
// principal stands for the operator at the command line.

// issue creates a token inside a transaction. Only the operator can issue an
// owner token.
func issue(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	workspaceID uuid.UUID,
	input CreateInput,
) (Created, error) {
	name := strings.TrimSpace(input.Name)
	role := model.Role(input.Role)

	days := defaultLifetimeDays
	if input.ExpiresInDays != nil {
		days = *input.ExpiresInDays
	}

	if name == "" || utf8.RuneCountInString(name) > maxNameRunes ||
		!role.Valid() ||
		(role == model.RoleOwner && caller.Valid()) ||
		days < 1 || days > maxLifetimeDays {
		return Created{}, ErrInvalidInput
	}

	token, digest := security.GenerateServiceToken()
	now := time.Now()

	record := model.ServiceToken{
		ID:          uuid.New(),
		WorkspaceID: workspaceID,
		Name:        name,
		Role:        role,
		TokenHash:   digest[:],
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Duration(days) * 24 * time.Hour),
	}
	if caller.Valid() {
		record.CreatedBy = &caller.ID
	}

	if err := db.ORM.WithContext(ctx).Create(&record).Error; err != nil {
		return Created{}, fmt.Errorf("create service token: %w", err)
	}

	result := Created{Summary: toSummary(record), Token: token}

	return result, recordAudit(ctx, db, caller, workspaceID, record.ID, audit.ActionServiceTokenCreated)
}

// revoke ends a token inside a transaction and reports whether it did.
func revoke(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	workspaceID uuid.UUID,
	tokenID uuid.UUID,
) (Summary, bool, error) {
	orm := db.ORM.WithContext(ctx)

	var record model.ServiceToken

	err := orm.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		Where("id = ? AND workspace_id = ?", tokenID, workspaceID).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Summary{}, false, ErrNotFound
	}

	if err != nil {
		return Summary{}, false, fmt.Errorf("query service token: %w", err)
	}

	if record.RevokedAt != nil {
		return toSummary(record), false, nil
	}

	now := time.Now()
	if now.Before(record.CreatedAt) {
		now = record.CreatedAt
	}

	// RETURNING reads the time back as the database stores it.
	update := orm.Model(&record).Clauses(clause.Returning{}).Updates(map[string]any{"revoked_at": now})
	if update.Error != nil {
		return Summary{}, false, fmt.Errorf("revoke service token: %w", update.Error)
	}

	if update.RowsAffected == 0 {
		return Summary{}, false, errors.New("revoke service token: no row changed")
	}

	return toSummary(record), true,
		recordAudit(ctx, db, caller, workspaceID, record.ID, audit.ActionServiceTokenRevoked)
}

func list(ctx context.Context, db database.Session, workspaceID uuid.UUID) ([]Summary, error) {
	var records []model.ServiceToken

	err := db.ORM.WithContext(ctx).
		Where("workspace_id = ?", workspaceID).
		Order("created_at DESC").
		Find(&records).Error
	if err != nil {
		return nil, fmt.Errorf("query service tokens: %w", err)
	}

	result := make([]Summary, 0, len(records))
	for _, record := range records {
		result = append(result, toSummary(record))
	}

	return result, nil
}

func toSummary(record model.ServiceToken) Summary {
	var createdBy *string

	if record.CreatedBy != nil {
		id := record.CreatedBy.String()
		createdBy = &id
	}

	return Summary{
		ID:        record.ID.String(),
		Name:      record.Name,
		Role:      string(record.Role),
		CreatedBy: createdBy,
		CreatedAt: record.CreatedAt,
		ExpiresAt: record.ExpiresAt,
		RevokedAt: record.RevokedAt,
	}
}

func recordAudit(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	workspaceID uuid.UUID,
	tokenID uuid.UUID,
	action audit.Action,
) error {
	actorType := caller.ActorType()
	if !caller.Valid() {
		actorType = model.ActorTypeSystem
	}

	err := audit.NewService(db).Record(ctx, audit.Event{
		WorkspaceID:  workspaceID,
		ActorType:    actorType,
		ActorID:      caller.ID,
		Action:       action,
		ResourceType: audit.ResourceServiceToken,
		ResourceID:   tokenID,
		Outcome:      model.OutcomeSuccess,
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
		"actor_kind", caller.Kind.String(),
		"actor_id", caller.ID.String(),
	)
}
