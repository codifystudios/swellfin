package workspaces

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

type Service struct {
	db database.Session
}

func NewService(db database.Session) *Service {
	return &Service{
		db: db,
	}
}

// listed is a workspace together with the role the caller has in it.
type listed struct {
	ID   uuid.UUID
	Name string
	Slug string
	Role model.Role
}

func (l listed) summary() Summary {
	return Summary{ID: l.ID.String(), Name: l.Name, Slug: l.Slug, Role: string(l.Role)}
}

func (s *Service) List(
	ctx context.Context,
	caller principal.Principal,
) ([]Summary, error) {
	if caller.Kind == principal.KindService {
		return s.listForService(ctx, caller)
	}

	var rows []listed

	err := s.db.ORM.WithContext(ctx).
		Table("workspace_memberships AS m").
		Select("w.id, w.name, w.slug, m.role").
		Joins("JOIN workspaces AS w ON w.id = m.workspace_id").
		Where("m.user_id = ?", caller.ID).
		Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("query workspace memberships: %w", err)
	}

	result := make([]Summary, 0, len(rows))

	for _, row := range rows {
		result = append(result, row.summary())
	}

	// Sorted here, so that the collation of the database does not decide.
	slices.SortFunc(result, func(a, b Summary) int {
		return strings.Compare(a.Slug, b.Slug)
	})

	return result, nil
}

func (s *Service) listForService(ctx context.Context, caller principal.Principal) ([]Summary, error) {
	var row listed

	err := s.db.ORM.WithContext(ctx).
		Table("service_tokens AS t").
		Select("w.id, w.name, w.slug, t.role").
		Joins("JOIN workspaces AS w ON w.id = t.workspace_id").
		Where("t.id = ? AND t.revoked_at IS NULL AND t.expires_at > ?", caller.ID, time.Now()).
		Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrAccessDenied
	}

	if err != nil {
		return nil, fmt.Errorf("query service token workspace: %w", err)
	}

	return []Summary{row.summary()}, nil
}
