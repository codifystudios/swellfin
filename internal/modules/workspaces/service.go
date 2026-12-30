package workspaces

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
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

func (s *Service) List(
	ctx context.Context,
	caller principal.Principal,
) ([]Summary, error) {
	if caller.Kind == principal.KindService {
		return s.listForService(ctx, caller)
	}

	memberships, err := s.db.Ent.WorkspaceMembership.
		Query().
		Where(workspacemembership.UserIDEQ(caller.ID)).
		WithWorkspace().
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("query workspace memberships: %w", err)
	}

	result := make([]Summary, 0, len(memberships))

	for _, membership := range memberships {
		ws := membership.Edges.Workspace

		if ws == nil {
			return nil, fmt.Errorf(
				"workspace missing for membership %s",
				membership.ID,
			)
		}

		result = append(result, Summary{
			ID:   ws.ID.String(),
			Name: ws.Name,
			Slug: ws.Slug,
			Role: string(membership.Role),
		})
	}

	slices.SortFunc(result, func(a, b Summary) int {
		return strings.Compare(a.Slug, b.Slug)
	})

	return result, nil
}

func (s *Service) listForService(ctx context.Context, caller principal.Principal) ([]Summary, error) {
	token, err := s.db.Ent.ServiceToken.
		Query().
		Where(
			servicetoken.IDEQ(caller.ID),
			servicetoken.RevokedAtIsNil(),
			servicetoken.ExpiresAtGT(time.Now()),
		).
		WithWorkspace().
		Only(ctx)
	if ent.IsNotFound(err) {
		return nil, ErrAccessDenied
	}

	if err != nil {
		return nil, fmt.Errorf("query service token workspace: %w", err)
	}

	ws := token.Edges.Workspace
	if ws == nil {
		return nil, fmt.Errorf("workspace missing for service token %s", token.ID)
	}

	return []Summary{{ID: ws.ID.String(), Name: ws.Name, Slug: ws.Slug, Role: string(token.Role)}}, nil
}
