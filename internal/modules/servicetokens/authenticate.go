package servicetokens

import (
	"context"
	"fmt"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

// Authenticate returns the service that holds the token. It returns ErrNotFound
// for a token that is malformed, unknown, expired or revoked.
func (s *Service) Authenticate(ctx context.Context, value string) (principal.Principal, error) {
	digest, ok := security.HashServiceToken(value)
	if !ok {
		return principal.Principal{}, ErrNotFound
	}

	record, err := s.store.Client.ServiceToken.Query().
		Where(
			servicetoken.TokenHashEQ(digest[:]),
			servicetoken.RevokedAtIsNil(),
			servicetoken.ExpiresAtGT(time.Now()),
		).
		Only(ctx)
	if ent.IsNotFound(err) {
		return principal.Principal{}, ErrNotFound
	}

	if err != nil {
		return principal.Principal{}, fmt.Errorf("query service token: %w", err)
	}

	return principal.Service(record.ID), nil
}
