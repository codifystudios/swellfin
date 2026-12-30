package servicetokens

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/model"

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

	var record model.ServiceToken

	err := s.store.Session().ORM.WithContext(ctx).
		Where("token_hash = ? AND revoked_at IS NULL AND expires_at > ?", digest[:], time.Now()).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return principal.Principal{}, ErrNotFound
	}

	if err != nil {
		return principal.Principal{}, fmt.Errorf("query service token: %w", err)
	}

	return principal.Service(record.ID), nil
}
