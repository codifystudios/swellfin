package auth

import (
	"context"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/session"
)

// SessionUser returns the user a session token belongs to, and
// ErrInvalidCredentials if there is none. It does not extend the session.
func (s *Service) SessionUser(
	ctx context.Context,
	sessions *scs.SessionManager,
	token string,
) (uuid.UUID, error) {
	if token == "" || len(token) > 128 {
		return uuid.Nil, ErrInvalidCredentials
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	sessionCtx, err := sessions.Load(ctx, token)
	if err != nil {
		return uuid.Nil, err
	}

	userID := sessions.GetString(sessionCtx, session.UserIDKey)
	if userID == "" {
		return uuid.Nil, ErrInvalidCredentials
	}

	account, err := s.CurrentUser(ctx, userID)
	if err != nil {
		return uuid.Nil, err
	}

	return account.ID, nil
}
