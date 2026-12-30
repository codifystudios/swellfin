package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/user"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

var ErrInvalidCredentials = errors.New("invalid credentials")

// Account is a user who may sign in.
type Account struct {
	ID          uuid.UUID
	Email       string
	DisplayName string
}

func toAccount(record *ent.User) Account {
	return Account{ID: record.ID, Email: record.Email, DisplayName: record.DisplayName}
}

type Service struct {
	store     *database.Store
	dummyHash string
}

func NewService(store *database.Store) (*Service, error) {
	dummyHash, err := security.HashPassword(
		"swellfin-dummy-password-not-for-login",
	)
	if err != nil {
		return nil, err
	}

	return &Service{
		store:     store,
		dummyHash: dummyHash,
	}, nil
}

func (s *Service) Authenticate(
	ctx context.Context,
	email string,
	password string,
) (Account, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	if email == "" ||
		len(email) > 254 ||
		password == "" ||
		len(password) > security.MaxPasswordBytes {
		return Account{}, ErrInvalidCredentials
	}

	account, err := s.store.Client.User.
		Query().
		Where(user.EmailEQ(email)).
		Only(ctx)

	if ent.IsNotFound(err) {
		_, verifyErr := security.VerifyPassword(
			password,
			s.dummyHash,
		)
		if verifyErr != nil {
			return Account{}, verifyErr
		}

		return Account{}, ErrInvalidCredentials
	}

	if err != nil {
		return Account{}, err
	}

	valid, err := security.VerifyPassword(
		password,
		account.PasswordHash,
	)
	if err != nil {
		return Account{}, err
	}

	if !valid || !account.IsActive {
		return Account{}, ErrInvalidCredentials
	}

	return toAccount(account), nil
}

func (s *Service) CurrentUser(
	ctx context.Context,
	userID string,
) (Account, error) {
	id, err := uuid.Parse(userID)
	if err != nil {
		return Account{}, ErrInvalidCredentials
	}

	account, err := s.store.Client.User.Get(ctx, id)

	if ent.IsNotFound(err) {
		return Account{}, ErrInvalidCredentials
	}

	if err != nil {
		return Account{}, err
	}

	if !account.IsActive {
		return Account{}, ErrInvalidCredentials
	}

	return toAccount(account), nil
}
