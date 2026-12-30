package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

var ErrInvalidCredentials = errors.New("invalid credentials")

// Account is a user who may sign in.
type Account struct {
	ID          uuid.UUID
	Email       string
	DisplayName string
}

func toAccount(record model.User) Account {
	return Account{ID: record.ID, Email: record.Email, DisplayName: record.DisplayName}
}

type Service struct {
	db        database.Session
	dummyHash string
}

func NewService(db database.Session) (*Service, error) {
	dummyHash, err := security.HashPassword(
		"swellfin-dummy-password-not-for-login",
	)
	if err != nil {
		return nil, err
	}

	return &Service{
		db:        db,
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

	var account model.User

	err := s.db.ORM.WithContext(ctx).Where("email = ?", email).Take(&account).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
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

	var account model.User

	err = s.db.ORM.WithContext(ctx).Where("id = ?", id).Take(&account).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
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
