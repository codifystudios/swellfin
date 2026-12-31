package auth_test

import (
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestSetupAccountCanSignIn(t *testing.T) {
	ctx, store, _ := newSetupTestClient(t)
	input := testSetupInput()

	if err := auth.Setup(ctx, store, input); err != nil {
		t.Fatal(err)
	}

	service, err := auth.NewService(store.Session())
	if err != nil {
		t.Fatal(err)
	}

	account, err := service.Authenticate(ctx, " Owner@Example.test ", input.Password)
	if err != nil {
		t.Fatal(err)
	}

	current, err := service.CurrentUser(ctx, account.ID.String())
	if err != nil || current != account || current.Email != input.Email {
		t.Fatalf("current user: %v, %v", current.ID, err)
	}

	if _, err := service.Authenticate(ctx, input.Email, "another-password"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("wrong password: %v", err)
	}

	if _, err := service.Authenticate(ctx, "nobody@example.test", input.Password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("unknown address: %v", err)
	}

	if err := dbq.Set[model.User](ctx, store.Session().ORM, account.ID, map[string]any{
		"is_active": false,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := service.Authenticate(ctx, input.Email, input.Password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("inactive user signed in: %v", err)
	}

	if _, err := service.CurrentUser(ctx, account.ID.String()); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("inactive user kept the session: %v", err)
	}
}
