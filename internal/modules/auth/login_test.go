package auth

import (
	"errors"
	"testing"
)

func TestSetupAccountCanSignIn(t *testing.T) {
	ctx, store, _ := newSetupTestClient(t)
	input := testSetupInput()

	if err := Setup(ctx, store, input); err != nil {
		t.Fatal(err)
	}

	service, err := NewService(store.Session())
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

	if _, err := service.Authenticate(ctx, input.Email, "another-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password: %v", err)
	}

	if _, err := service.Authenticate(ctx, "nobody@example.test", input.Password); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown address: %v", err)
	}

	if err := store.Client.User.UpdateOneID(account.ID).SetIsActive(false).Exec(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := service.Authenticate(ctx, input.Email, input.Password); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("inactive user signed in: %v", err)
	}

	if _, err := service.CurrentUser(ctx, account.ID.String()); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("inactive user kept the session: %v", err)
	}
}
