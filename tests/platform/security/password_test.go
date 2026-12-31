package security_test

import (
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/security"
)

func TestPasswordHashing(t *testing.T) {
	password := "my-long-test-password"

	hash, err := security.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}

	if hash == password {
		t.Fatal("password was not hashed")
	}

	valid, err := security.VerifyPassword(password, hash)
	if err != nil {
		t.Fatal(err)
	}

	if !valid {
		t.Fatal("valid password was rejected")
	}

	valid, err = security.VerifyPassword("incorrect-password", hash)
	if err != nil {
		t.Fatal(err)
	}

	if valid {
		t.Fatal("invalid password was accepted")
	}
}

func TestShortPassword(t *testing.T) {
	_, err := security.HashPassword("short")

	if err != security.ErrPasswordTooShort {
		t.Fatal("short password was not rejected")
	}
}
